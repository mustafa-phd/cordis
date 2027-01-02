use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use cordis_ssr::{BootstrapScript, PageInfo, RenderHead, RenderOptions};
use cordis_template::{
  CacheStatus, DEFAULT_MAX_ARTIFACTS, RenderContext, TemplateCache, TemplateConfig, TemplateError, TemplateRequest, TemplateService, TemplateValue, render_stream, render_to_string_async,
  render_via_ssr_document_stream_async,
};

use crate::{
  assert_cache_err, assert_cancelled, assert_parse_err, call_path, collect_stream, compile, fnv_shard, insert_templates, no_nonce_opts, props, register_templates, scoped_service,
  start_template_service, start_template_service_with_config,
};

#[test]
fn cache_bounds_clock_eviction_dedup_normalization_and_ledger() {
  let mut c = TemplateCache::new();
  assert_eq!(c.max_artifacts(), DEFAULT_MAX_ARTIFACTS);
  c.set_max_artifacts(3);
  assert_eq!(
    (
      c.compile_and_insert("./a//one.cordis", "<p>same</p>").unwrap().status,
      c.compile_and_insert("a/one.cordis", "<p>same</p>").unwrap().status,
      c.compile_and_insert("b.cordis", "<p>same</p>").unwrap().status,
      c.skip_count(),
      c.artifact_count(),
      c.compile_count()
    ),
    (CacheStatus::Compiled, CacheStatus::Unchanged, CacheStatus::Deduplicated, 1, 1, 1)
  );
  assert!(matches!(c.compile_and_insert("bad.cordis", "{unclosed"), Err(TemplateError::Parse { .. })) && c.get_by_path("bad.cordis").is_none());
  c.compile_and_insert("c.cordis", "<p>c</p>").unwrap();
  assert!(c.get_by_path("a/one.cordis").is_some());
  c.compile_and_insert("d.cordis", "<p>d</p>").unwrap();
  assert!(c.get_by_path("a/one.cordis").is_some() && c.entry_count() == 3);
  for i in 0..20 {
    if i % 3 == 0 {
      let _ = c.get_by_path("a/one.cordis");
    }
    c.compile_and_insert(format!("cold/{i}.cordis"), &format!("<p>{i}</p>")).unwrap();
    assert!(c.artifact_count() <= 3);
  }
  assert!(c.ledger().verify().is_ok());
  c.set_max_artifacts(1);
  let (x, x2) = (c.compile_and_insert("x.cordis", "<p>v1</p>").unwrap(), c.compile_and_insert("x.cordis", "<p>v2</p>").unwrap());
  assert!(x.hash != x2.hash && c.artifact_count() == 1);
}

#[test]
fn cache_hmr_invalidation_unbound_caps_orphan_pruning_and_reattach() {
  let mut cache = TemplateCache::new();
  insert_templates(
    &mut cache,
    &[
      "leaf.cordis", "<span>v1</span>", "mid.cordis", "---\nimport Leaf from './leaf.cordis';\n---\n<div><Leaf /></div>", "page.cordis",
      "---\nimport Mid from './mid.cordis';\n---\n<main><Mid /></main>", "other.cordis", "<p>keep</p>",
    ],
  );
  let (outcome, affected) = cache.reload_source("leaf.cordis", "<span>v2</span>").unwrap();
  assert!(outcome.status == CacheStatus::Compiled && affected.len() == 3 && ["leaf.cordis", "mid.cordis", "page.cordis", "other.cordis"].iter().all(|p| cache.get_by_path(p).is_some()));
  let mut c2 = TemplateCache::new();
  let (a, b) = (c2.intern_path("a.cordis"), c2.intern_path("b.cordis"));
  [(a, a), (a, b), (b, a)].into_iter().for_each(|(p, d)| c2.add_dependency(p, d));
  c2.set_dependencies(a, HashSet::new());
  for p in ["a.cordis", "b.cordis"] {
    c2.remove_path(p);
  }
  assert_eq!(c2.entry_count(), 0);
  let mut c3 = TemplateCache::new();
  c3.set_max_artifacts(1);
  for i in 0..32 {
    c3.intern_path(format!("stub/{i}.cordis"));
  }
  assert!(c3.entry_count() <= 8);
  let imports: String = (0..16).map(|i| format!("import M{i} from './missing/{i}.cordis';\n")).collect();
  c3.compile_and_insert("parent.cordis", &format!("---\n{imports}---\n<p>parent</p>")).unwrap();
  assert!(c3.entry_count() <= 9);
  let mut c4 = TemplateCache::new();
  c4.set_max_artifacts(4);
  c4.compile_and_insert("p.cordis", "---\nimport M0 from './m0.cordis';\nimport M1 from './m1.cordis';\n---\n<M0 /><M1 />").unwrap();
  for i in 0..40 {
    c4.intern_path(format!("noise/{i}.cordis"));
  }
  c4.compile_and_insert("m0.cordis", "<b>m0</b>").unwrap();
  assert!(c4.reload_source("m0.cordis", "<b>m0-v2</b>").unwrap().1.len() >= 2);
  let req = TemplateRequest { path: "app/home.cordis".into(), props: props([("k", "v".into())]) };
  assert_eq!(serde_json::from_str::<TemplateRequest>(&serde_json::to_string(&req).unwrap()).unwrap(), req);
  assert_eq!(cordis_integrity::codec::decode_postcard::<TemplateRequest>(&cordis_integrity::codec::encode_postcard(&req).unwrap()).unwrap(), req);
}

#[tokio::test]
async fn async_slots_streaming_and_document_csp_nonce() {
  let tpl = compile("<main><slot name=\"feed\">loading...</slot></main>");
  let ctx = RenderContext::new().with_options(RenderOptions::default().with_nonce("nonce-test-123")).with_async_slot("feed", || async { Ok("<p>fresh</p>".into()) });
  let rendered = collect_stream(render_via_ssr_document_stream_async(&tpl, &HashMap::new(), &ctx, "en", &PageInfo::new("/", "Home"), &RenderHead::new()).await.unwrap()).await;
  let streamed = collect_stream(render_stream(&tpl, &HashMap::new(), &ctx).unwrap()).await;
  assert!(rendered.contains("nonce-test-123") && rendered.contains("<p>fresh</p>") && streamed.contains("loading...") && streamed.contains("<p>fresh</p>"));
  assert!(render_to_string_async(&tpl, &HashMap::new(), &ctx).await.unwrap().contains("<p>fresh</p>"));
}

#[tokio::test]
async fn template_service_nested_components_scoping_monotonic_intercepts_and_caching() {
  let (app, svc) = start_template_service().await;
  register_templates(
    &svc,
    &[
      "tenant_a/shared/badge.cordis", "<em>{label}</em>", "tenant_a/card.cordis", "---\nimport Badge from './shared/badge.cordis';\n---\n<article><Badge label=\"ok\" /><slot /></article>",
      "tenant_a/page.cordis", "---\nimport Card from './card.cordis';\n---\n<Card><GlobalTag /></Card>", "tenant_a/escape.cordis",
      "---\nimport Secret from '../tenant_b/secret.cordis';\n---\n<Secret />", "tenant_b/secret.cordis", "<p>TOP_SECRET</p>", "global/tag.cordis", "<b>G</b>",
    ],
  );
  let mut ctx = svc.render_context_for("tenant_a/page.cordis").unwrap();
  Arc::make_mut(&mut ctx.components).insert("GlobalTag".into(), Arc::new(compile("<b>G</b>")));
  assert_eq!(cordis_template::render_to_string(&svc.get_by_path("tenant_a/page.cordis").unwrap(), &HashMap::new(), &ctx).unwrap(), "<article><em>ok</em><b>G</b></article>");
  assert!(Arc::ptr_eq(&svc.render_context_for("tenant_a/card.cordis").unwrap().components, &svc.render_context_for("./tenant_a//card.cordis").unwrap().components));
  assert_eq!(svc.render("./tenant_a//card.cordis", &HashMap::new()).unwrap().html, "<article><em>ok</em></article>");
  let (child_a, scoped_a) = scoped_service(&app, "tenant_a");
  assert_eq!(call_path(&scoped_a, "card.cordis").unwrap().html, "<article><em>ok</em></article>");
  for pair in [
    "../tenant_b/secret.cordis", "escapes namespace `tenant_a`", "escape.cordis", "escapes namespace `tenant_a`", "/tenant_b/secret.cordis", "is not allowed within namespace `tenant_a`",
    "a\\b.cordis", "is not allowed within namespace `tenant_a`", "a\0b.cordis", "is not allowed within namespace `tenant_a`", ".", "is empty within namespace `tenant_a`", "",
    "is empty within namespace `tenant_a`",
  ]
  .as_chunks::<2>()
  .0
  {
    assert_cache_err(call_path(&scoped_a, pair[0]), pair[1]);
  }
  let (sub_shared, scoped_shared) = scoped_service(&child_a, "tenant_a/shared");
  let (_widened, scoped_widened) = scoped_service(&sub_shared, "tenant_a");
  assert_eq!((call_path(&scoped_shared, "badge.cordis").unwrap().html.as_str(), call_path(&scoped_widened, "badge.cordis").unwrap().html.as_str()), ("<em></em>", "<em></em>"));
  assert_cache_err(call_path(&scoped_widened, "card.cordis"), "tenant_a/shared/card.cordis");
  assert_cache_err(call_path(&scoped_service(&child_a, "tenant_b").1, "secret.cordis"), "invalid template namespace");
  let (app2, svc2) = start_template_service_with_config(TemplateConfig { max_scoped_per_shard: 4, ..Default::default() }).await;
  for i in 0..16 {
    svc2.register_template(format!("ns{i}/p.cordis"), "<p>ok</p>").unwrap();
    assert_eq!(call_path(&scoped_service(&app2, &format!("ns{i}")).1, "p.cordis").unwrap().html, "<p>ok</p>");
  }
  assert!(svc2.cache().read().unwrap().scoped_resolved_max_shard_len() <= 4);
}

#[test]
fn concurrent_reads_invalidation_and_buffered_render_cancellation() {
  let svc = Arc::new(TemplateService::new());
  register_templates(&svc, &["a.cordis", "<p>a</p>", "b.cordis", "<p>b</p>"]);
  assert_cancelled(svc.render_with_cancel("a.cordis", &HashMap::new(), Arc::new(AtomicBool::new(true))));
  let (entered, release, inflight_cancel, stop) = (Arc::new(std::sync::Barrier::new(2)), Arc::new(std::sync::Barrier::new(2)), Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
  let (e_cl, r_cl) = (Arc::clone(&entered), Arc::clone(&release));
  svc.register_host_fn("gate", move |_| {
    e_cl.wait();
    r_cl.wait();
    Ok(TemplateValue::Int(1))
  });
  svc.register_template("gated.cordis", "{gate()}{1 + 1}").unwrap();
  let (svc_bg, c_bg) = (Arc::clone(&svc), Arc::clone(&inflight_cancel));
  let h = std::thread::spawn(move || svc_bg.render_with_cancel("gated.cordis", &HashMap::new(), c_bg));
  entered.wait();
  inflight_cancel.store(true, Ordering::Release);
  release.wait();
  assert_cancelled(h.join().unwrap());
  let threads: Vec<_> = (0..4)
    .map(|_| {
      let (s, st) = (Arc::clone(&svc), Arc::clone(&stop));
      std::thread::spawn(move || {
        while !st.load(Ordering::Acquire) {
          let _ = s.render("a.cordis", &HashMap::new());
        }
      })
    })
    .collect();
  for i in 0..20 {
    svc.register_template("a.cordis", &format!("<p>v{i}</p>")).unwrap();
  }
  stop.store(true, Ordering::Release);
  threads.into_iter().for_each(|t| t.join().unwrap());
  assert_eq!(svc.render("a.cordis", &HashMap::new()).unwrap().html, "<p>v19</p>");
}

#[tokio::test]
async fn template_service_fallible_render_context_nonce_policies() {
  let (svc_per_req, svc_disabled) = (TemplateService::with_config(TemplateConfig::default()), TemplateService::with_config(TemplateConfig { render_options: no_nonce_opts(), ..Default::default() }));
  svc_per_req.register_template("p.cordis", "<p>ok</p>").unwrap();
  let (rc1, rc2, rc_missing) = (svc_per_req.render_context().unwrap(), svc_per_req.render_context_for("p.cordis").unwrap(), svc_per_req.render_context_for("missing.cordis").unwrap());
  assert!(rc1.options.nonce.is_some() && rc2.options.nonce.is_some() && rc_missing.options.nonce.is_some() && rc1.options.nonce != rc2.options.nonce);
  svc_disabled.register_template("p.cordis", "<p>no-nonce</p>").unwrap();
  assert_eq!(
    (
      svc_disabled.render_context().unwrap().options.nonce,
      svc_disabled.render_context_for("p.cordis").unwrap().options.nonce,
      svc_disabled.render_context_for("missing.cordis").unwrap().options.nonce
    ),
    (None, None, None)
  );
  assert_eq!(collect_stream(svc_disabled.render_stream("p.cordis", &HashMap::new()).unwrap()).await, "<p>no-nonce</p>");
}

#[test]
fn template_cache_o1_reattachment_and_consistent_read_snapshots() {
  let mut cache = TemplateCache::new();
  cache.set_max_artifacts(128);
  (0..100).for_each(|i| {
    cache
      .compile_and_insert(
        format!("p_{i}.cordis"),
        &format!("---\nimport Shared from './shared.cordis'\nimport M0 from './m_{i}_0.cordis'\nimport M1 from './m_{i}_1.cordis'\nimport M2 from './m_{i}_2.cordis'\n---\n<Shared />"),
      )
      .unwrap();
  });
  (0..20).for_each(|i| {
    cache.compile_and_insert(format!("u_{i}.cordis"), "<p>unrelated</p>").unwrap();
  });
  (0..10).for_each(|i| {
    cache.remove_path(format!("p_{i}.cordis"));
  });
  cache.compile_and_insert("shared.cordis", "<span>v1</span>").unwrap();
  assert!(cache.reload_source("shared.cordis", "<span>v2</span>").unwrap().1.len() > 50);
  cache.compile_and_insert("p_extra.cordis", "---\nimport Late from './late_dep.cordis'\n---\n<Late />").unwrap();
  (0..300).for_each(|i| {
    cache.intern_path(format!("evict_noise_{i}.cordis"));
  });
  cache.compile_and_insert("late_dep.cordis", "<b>v1</b>").unwrap();
  assert!(cache.reload_source("late_dep.cordis", "<b>v2</b>").unwrap().1.len() >= 2);
  let svc = Arc::new(TemplateService::with_config(TemplateConfig { render_options: no_nonce_opts(), max_scoped_per_shard: 4, ..Default::default() }));
  register_templates(&svc, &["child.cordis", "<span>v0</span>", "root.cordis", "---\nimport Child from './child.cordis'\n---\n<div data-v=\"v0\"><Child /></div>"]);
  (0..8).for_each(|i| {
    svc.register_template(format!("ns{i}/page.cordis"), &format!("<p>ns{i}-v0</p>")).unwrap();
  });
  let (start, done) = (Arc::new(std::sync::Barrier::new(6)), Arc::new(AtomicBool::new(false)));
  let mut readers: Vec<_> = (0..4)
    .map(|_| {
      let (s, b, d) = (Arc::clone(&svc), Arc::clone(&start), Arc::clone(&done));
      std::thread::spawn(move || {
        let props = HashMap::new();
        b.wait();
        while !d.load(Ordering::Acquire) {
          let html = s.render("root.cordis", &props).unwrap().html;
          let (a, c) = (html.find("data-v=\"").unwrap() + 8, html.find("<span>").unwrap() + 6);
          assert_eq!(&html[a..a + html[a..].find('"').unwrap()], &html[c..c + html[c..].find('<').unwrap()], "torn snapshot: {html}");
        }
      })
    })
    .collect();
  let (s, b, d) = (Arc::clone(&svc), Arc::clone(&start), Arc::clone(&done));
  readers.push(std::thread::spawn(move || {
    let (props, mut idx) = (HashMap::new(), 0usize);
    b.wait();
    while !d.load(Ordering::Acquire) {
      let _ = s.render_context().unwrap();
      assert!(s.render(format!("ns{}/page.cordis", idx % 8), &props).unwrap().html.starts_with(&format!("<p>ns{}-v", idx % 8)));
      idx = idx.wrapping_add(1);
    }
  }));
  let cache_arc = svc.cache();
  start.wait();
  for v in 1..=200 {
    {
      let mut g = cache_arc.write().unwrap();
      g.compile_and_insert("child.cordis", &format!("<span>v{v}</span>")).unwrap();
      g.compile_and_insert("root.cordis", &format!("---\nimport Child from './child.cordis'\n---\n<div data-v=\"v{v}\"><Child /></div>")).unwrap();
    }
    if v % 25 == 0 {
      svc.register_template(format!("ns{}/page.cordis", v % 8), &format!("<p>ns{}-v{v}</p>", v % 8)).unwrap();
    }
    std::thread::yield_now();
  }
  done.store(true, Ordering::Release);
  readers.into_iter().for_each(|r| r.join().unwrap());
  assert_eq!(svc.render("root.cordis", &HashMap::new()).unwrap().html, "<div data-v=\"v200\"><span>v200</span></div>");
  let (default_svc, clamped, custom) = (
    TemplateService::new(),
    TemplateService::with_config(TemplateConfig { max_concurrent_renders: 0, render_permit_timeout: Duration::ZERO, ..Default::default() }),
    TemplateService::with_config(TemplateConfig { max_concurrent_renders: 4, render_permit_timeout: Duration::from_millis(750), ..Default::default() }),
  );
  assert_eq!(
    (
      default_svc.max_concurrent_renders(),
      default_svc.render_permit_timeout(),
      clamped.max_concurrent_renders(),
      clamped.render_permit_timeout(),
      custom.max_concurrent_renders(),
      custom.render_permit_timeout(),
      TemplateError::Overloaded.redacted_message(),
      TemplateError::Overloaded.to_string().as_str()
    ),
    (cordis_template::DEFAULT_MAX_CONCURRENT_RENDERS, cordis_template::DEFAULT_RENDER_PERMIT_TIMEOUT, 1, Duration::ZERO, 4, Duration::from_millis(750), "TEMPLATE_OVERLOADED", "TEMPLATE_OVERLOADED")
  );
}

#[tokio::test]
async fn sharded_resolved_cache_invalidation_bounded_eviction_and_all_hot_clock_cap() {
  let (app, svc) = start_template_service_with_config(TemplateConfig { max_artifacts: 512, max_scoped_per_shard: 2, ..Default::default() }).await;
  for i in 0..128 {
    svc.register_template(format!("p_{i}.cordis"), &format!("<p>v1-{i}</p>")).unwrap();
    assert_eq!(svc.render(format!("p_{i}.cordis"), &HashMap::new()).unwrap().html, format!("<p>v1-{i}</p>"));
  }
  let ctx_before = svc.render_context_for("p_0.cordis").unwrap();
  svc.register_template("p_1.cordis", "<p>v2-1</p>").unwrap();
  assert!(svc.render("p_1.cordis", &HashMap::new()).unwrap().html == "<p>v2-1</p>" && Arc::ptr_eq(&ctx_before.components, &svc.render_context_for("p_0.cordis").unwrap().components));
  for i in 0..32 {
    let ns = format!("tenant_{i}");
    svc.register_template(format!("{ns}/page.cordis"), &format!("<b>{i}</b>")).unwrap();
    assert_eq!(call_path(&scoped_service(&app, &ns).1, "page.cordis").unwrap().html, format!("<b>{i}</b>"));
  }
  assert!(svc.cache().read().unwrap().scoped_resolved_max_shard_len() <= 2);
  let mut cache = TemplateCache::new();
  cache.set_max_artifacts(128);
  for i in 0..128 {
    cache.compile_and_insert(format!("hot/{i}.cordis"), &format!("<i>{i}</i>")).unwrap();
  }
  assert!((0..128).all(|i| cache.get_by_path(format!("hot/{i}.cordis")).is_some()));
  for i in 0..256 {
    cache.compile_and_insert(format!("churn/{i}.cordis"), &format!("<u>{i}</u>")).unwrap();
    assert!(cache.artifact_count() <= 128 && cache.entry_count() <= 128);
  }
  cache.set_max_artifacts(1);
  assert!(cache.artifact_count() <= 1 && cache.ledger().verify().is_ok());
}

fn with_concurrent_scoped_readers(svc: &cordis_core::Scoped<TemplateService>, scoped: &cordis_core::Scoped<TemplateService>, path: &str, rel: &str, allow_not_found: bool, writer: impl FnOnce()) {
  let (start, stop) = (Arc::new(std::sync::Barrier::new(5)), Arc::new(AtomicBool::new(false)));
  let readers: Vec<_> = (0..4)
    .map(|tid| {
      let (s, sc, p, r_path, b, st) = (svc.clone(), scoped.clone(), path.to_owned(), rel.to_owned(), Arc::clone(&start), Arc::clone(&stop));
      std::thread::spawn(move || {
        let empty = HashMap::new();
        b.wait();
        while !st.load(Ordering::Acquire) {
          match if tid % 2 == 0 { s.render(&p, &empty) } else { call_path(&sc, &r_path) } {
            Ok(resp) => assert!(!resp.html.is_empty(), "concurrent reader observed empty html for `{p}`"),
            Err(TemplateError::Cache(_)) if allow_not_found => {}
            Err(other) => panic!("unexpected concurrent reader error for `{p}` (allow_not_found={allow_not_found}): {other:?}"),
          }
        }
      })
    })
    .collect();
  start.wait();
  writer();
  stop.store(true, Ordering::Release);
  readers.into_iter().for_each(|r| r.join().unwrap());
}

#[tokio::test]
async fn resolved_cache_insert_if_version_discards_stale_entries_on_reload_and_invalidation() {
  let (app, svc) = start_template_service_with_config(TemplateConfig { render_options: no_nonce_opts(), ..Default::default() }).await;
  let (_child, scoped) = scoped_service(&app, "tenant");
  register_templates(&svc, &["tenant/leaf.cordis", "<em>v0</em>", "tenant/page.cordis", "---\nimport Leaf from './leaf.cordis';\n---\n<div data-v=\"v0\"><Leaf /></div>"]);
  let cache_arc = svc.cache();
  for wave in 1..=20 {
    with_concurrent_scoped_readers(&svc, &scoped, "tenant/page.cordis", "page.cordis", false, || {
      for step in 0..10 {
        let tag = format!("w{wave}-s{step}");
        {
          let mut g = cache_arc.write().unwrap();
          g.compile_and_insert("tenant/leaf.cordis", &format!("<em>{tag}</em>")).unwrap();
          g.compile_and_insert("tenant/page.cordis", &format!("---\nimport Leaf from './leaf.cordis';\n---\n<div data-v=\"{tag}\"><Leaf /></div>")).unwrap();
        }
        std::thread::yield_now();
      }
    });
    let expected = format!("<div data-v=\"w{wave}-s9\"><em>w{wave}-s9</em></div>");
    assert_eq!((svc.render("tenant/page.cordis", &HashMap::new()).unwrap().html, call_path(&scoped, "page.cordis").unwrap().html), (expected.clone(), expected));
  }
  for round in 0..15 {
    let (path, rel) = (format!("tenant/ephemeral_{round}.cordis"), format!("ephemeral_{round}.cordis"));
    svc.register_template(&path, &format!("<p>r{round}</p>")).unwrap();
    with_concurrent_scoped_readers(&svc, &scoped, &path, &rel, true, || {
      std::thread::yield_now();
      cache_arc.write().unwrap().remove_path(&path);
    });
    assert!(matches!(svc.render(&path, &HashMap::new()), Err(TemplateError::Cache(_))) && matches!(call_path(&scoped, &rel), Err(TemplateError::Cache(_))));
  }
  assert!(cache_arc.read().unwrap().ledger().verify().is_ok());
  app.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn set_max_scoped_shrink_evicts_excess_and_preserves_invariants() {
  let (app, svc) = start_template_service_with_config(TemplateConfig { max_artifacts: 64, max_scoped_per_shard: 16, ..Default::default() }).await;
  svc.register_template("a/b/c/d/e/f/page.cordis", "<p>nested-ok</p>").unwrap();
  let scopes =
    [("a", "b/c/d/e/f/page.cordis"), ("a/b", "c/d/e/f/page.cordis"), ("a/b/c", "d/e/f/page.cordis"), ("a/b/c/d", "e/f/page.cordis"), ("a/b/c/d/e", "f/page.cordis"), ("a/b/c/d/e/f", "page.cordis")];
  for &(ns, rel) in &scopes {
    assert_eq!(call_path(&scoped_service(&app, ns).1, rel).unwrap().html, "<p>nested-ok</p>");
  }
  let cache_arc = svc.cache();
  assert_eq!(cache_arc.read().unwrap().scoped_resolved_max_shard_len(), 6);
  for (cap, exp) in [(2, 2), (0, 1)] {
    cache_arc.write().unwrap().set_max_scoped(cap);
    assert_eq!(cache_arc.read().unwrap().scoped_resolved_max_shard_len(), exp);
  }
  for &(ns, rel) in &scopes {
    assert!(call_path(&scoped_service(&app, ns).1, rel).unwrap().html == "<p>nested-ok</p>" && cache_arc.read().unwrap().scoped_resolved_max_shard_len() <= 1);
  }
  assert!(cache_arc.read().unwrap().ledger().verify().is_ok());
  app.fiber().dispose().await.unwrap();
}

#[test]
fn resolved_cache_per_shard_isolation_and_delta_all_patching() {
  let svc = TemplateService::new();
  register_templates(
    &svc,
    &[
      "graph_a/leaf.cordis", "<em>A</em>", "graph_a/page.cordis", "---\nimport LeafA from './leaf.cordis';\n---\n<main><LeafA /></main>", "graph_b/leaf.cordis", "<span>B0</span>",
      "graph_b/page.cordis", "---\nimport LeafB from './leaf.cordis';\n---\n<section><LeafB /></section>", "graph_b/solo.cordis", "<p>solo0</p>",
    ],
  );
  let (a_before, all_before) = (svc.render_context_for("graph_a/page.cordis").unwrap(), svc.render_context().unwrap());
  for i in 1..=8 {
    svc.register_template("graph_b/solo.cordis", &format!("<p>solo{i}</p>")).unwrap();
  }
  assert!(Arc::ptr_eq(&a_before.components, &svc.render_context_for("graph_a/page.cordis").unwrap().components) && Arc::ptr_eq(&all_before.components, &svc.render_context().unwrap().components));
  svc.register_template("graph_b/leaf.cordis", "<span>B1</span>").unwrap();
  assert!(Arc::ptr_eq(&a_before.components, &svc.render_context_for("graph_a/page.cordis").unwrap().components));
  assert_eq!(cordis_template::render_to_string(&svc.get_by_path("graph_b/page.cordis").unwrap(), &HashMap::new(), &svc.render_context().unwrap()).unwrap(), "<section><span>B1</span></section>");
  svc.register_template("graph_b/page.cordis", "<section>no-import</section>").unwrap();
  let all_after_drop = svc.render_context().unwrap();
  assert!(!all_after_drop.components.contains_key("LeafB") && all_after_drop.components.contains_key("LeafA"));
  for src in ["<p>static</p>", "<p>{host_fn()}</p>", "{#each items as x}<li>{x}</li>{/each}", "---\nimport Card from './card.cordis';\n---\n<Card><p>{name}</p></Card>"] {
    let tpl = compile(src);
    assert_eq!(cordis_template::CompiledTemplate::from_postcard(&tpl.to_postcard().unwrap()).unwrap(), tpl, "postcard round-trip mismatch for `{src}`");
  }
  let big = "x".repeat(20 * 1024);
  for src in [format!("{{#if show}}<div>{big}</div>{{/if}}"), format!("<slot>{big}</slot>"), format!("<Card><p>{big}</p></Card>")] {
    let tpl = compile(&src);
    assert!(tpl.estimated_size > 16 * 1024);
    let mut spoofed = tpl.clone();
    spoofed.estimated_size = 1;
    assert_eq!(cordis_template::CompiledTemplate::from_postcard(&spoofed.to_postcard().unwrap()).unwrap().estimated_size, tpl.estimated_size);
  }
  let svc2 = TemplateService::new();
  svc2.register_template("comp/item.cordis", "<span>v0</span>").unwrap();
  for i in 0..80 {
    svc2.register_template(format!("pages/p{i}.cordis"), &format!("<p>p{i}-v0</p>")).unwrap();
  }
  let rc_before = svc2.render_context().unwrap();
  for i in 0..80 {
    svc2.register_template(format!("pages/p{i}.cordis"), &format!("<p>p{i}-v1</p>")).unwrap();
    assert_eq!(svc2.render(format!("pages/p{i}.cordis"), &HashMap::new()).unwrap().html, format!("<p>p{i}-v1</p>"));
  }
  let (rc_after, tpl0) = (svc2.render_context().unwrap(), svc2.get_by_path("pages/p0.cordis").unwrap());
  assert_eq!(
    (cordis_template::render_to_string(&tpl0, &HashMap::new(), &rc_before).unwrap(), cordis_template::render_to_string(&tpl0, &HashMap::new(), &rc_after).unwrap()),
    ("<p>p0-v1</p>".into(), "<p>p0-v1</p>".into())
  );
  let (exact_len, tpl, mut ctx) = ("<p>0123456789</p>".len(), compile("<p>0123456789</p>"), RenderContext::new());
  ctx.options.max_output_bytes = Some(exact_len);
  assert_eq!(cordis_template::render_to_string(&tpl, &HashMap::new(), &ctx).unwrap(), "<p>0123456789</p>");
  ctx.options.max_output_bytes = Some(exact_len - 1);
  assert!(matches!(cordis_template::render_to_string(&tpl, &HashMap::new(), &ctx), Err(TemplateError::Render(ref m)) if m.contains("max_output_bytes")));
  let mut cfg = TemplateConfig::default();
  cfg.render_options.max_output_bytes = Some(exact_len);
  let svc3 = TemplateService::with_config(cfg);
  svc3.register_template("pages/msg.cordis", "<p>{msg}</p>").unwrap();
  assert_eq!(svc3.render("pages/msg.cordis", &props([("msg", "0123456789".into())])).unwrap().html, "<p>0123456789</p>");
  assert!(matches!(svc3.render("pages/msg.cordis", &props([("msg", "0123456789a".into())])), Err(TemplateError::Render(ref m)) if m.contains("max_output_bytes")));
}

#[test]
fn config_schema_validates_render_options_and_limits_in_sync_with_template_config() {
  use cordis_spec::{ConfigObject, ConfigValue};
  use cordis_ssr::{ErrorMode, NoncePolicy, StreamingMode};
  use serde_json::{Value, json};
  fn to_cv(v: &Value) -> ConfigValue {
    match v {
      Value::Null => ConfigValue::Null,
      Value::Bool(b) => ConfigValue::Bool(*b),
      Value::Number(n) => n.as_i64().map_or_else(|| ConfigValue::Float(n.as_f64().unwrap()), ConfigValue::Int),
      Value::String(s) => ConfigValue::String(s.clone()),
      Value::Array(arr) => ConfigValue::Array(arr.iter().map(to_cv).collect()),
      Value::Object(map) => ConfigValue::Object(map.iter().fold(ConfigObject::with_capacity(map.len()), |mut o, (k, val)| {
        o.insert(k.clone(), to_cv(val));
        o
      })),
    }
  }
  let schema = cordis_template::config_schema();
  let parse = |v: Value| -> TemplateConfig {
    schema.validate(&to_cv(&v)).unwrap();
    serde_json::from_value(v).unwrap()
  };
  let assert_rejects = |payload: Value, field: &str, serde_needles: &[&str], require_field_in_serde: bool| {
    let (se, de) = (schema.validate(&to_cv(&payload)).unwrap_err().to_string(), serde_json::from_value::<TemplateConfig>(payload).err().expect("expected serde error").to_string());
    assert!(se.contains(field) && serde_needles.iter().any(|n| de.contains(n)) && (!require_field_in_serde || de.contains(field)), "field `{field}`: schema=`{se}`, serde=`{de}`");
  };
  let def_cfg = parse(json!({}));
  assert!(def_cfg.auto_detect_bots);
  let cfg = parse(json!({
    "max_fuel": 50_000, "max_depth": 16, "max_loop_iterations": 1_000, "max_allocations": 2_048,
    "max_artifacts": 128, "max_source_bytes": 65_536, "max_scoped_per_shard": 32, "max_concurrent_renders": 8, "render_permit_timeout_ms": 0, "auto_detect_bots": false,
    "render_options": { "nonce_policy": "disabled", "error_mode": "strict", "streaming_mode": "in_order", "boundary_timeout_ms": 250, "render_timeout_ms": 1_500, "max_output_bytes": 1_048_576, "max_suspense_boundaries": 16, "emit_link_headers": true, "bootstrap_scripts": ["/assets/runtime.js", "/assets/app.js"], "bootstrap_modules": ["/assets/entry.mjs"] }
  }));
  let r = &cfg.render_options;
  assert_eq!(
    (
      cfg.limits.max_fuel, cfg.limits.max_depth, cfg.limits.max_loop_iterations, cfg.limits.max_allocations, cfg.max_artifacts, cfg.max_source_bytes, cfg.max_scoped_per_shard,
      cfg.max_concurrent_renders, cfg.render_permit_timeout, cfg.auto_detect_bots,
    ),
    (50_000, 16, 1_000, 2_048, 128, 65_536, 32, 8, Duration::ZERO, false)
  );
  assert_eq!(
    (r.nonce_policy, r.error_mode, r.streaming_mode, r.boundary_timeout, r.render_timeout, r.max_output_bytes, r.max_suspense_boundaries, r.emit_link_headers),
    (NoncePolicy::Disabled, ErrorMode::Strict, StreamingMode::InOrder, Some(Duration::from_millis(250)), Some(Duration::from_millis(1_500)), Some(1_048_576), Some(16), true)
  );
  assert_eq!(r.bootstrap_scripts, vec![BootstrapScript::new("/assets/runtime.js"), BootstrapScript::new("/assets/app.js")]);
  assert_eq!(r.bootstrap_modules, vec![BootstrapScript::new("/assets/entry.mjs")]);
  let z = parse(
    json!({ "render_permit_timeout_ms": 0, "render_options": { "boundary_timeout_ms": 0, "render_timeout_ms": 0, "emit_link_headers": false, "bootstrap_scripts": [], "bootstrap_modules": [] } }),
  );
  assert_eq!((z.render_options.boundary_timeout, z.render_options.render_timeout, z.render_options.emit_link_headers), (None, None, false));
  assert!(z.render_options.bootstrap_scripts.is_empty() && z.render_options.bootstrap_modules.is_empty());
  for (k, v, ok) in
    [("nonce_policy", "per_request", true), ("nonce_policy", "per-request", true), ("nonce_policy", "perrequest", true), ("nonce_policy", "disabled", false), ("nonce_policy", "none", false)]
  {
    assert_eq!(parse(json!({ "render_options": { k: v } })).render_options.nonce_policy == NoncePolicy::PerRequest, ok);
  }
  for (v, e) in [("fallback", ErrorMode::Fallback), ("strict", ErrorMode::Strict)] {
    assert_eq!(parse(json!({ "render_options": { "error_mode": v } })).render_options.error_mode, e);
  }
  for (v, is_ooo) in [("out_of_order", true), ("out-of-order", true), ("outoforder", true), ("in_order", false), ("in-order", false), ("inorder", false)] {
    assert_eq!(parse(json!({ "render_options": { "streaming_mode": v } })).render_options.streaming_mode == StreamingMode::OutOfOrder, is_ooo);
  }
  // Trimmed and mixed-case/uppercase enum strings are accepted by serde TryFrom deserialization.
  for (v, expected) in [(" PER-REQUEST ", NoncePolicy::PerRequest), ("\tDisabled\n", NoncePolicy::Disabled), (" NONE ", NoncePolicy::Disabled)] {
    let parsed: TemplateConfig = serde_json::from_value(json!({ "render_options": { "nonce_policy": v } })).unwrap();
    assert_eq!(parsed.render_options.nonce_policy, expected);
  }
  for (v, expected) in [(" STRICT ", ErrorMode::Strict), (" Fallback ", ErrorMode::Fallback)] {
    let parsed: TemplateConfig = serde_json::from_value(json!({ "render_options": { "error_mode": v } })).unwrap();
    assert_eq!(parsed.render_options.error_mode, expected);
  }
  for (v, expected) in [(" IN-ORDER ", StreamingMode::InOrder), (" Out_Of_Order ", StreamingMode::OutOfOrder), (" InOrder ", StreamingMode::InOrder)] {
    let parsed: TemplateConfig = serde_json::from_value(json!({ "render_options": { "streaming_mode": v } })).unwrap();
    assert_eq!(parsed.render_options.streaming_mode, expected);
  }
  let (var_n, u64_n, fld_n, nz_n) = (&["invalid"][..], &["invalid value", "expected u64"][..], &["unknown field", "invalid type"][..], &[">= 1"][..]);
  [("nonce_policy", "static"), ("error_mode", "lenient"), ("streaming_mode", "buffered")].into_iter().for_each(|(f, v)| assert_rejects(json!({ "render_options": { f: v } }), f, var_n, true));
  assert_rejects(json!({ "render_permit_timeout_ms": -1 }), "render_permit_timeout_ms", u64_n, false);
  ["boundary_timeout_ms", "render_timeout_ms"].into_iter().for_each(|f| assert_rejects(json!({ "render_options": { f: -1 } }), f, u64_n, false));
  assert_rejects(json!({ "unknown_top_level": 1 }), "unknown_top_level", fld_n, true);
  assert_rejects(json!({ "render_options": { "unknown_render_opt": true } }), "unknown_render_opt", fld_n, true);
  assert_rejects(json!({ "auto_detect_bots": "yes" }), "auto_detect_bots", fld_n, false);
  assert_rejects(json!({ "render_options": { "emit_link_headers": "yes" } }), "emit_link_headers", fld_n, false);
  for f in ["bootstrap_scripts", "bootstrap_modules"] {
    assert_rejects(json!({ "render_options": { f: "/app.js" } }), f, fld_n, false);
    assert_rejects(json!({ "render_options": { f: [123] } }), f, fld_n, false);
  }
  ["max_fuel", "max_depth", "max_loop_iterations", "max_allocations", "max_artifacts", "max_source_bytes", "max_scoped_per_shard", "max_concurrent_renders"]
    .into_iter()
    .for_each(|f| assert_rejects(json!({ f: 0 }), f, nz_n, true));
  ["max_output_bytes", "max_suspense_boundaries"].into_iter().for_each(|f| assert_rejects(json!({ "render_options": { f: 0 } }), f, nz_n, true));
}

#[tokio::test]
async fn single_async_slot_zero_budget_and_stream_permit_release() {
  let (tpl, mk_ctx) = (compile(r#"<div>0123456789<slot name="feed" /></div>"#), || {
    let polls = Arc::new(AtomicUsize::new(0));
    let p = Arc::clone(&polls);
    (
      RenderContext::new().with_async_slot("feed", move || {
        let p = Arc::clone(&p);
        async move {
          p.fetch_add(1, Ordering::SeqCst);
          Ok("<p>ready</p>".into())
        }
      }),
      polls,
    )
  });
  let (mut ctx, polls_zero) = mk_ctx();
  (ctx.options.render_timeout, ctx.options.error_mode) = (Some(Duration::ZERO), cordis_ssr::ErrorMode::Strict);
  assert!(matches!(render_to_string_async(&tpl, &HashMap::new(), &ctx).await, Err(TemplateError::Render(ref m)) if m.contains("timed out")));
  ctx.options.error_mode = cordis_ssr::ErrorMode::Fallback;
  let zero_fb = render_to_string_async(&tpl, &HashMap::new(), &ctx).await.unwrap();
  assert!(zero_fb.contains("data-cordis-error-digest=\"") && zero_fb.contains("This section is temporarily unavailable.") && polls_zero.load(Ordering::SeqCst) == 0, "{zero_fb}");
  ctx.options.error_redaction = cordis_ssr::ErrorRedaction::Expose;
  assert!(render_to_string_async(&tpl, &HashMap::new(), &ctx).await.unwrap().contains(cordis_ssr::FALLBACK) && polls_zero.load(Ordering::SeqCst) == 0);
  let (mut lim_ctx, polls_limit) = mk_ctx();
  lim_ctx.options.max_output_bytes = Some(8);
  assert!(matches!(render_to_string_async(&tpl, &HashMap::new(), &lim_ctx).await, Err(TemplateError::Render(ref m)) if m.contains("max_output_bytes")) && polls_limit.load(Ordering::SeqCst) == 0);
  use futures_util::StreamExt as _;
  let mut cfg = TemplateConfig { max_concurrent_renders: 1, ..TemplateConfig::default() };
  cfg.render_options.max_output_bytes = Some(4);
  let svc = TemplateService::with_config(cfg);
  svc.register_template("pages/err.cordis", "<div>hello world</div>").unwrap();
  let mut stream = svc.render_stream("pages/err.cordis", &HashMap::new()).unwrap();
  assert_eq!(svc.try_acquire_render_permit().unwrap_err(), TemplateError::Overloaded);
  let mut saw_err = false;
  while let Some(item) = stream.next().await {
    if let Err(e) = item {
      assert!(e.to_string().contains("max output bytes"));
      saw_err = true;
      break;
    }
  }
  assert!(saw_err && svc.try_acquire_render_permit().is_ok());
  drop(stream);
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use std::path::Path;
  use std::sync::RwLock;

  use cordis_fs::{Fs, WatchEventKind};
  use cordis_template::{TemplateWatchEviction, TemplateWatchOptions, is_template_path};
  use tokio::sync::Notify;

  use super::*;
  use crate::{MemWatcherHarness, TempDir, attach_ready_watcher, wait_until_notified};

  fn assert_paths(cache: &RwLock<TemplateCache>, present: &[&str], absent: &[&str]) {
    let c = cache.read().unwrap();
    assert!(present.iter().all(|p| c.get_by_path(p).is_some()) && absent.iter().all(|p| c.get_by_path(p).is_none()));
  }

  #[tokio::test]
  async fn watcher_paths_prefix_index_virtual_urls_symlinks_and_real_fs() {
    for (p, ok) in [("a.cordis", true), ("B.ASTRO", true), ("c.html", false), ("noext", false)] {
      assert_eq!(is_template_path(Path::new(p)), ok);
    }
    let cache = Arc::new(RwLock::new(TemplateCache::new()));
    insert_templates(
      &mut cache.write().unwrap(),
      &[
        "/root/a.cordis", "<p>a</p>", "/root/sub/leaf.cordis", "<p>l</p>", "/root/sub/parent.cordis", "---\nimport L from './leaf.cordis';\n---\n<L />", "/root/my dir/spaced.cordis", "<p>s</p>",
        "rel.cordis", "<p>r</p>", "/other/keep.cordis", "<p>k</p>",
      ],
    );
    let harness = MemWatcherHarness::new("mem:///root", Arc::clone(&cache));
    harness.emit("mem:///root/unrelated.txt", WatchEventKind::Any);
    assert!(harness.take_events().is_empty());
    harness.emit("mem:///root/my%20dir/spaced.cordis", WatchEventKind::Modify);
    assert_eq!(harness.take_events().len(), 1);
    assert_paths(&cache, &[], &["/root/my dir/spaced.cordis"]);
    harness.emit("mem:///root/sub", WatchEventKind::RemoveDir);
    assert_eq!(harness.take_events().len(), 1);
    assert_paths(&cache, &["/root/a.cordis", "/other/keep.cordis"], &["/root/sub/leaf.cordis", "/root/sub/parent.cordis"]);
    harness.emit("mem:///root", WatchEventKind::RemoveDir);
    assert_paths(&cache, &["/other/keep.cordis"], &["/root/a.cordis", "rel.cordis"]);
    let (dir, fs_cache, notify, seen, fs) = (TempDir::new("tpl-watch"), Arc::new(RwLock::new(TemplateCache::new())), Arc::new(Notify::new()), Arc::new(AtomicUsize::new(0)), Fs::new());
    let file = dir.path().join("page.cordis");
    std::fs::write(&file, "<p>v1</p>").unwrap();
    fs_cache.write().unwrap().compile_and_insert(&file, "<p>v1</p>").unwrap();
    let (n_cl, s_cl) = (Arc::clone(&notify), Arc::clone(&seen));
    let _mount = fs.mount("file://", Arc::new(cordis_fs::LocalFs::new())).unwrap();
    let _watcher = attach_ready_watcher(
      &fs,
      url::Url::from_directory_path(dir.path()).unwrap(),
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
    #[cfg(unix)]
    {
      use cordis_fs::{WatchEvent, WatchOptions, Watcher};
      use cordis_template::TemplateWatcher;
      use std::os::unix::fs::symlink;
      let sym_dir = TempDir::new("tpl-symlink");
      let (real_root, other_root, link_root) = (sym_dir.path().join("real"), sym_dir.path().join("other"), sym_dir.path().join("link"));
      let real_sub = real_root.join("sub");
      std::fs::create_dir_all(&real_sub).unwrap();
      std::fs::create_dir_all(&other_root).unwrap();
      std::fs::write(real_sub.join("page.cordis"), "<p>v1</p>").unwrap();
      symlink(&real_root, &link_root).unwrap();
      let canonical_root = std::fs::canonicalize(&real_root).unwrap();
      let (canonical_file, symlink_file, unrelated_file) = (canonical_root.join("sub/page.cordis"), link_root.join("sub/page.cordis"), other_root.join("keep.cordis"));
      let seed_sym = |c: &mut TemplateCache| {
        for (p, s) in [(Path::new("sub/page.cordis"), "<p>rel</p>"), (symlink_file.as_path(), "<p>link</p>"), (canonical_file.as_path(), "<p>canon</p>"), (unrelated_file.as_path(), "<p>keep</p>")] {
          c.compile_and_insert(p, s).unwrap();
        }
      };
      let (sym_cache, sym_notify, link_url) = (Arc::new(RwLock::new(TemplateCache::new())), Arc::new(Notify::new()), url::Url::from_directory_path(&link_root).unwrap());
      seed_sym(&mut sym_cache.write().unwrap());
      let sym_notify_cb = Arc::clone(&sym_notify);
      let sym_watcher = attach_ready_watcher(&fs, link_url.clone(), Arc::clone(&sym_cache), Arc::new(move |_| sym_notify_cb.notify_waiters()), "symlink watcher").await;
      std::fs::write(&canonical_file, "<p>v2</p>").unwrap();
      let sym_evicted = || {
        let c = sym_cache.read().unwrap();
        c.get_by_path("sub/page.cordis").is_none() && c.get_by_path(&symlink_file).is_none() && c.get_by_path(&canonical_file).is_none()
      };
      wait_until_notified(&sym_notify, Duration::from_secs(5), sym_evicted, "expected symlink watcher invalidation").await;
      assert!(sym_cache.read().unwrap().get_by_path(&unrelated_file).is_some());
      sym_watcher.dispose();
      let overflow_watcher = Arc::new(Watcher::new(link_url.clone(), WatchOptions::default()));
      let _overflow_tpl = TemplateWatcher::attach(Arc::clone(&overflow_watcher), Arc::clone(&sym_cache), None);
      for event_url in [link_url, url::Url::from_directory_path(&canonical_root).unwrap()] {
        seed_sym(&mut sym_cache.write().unwrap());
        overflow_watcher.emit_event(WatchEvent { url: event_url, kind: WatchEventKind::Any, from_url: None });
        assert!(sym_evicted() && sym_cache.read().unwrap().get_by_path(&unrelated_file).is_some());
      }
    }
  }

  #[tokio::test(start_paused = true)]
  async fn template_service_acquire_render_permit_timeout_and_release() {
    let svc = Arc::new(TemplateService::with_config(TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::from_secs(5), ..Default::default() }));
    let (held, err) = (svc.acquire_render_permit().await.unwrap(), svc.acquire_render_permit().await.unwrap_err());
    assert_eq!((&err, err.redacted_message()), (&TemplateError::Overloaded, "TEMPLATE_OVERLOADED"));
    let started = Arc::new(Notify::new());
    let (s_bg, st_bg) = (Arc::clone(&svc), Arc::clone(&started));
    let waiter = tokio::spawn(async move {
      st_bg.notify_one();
      s_bg.acquire_render_permit().await
    });
    tokio::time::timeout(Duration::from_secs(5), started.notified()).await.unwrap();
    tokio::time::advance(Duration::from_millis(10)).await;
    assert!(!waiter.is_finished());
    drop(held);
    drop(tokio::time::timeout(Duration::from_secs(5), waiter).await.unwrap().unwrap().unwrap());
  }

  #[tokio::test]
  async fn direct_service_render_and_stream_enforce_max_concurrent_renders() {
    let svc_fast = TemplateService::with_config(TemplateConfig { max_concurrent_renders: 2, render_permit_timeout: Duration::ZERO, ..Default::default() });
    let (p1, p2) = (svc_fast.acquire_render_permit().await.unwrap(), svc_fast.acquire_render_permit().await.unwrap());
    let err = svc_fast.acquire_render_permit().await.unwrap_err();
    assert_eq!((&err, err.redacted_message()), (&TemplateError::Overloaded, "TEMPLATE_OVERLOADED"));
    drop(p1);
    drop((p2, svc_fast.acquire_render_permit().await.unwrap()));
    let (app, svc) = start_template_service_with_config(TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::ZERO, ..Default::default() }).await;
    svc.register_template("ns/p.cordis", "<p>hello</p>").unwrap();
    let (_, scoped) = scoped_service(&app, "ns");
    let (empty, mut stream1) = (HashMap::new(), svc.render_stream("ns/p.cordis", &HashMap::new()).unwrap());
    // Active TemplateStream owns its render permit until finished or dropped.
    assert_eq!(svc.render("ns/p.cordis", &empty), Err(TemplateError::Overloaded));
    assert_eq!(collect_stream(&mut stream1).await, "<p>hello</p>");
    assert_eq!(
      (
        svc.render("ns/p.cordis", &empty).unwrap().html,
        svc.render_with_cancel("ns/p.cordis", &empty, None).unwrap().html,
        TemplateService::call_with_cancel(&scoped, TemplateRequest { path: "p.cordis".into(), props: empty.clone() }, None).unwrap().html
      ),
      ("<p>hello</p>".into(), "<p>hello</p>".into(), "<p>hello</p>".into())
    );
    drop(stream1);
    let held = svc.acquire_render_permit().await.unwrap();
    assert_eq!(
      (
        svc.render("ns/p.cordis", &empty),
        svc.render_with_cancel("ns/p.cordis", &empty, None),
        TemplateService::call_with_cancel(&scoped, TemplateRequest { path: "p.cordis".into(), props: empty.clone() }, None)
      ),
      (Err(TemplateError::Overloaded), Err(TemplateError::Overloaded), Err(TemplateError::Overloaded))
    );
    assert!(matches!(svc.render_stream("ns/p.cordis", &empty), Err(TemplateError::Overloaded)));
    drop(held);
    assert_eq!(svc.render("ns/p.cordis", &empty).unwrap().html, "<p>hello</p>");
    let (entered, release) = (Arc::new(std::sync::Barrier::new(2)), Arc::new(std::sync::Barrier::new(2)));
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
    assert!(svc.render("ns/p.cordis", &empty) == Err(TemplateError::Overloaded) && matches!(svc.render_stream("ns/p.cordis", &empty), Err(TemplateError::Overloaded)));
    release.wait();
    assert!(handle.join().unwrap().unwrap().html == "<p>ok</p>" && svc.render("ns/p.cordis", &empty).unwrap().html == "<p>hello</p>");
    let cfg = TemplateConfig { max_concurrent_renders: 0, render_permit_timeout: Duration::ZERO, ..Default::default() };
    let svc0 = TemplateService::with_config(cfg.clone());
    svc0.register_template("p.cordis", "<p>clamped</p>").unwrap();
    let p0 = svc0.acquire_render_permit().await.unwrap();
    assert_eq!(
      (svc0.max_concurrent_renders(), svc0.try_acquire_render_permit().unwrap_err(), svc0.acquire_render_permit().await.unwrap_err(), svc0.render("p.cordis", &empty).unwrap_err()),
      (1, TemplateError::Overloaded, TemplateError::Overloaded, TemplateError::Overloaded)
    );
    assert!(matches!(svc0.render_stream("p.cordis", &empty), Err(TemplateError::Overloaded)));
    drop(p0);
    let stream0 = svc0.render_stream("p.cordis", &empty).unwrap();
    assert_eq!(svc0.render("p.cordis", &empty), Err(TemplateError::Overloaded));
    assert_eq!(collect_stream(stream0).await, "<p>clamped</p>");
    assert_eq!(svc0.render("p.cordis", &empty).unwrap().html, "<p>clamped</p>");
    #[cfg(feature = "server")]
    crate::assert_single_permit_route_contention(cfg, "/hold-zero", "hold_zero", "ok").await;
  }

  #[tokio::test]
  async fn bounded_waiting_maps_and_watcher_retargeting_and_gated_dir_events() {
    let mut cache = TemplateCache::new();
    cache.set_max_artifacts(2);
    let imports: String = (0..12).map(|i| format!("import M{i} from './m{i}.cordis';\n")).collect();
    cache.compile_and_insert("/app/parent.cordis", &format!("---\n{imports}---\n<p>parent</p>")).unwrap();
    assert!(
      cache.get_by_path("/app/parent.cordis").is_some()
        && cache.remove_path("/app/unrelated.cordis").is_empty()
        && !cache.remove_path("/app/m0.cordis").is_empty()
        && !cache.remove_path("/app/m11.cordis").is_empty()
        && cache.get_by_path("/app/parent.cordis").is_some()
    );
    let wcache = Arc::new(RwLock::new(TemplateCache::new()));
    {
      let mut c = wcache.write().unwrap();
      c.set_max_artifacts(2);
      c.compile_and_insert("/root/page.cordis", "---\nimport Sub from './sub/missing.cordis';\n---\n<Sub />").unwrap();
      (0..8).for_each(|i| {
        c.intern_path(format!("/root/churn/u{i}.cordis"));
      });
      assert!(c.get_by_path("/root/page.cordis").is_some());
    }
    let harness = MemWatcherHarness::new("mem:///root", Arc::clone(&wcache));
    [WatchEventKind::CreateDir, WatchEventKind::RemoveDir].into_iter().for_each(|k| harness.emit("mem:///root/unrelated_dir", k));
    assert!(harness.take_events().is_empty());
    assert_paths(&wcache, &["/root/page.cordis"], &[]);
    harness.emit("mem:///root/sub", WatchEventKind::CreateDir);
    assert_eq!(harness.take_events().iter().filter(|e| !e.invalidated.is_empty()).count(), 1);
    assert_paths(&wcache, &["/root/page.cordis"], &[]);
    {
      let mut c = wcache.write().unwrap();
      c.compile_and_insert("/root/page2.cordis", "---\nimport Missing from './missing2.cordis';\n---\n<Missing />").unwrap();
      (0..8).for_each(|i| {
        c.intern_path(format!("/root/churn2/u{i}.cordis"));
      });
    }
    harness.emit("mem:///root/missing2.cordis", WatchEventKind::Create);
    assert_eq!(harness.take_events().iter().filter(|e| !e.invalidated.is_empty()).count(), 1);
    assert_paths(&wcache, &["/root/page2.cordis"], &[]);
    #[cfg(unix)]
    {
      use cordis_fs::{WatchEvent, WatchOptions, Watcher};
      use cordis_template::TemplateWatcher;
      use std::os::unix::fs::symlink;
      let tmp = TempDir::new("tpl-retarget");
      let (target_a, target_b, link) = (tmp.path().join("target_a"), tmp.path().join("target_b"), tmp.path().join("link"));
      std::fs::create_dir_all(&target_a).unwrap();
      std::fs::create_dir_all(&target_b).unwrap();
      symlink(&target_a, &link).unwrap();
      let (canon_a, canon_b, link_url) = (std::fs::canonicalize(&target_a).unwrap(), std::fs::canonicalize(&target_b).unwrap(), url::Url::from_directory_path(&link).unwrap());
      let (scache, watcher) = (Arc::new(RwLock::new(TemplateCache::new())), Arc::new(Watcher::new(link_url.clone(), WatchOptions::default())));
      let _tw = TemplateWatcher::attach(Arc::clone(&watcher), Arc::clone(&scache), None);
      scache.write().unwrap().compile_and_insert(link.join("a.cordis"), "<p>a</p>").unwrap();
      watcher.emit_event(WatchEvent { url: url::Url::from_file_path(canon_a.join("a.cordis")).unwrap(), kind: WatchEventKind::Modify, from_url: None });
      assert!(scache.read().unwrap().get_by_path(link.join("a.cordis")).is_none());
      std::fs::remove_file(&link).unwrap();
      symlink(&target_b, &link).unwrap();
      {
        let mut g = scache.write().unwrap();
        g.compile_and_insert(link.join("b.cordis"), "<p>b</p>").unwrap();
        g.compile_and_insert(canon_b.join("b.cordis"), "<p>b2</p>").unwrap();
      }
      watcher.emit_event(WatchEvent { url: url::Url::from_file_path(canon_b.join("b.cordis")).unwrap(), kind: WatchEventKind::Modify, from_url: None });
      assert!(scache.read().unwrap().get_by_path(link.join("b.cordis")).is_none() && scache.read().unwrap().get_by_path(canon_b.join("b.cordis")).is_none());
      std::fs::remove_file(&link).unwrap();
      scache.write().unwrap().compile_and_insert(link.join("c.cordis"), "<p>c</p>").unwrap();
      watcher.emit_event(WatchEvent { url: link_url, kind: WatchEventKind::RemoveDir, from_url: None });
      assert!(scache.read().unwrap().get_by_path(link.join("c.cordis")).is_none());
    }
  }

  #[cfg(unix)]
  #[test]
  fn watcher_normal_root_skips_out_of_root_canonicalize_and_refreshes_on_root_or_ancestor() {
    use cordis_fs::{WatchEvent, WatchOptions, Watcher};
    use cordis_template::TemplateWatcher;
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new("tpl-normal-root-gate");
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let (normal_root, target_a, target_b, other_dir) = (base.join("normal"), base.join("target_a"), base.join("target_b"), base.join("other"));
    for d in [&normal_root, &target_a, &target_b, &other_dir] {
      std::fs::create_dir_all(d).unwrap();
    }
    let (base_url, normal_url) = (url::Url::from_directory_path(&base).unwrap(), url::Url::from_directory_path(&normal_root).unwrap());
    let (cache, events) = (Arc::new(RwLock::new(TemplateCache::new())), Arc::new(std::sync::Mutex::new(Vec::new())));
    let watcher = Arc::new(Watcher::new(base_url.clone(), WatchOptions::default()));
    let ev_sink = Arc::clone(&events);
    let _tw = TemplateWatcher::attach_with_options(
      Arc::clone(&watcher),
      Arc::clone(&cache),
      TemplateWatchOptions::new().with_root_dir(&normal_root),
      Some(Arc::new(move |inv| ev_sink.lock().unwrap().push(inv))),
    );

    // Silently swap the normal directory root to a symlink without emitting a root/ancestor event.
    // Because `cur` is `None` for a normal root, out-of-root non-template and template events must
    // NOT call `canonicalize_distinct`, so `target_a/a.cordis` must remain unseen as an in-root hit.
    std::fs::remove_dir(&normal_root).unwrap();
    symlink(&target_a, &normal_root).unwrap();
    cache.write().unwrap().compile_and_insert(normal_root.join("a.cordis"), "<p>a</p>").unwrap();
    for kind in [WatchEventKind::Create, WatchEventKind::Modify, WatchEventKind::Remove] {
      watcher.emit_event(WatchEvent { url: url::Url::from_file_path(other_dir.join("notes.txt")).unwrap(), kind, from_url: None });
      watcher.emit_event(WatchEvent { url: url::Url::from_file_path(target_a.join("notes.txt")).unwrap(), kind, from_url: None });
      watcher.emit_event(WatchEvent { url: url::Url::from_file_path(other_dir.join("other.cordis")).unwrap(), kind, from_url: None });
      watcher.emit_event(WatchEvent { url: url::Url::from_file_path(target_a.join("a.cordis")).unwrap(), kind, from_url: None });
    }
    assert!(events.lock().unwrap().is_empty(), "out-of-root events on normal root must not trigger canonicalize refresh");
    assert!(cache.read().unwrap().get_by_path(normal_root.join("a.cordis")).is_some());

    // A root event (`path == raw_root`) must refresh `canon_root` and detect the symlink replacement.
    watcher.emit_event(WatchEvent { url: normal_url, kind: WatchEventKind::CreateDir, from_url: None });
    events.lock().unwrap().clear();
    {
      let mut g = cache.write().unwrap();
      g.compile_and_insert(normal_root.join("b.cordis"), "<p>b</p>").unwrap();
      g.compile_and_insert(target_a.join("b.cordis"), "<p>b2</p>").unwrap();
    }
    watcher.emit_event(WatchEvent { url: url::Url::from_file_path(target_a.join("b.cordis")).unwrap(), kind: WatchEventKind::Modify, from_url: None });
    assert_eq!(events.lock().unwrap().len(), 1);
    assert!(cache.read().unwrap().get_by_path(normal_root.join("b.cordis")).is_none() && cache.read().unwrap().get_by_path(target_a.join("b.cordis")).is_none());

    // Verify ancestor event (`raw_root.starts_with(&path)`) also refreshes a normal root replaced by a symlink.
    let normal_root2 = base.join("normal2");
    std::fs::create_dir_all(&normal_root2).unwrap();
    let cache2 = Arc::new(RwLock::new(TemplateCache::new()));
    let watcher2 = Arc::new(Watcher::new(base_url.clone(), WatchOptions::default()));
    let _tw2 = TemplateWatcher::attach_with_options(Arc::clone(&watcher2), Arc::clone(&cache2), TemplateWatchOptions::new().with_root_dir(&normal_root2), None);
    std::fs::remove_dir(&normal_root2).unwrap();
    symlink(&target_b, &normal_root2).unwrap();
    cache2.write().unwrap().compile_and_insert(normal_root2.join("c.cordis"), "<p>c</p>").unwrap();
    watcher2.emit_event(WatchEvent { url: url::Url::from_file_path(target_b.join("c.cordis")).unwrap(), kind: WatchEventKind::Modify, from_url: None });
    assert!(cache2.read().unwrap().get_by_path(normal_root2.join("c.cordis")).is_some());
    watcher2.emit_event(WatchEvent { url: base_url, kind: WatchEventKind::Any, from_url: None });
    watcher2.emit_event(WatchEvent { url: url::Url::from_file_path(target_b.join("c.cordis")).unwrap(), kind: WatchEventKind::Modify, from_url: None });
    assert!(cache2.read().unwrap().get_by_path(normal_root2.join("c.cordis")).is_none());
  }

  #[tokio::test]
  async fn call_with_permit_and_cancel_enforces_single_permit_and_cancellation() {
    let (app, svc) = start_template_service_with_config(TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::ZERO, ..Default::default() }).await;
    let (_child, scoped) = scoped_service(&app, "tenant");
    svc.register_template("tenant/hello.cordis", "<p>hi {name}</p>").unwrap();
    let permit = svc.acquire_render_permit().await.unwrap();
    assert_eq!(svc.try_acquire_render_permit().unwrap_err(), TemplateError::Overloaded);
    let resp = TemplateService::call_with_permit_and_cancel(&scoped, TemplateRequest { path: "hello.cordis".into(), props: props([("name", "world".into())]) }, permit, None).unwrap();
    assert!(resp.html == "<p>hi world</p>" && svc.try_acquire_render_permit().is_ok());
    let permit2 = svc.acquire_render_permit().await.unwrap();
    assert_cancelled(TemplateService::call_with_permit_and_cancel(&scoped, TemplateRequest { path: "hello.cordis".into(), props: HashMap::new() }, permit2, Some(Arc::new(AtomicBool::new(true)))));
    assert!(svc.try_acquire_render_permit().is_ok());
    let cancel_mid = Arc::new(AtomicBool::new(false));
    let cancel_mid_cb = Arc::clone(&cancel_mid);
    svc.register_host_fn("trip_cancel", move |_| {
      cancel_mid_cb.store(true, Ordering::Release);
      Ok(TemplateValue::String("x".into()))
    });
    svc.register_template("tenant/mid.cordis", "{#each xs as x}{trip_cancel()}{/each}").unwrap();
    let permit3 = svc.acquire_render_permit().await.unwrap();
    assert_cancelled(TemplateService::call_with_permit_and_cancel(
      &scoped,
      TemplateRequest { path: "mid.cordis".into(), props: props([("xs", TemplateValue::List(vec![1.into(), 2.into()]))]) },
      permit3,
      Some(cancel_mid),
    ));
    assert!(svc.try_acquire_render_permit().is_ok());
    app.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn resolved_cache_singleflight_coalesces_16_threads_and_recovers_from_errors() {
    fn run_threads<T: Send + 'static>(n: usize, f: impl Fn() -> T + Send + Sync + 'static) -> Vec<T> {
      let (barrier, f) = (Arc::new(std::sync::Barrier::new(n)), Arc::new(f));
      let hs: Vec<_> = (0..n)
        .map(|_| {
          let (b, f) = (Arc::clone(&barrier), Arc::clone(&f));
          std::thread::spawn(move || {
            b.wait();
            f()
          })
        })
        .collect();
      hs.into_iter().map(|h| h.join().unwrap()).collect()
    }
    let ((app, svc_scoped), svc) = (start_template_service().await, Arc::new(TemplateService::new()));
    register_templates(&svc, &["sf/leaf.cordis", "<b>ok</b>", "sf/root.cordis", "---\nimport Leaf from './leaf.cordis';\n---\n<div><Leaf /></div>"]);
    let (s1, s2, s3) = (Arc::clone(&svc), Arc::clone(&svc), Arc::clone(&svc));
    let (results, all_results) = (run_threads(16, move || s1.render_context_for("sf/root.cordis").unwrap()), run_threads(16, move || s2.render_context().unwrap()));
    assert!(results[1..].iter().all(|rc| Arc::ptr_eq(&results[0].components, &rc.components)) && all_results[1..].iter().all(|rc| Arc::ptr_eq(&all_results[0].components, &rc.components)));
    run_threads(16, move || s3.render("sf/missing.cordis", &HashMap::new())).into_iter().for_each(|e| assert_cache_err(e, "not found in cache"));
    svc.register_template("sf/missing.cordis", "<p>recovered</p>").unwrap();
    assert_eq!(svc.render("sf/missing.cordis", &HashMap::new()).unwrap().html, "<p>recovered</p>");
    register_templates(&svc_scoped, &["ns_sf/ok.cordis", "<p>scoped</p>", "ns_sf/escape.cordis", "---\nimport S from '../other/s.cordis';\n---\n<S />", "other/s.cordis", "<p>secret</p>"]);
    let (_child, scoped) = scoped_service(&app, "ns_sf");
    for (ok_res, esc_res) in run_threads(16, move || (call_path(&scoped, "ok.cordis"), call_path(&scoped, "escape.cordis"))) {
      assert_eq!(ok_res.unwrap().html, "<p>scoped</p>");
      assert_cache_err(esc_res, "escapes namespace `ns_sf`");
    }
    app.fiber().dispose().await.unwrap();
  }

  #[test]
  fn hmr_delete_preserves_dependents_and_watcher_root_confinement() {
    let svc = TemplateService::new();
    register_templates(&svc, &["comp/badge.cordis", "<b>v1</b>", "pages/index.cordis", "---\nimport Badge from '../comp/badge.cordis';\n---\n<div><Badge /></div>"]);
    assert_eq!(svc.render("pages/index.cordis", &HashMap::new()).unwrap().html, "<div><b>v1</b></div>");
    assert_eq!(svc.cache().write().unwrap().remove_path("comp/badge.cordis").len(), 2);
    assert_paths(&svc.cache(), &["pages/index.cordis"], &["comp/badge.cordis"]);
    svc.register_template("comp/badge.cordis", "<b>v2</b>").unwrap();
    assert_eq!(svc.render("pages/index.cordis", &HashMap::new()).unwrap().html, "<div><b>v2</b></div>");
    let cache = Arc::new(RwLock::new(TemplateCache::new()));
    insert_templates(&mut cache.write().unwrap(), &["comp/header.cordis", "<header>h1</header>", "pages/home.cordis", "---\nimport Header from '../comp/header.cordis';\n---\n<Header />"]);
    let h = MemWatcherHarness::with_options("mem:///workspace", Arc::clone(&cache), TemplateWatchOptions::new().with_root_dir("/workspace/site-a"));
    [WatchEventKind::Remove, WatchEventKind::Modify].into_iter().for_each(|k| h.emit("mem:///workspace/site-b/comp/header.cordis", k));
    assert!(h.take_events().is_empty());
    assert_paths(&cache, &["comp/header.cordis"], &[]);
    for (i, kind) in [WatchEventKind::Modify, WatchEventKind::Create, WatchEventKind::Remove].into_iter().enumerate() {
      if i > 0 {
        cache.write().unwrap().compile_and_insert("comp/header.cordis", &format!("<header>h{i}</header>")).unwrap();
      }
      h.emit("mem:///workspace/site-a/comp/header.cordis", kind);
      assert_eq!(h.take_events().len(), 1);
      assert_paths(&cache, &["pages/home.cordis"], &["comp/header.cordis"]);
    }
  }

  #[test]
  fn watcher_decoupled_root_confinement_and_on_remove_only_eviction() {
    let cache = Arc::new(RwLock::new(TemplateCache::new()));
    insert_templates(&mut cache.write().unwrap(), &["comp/nav.cordis", "<nav>v1</nav>", "pages/index.cordis", "---\nimport Nav from '../comp/nav.cordis';\n---\n<Nav />"]);
    let h = MemWatcherHarness::with_options("mem:///workspace", Arc::clone(&cache), TemplateWatchOptions::new().with_root_dir("/workspace/site-a").with_eviction(TemplateWatchEviction::OnRemoveOnly));
    [WatchEventKind::Modify, WatchEventKind::Remove].into_iter().for_each(|k| h.emit("mem:///workspace/site-b/comp/nav.cordis", k));
    assert!(h.take_events().is_empty());
    assert_paths(&cache, &["comp/nav.cordis"], &[]);
    [
      ("mem:///workspace/site-a/comp/nav.cordis", WatchEventKind::Modify),
      ("mem:///workspace/site-a/comp/nav.cordis", WatchEventKind::Create),
      ("mem:///workspace/site-a/comp", WatchEventKind::CreateDir),
      ("mem:///workspace/site-a", WatchEventKind::CreateDir),
      ("mem:///workspace/site-a", WatchEventKind::Any),
      ("mem:///workspace/site-a/comp/nav.cordis", WatchEventKind::Any),
      ("mem:///workspace/site-a/comp", WatchEventKind::Any),
    ]
    .into_iter()
    .for_each(|(u, k)| h.emit(u, k));
    let evs = h.take_events();
    assert!(evs.len() == 7 && evs.iter().all(|inv| inv.invalidated.is_empty()));
    assert_paths(&cache, &["comp/nav.cordis", "pages/index.cordis"], &[]);
    h.emit("mem:///workspace/site-a/comp", WatchEventKind::RemoveDir);
    assert_paths(&cache, &["pages/index.cordis"], &["comp/nav.cordis"]);
    let cache2 = Arc::new(RwLock::new(TemplateCache::new()));
    cache2.write().unwrap().compile_and_insert("/workspace/app/page.cordis", "<p>live</p>").unwrap();
    let h2 = MemWatcherHarness::with_options("mem:///workspace/app", Arc::clone(&cache2), TemplateWatchOptions::new().with_eviction(TemplateWatchEviction::OnRemoveOnly));
    h2.emit("mem:///workspace/app/page.cordis", WatchEventKind::Modify);
    assert_eq!(h2.take_events().len(), 1);
    assert_paths(&cache2, &["/workspace/app/page.cordis"], &[]);
    h2.emit("mem:///workspace/app/page.cordis", WatchEventKind::Remove);
    assert_paths(&cache2, &[], &["/workspace/app/page.cordis"]);
  }

  #[test]
  fn watcher_on_remove_only_emits_root_and_nested_create_dir_without_eviction() {
    let cache = Arc::new(RwLock::new(TemplateCache::new()));
    insert_templates(&mut cache.write().unwrap(), &["comp/nav.cordis", "<nav>v1</nav>", "pages/index.cordis", "<main>ok</main>"]);
    let h = MemWatcherHarness::with_options("mem:///workspace", Arc::clone(&cache), TemplateWatchOptions::new().with_root_dir("/workspace/site-a").with_eviction(TemplateWatchEviction::OnRemoveOnly));
    h.emit("mem:///workspace/site-b/new-dir", WatchEventKind::CreateDir);
    assert!(h.take_events().is_empty());
    let expected = [
      ("mem:///workspace/site-a", "/workspace/site-a"),
      ("mem:///workspace/site-a/comp", "/workspace/site-a/comp"),
      ("mem:///workspace/site-a/pages/nested/deep", "/workspace/site-a/pages/nested/deep"),
    ];
    for (url, _) in expected {
      h.emit(url, WatchEventKind::CreateDir);
    }
    let evs = h.take_events();
    assert_eq!(evs.len(), expected.len());
    for (ev, (_, exp_path)) in evs.iter().zip(expected.iter()) {
      assert_eq!(ev.kind, WatchEventKind::CreateDir);
      assert_eq!(ev.path, Path::new(exp_path));
      assert!(ev.invalidated.is_empty());
    }
    assert_paths(&cache, &["comp/nav.cordis", "pages/index.cordis"], &[]);
  }

  #[test]
  fn watcher_on_remove_only_emits_moved_in_dir_any_without_eviction() {
    let cache = Arc::new(RwLock::new(TemplateCache::new()));
    insert_templates(&mut cache.write().unwrap(), &["comp/nav.cordis", "<nav>v1</nav>", "pages/index.cordis", "<main>ok</main>"]);
    let h = MemWatcherHarness::with_options("mem:///workspace", Arc::clone(&cache), TemplateWatchOptions::new().with_root_dir("/workspace/site-a").with_eviction(TemplateWatchEviction::OnRemoveOnly));
    // Out-of-root Any event must still be confined and dropped.
    h.emit("mem:///workspace/site-b/moved-in", WatchEventKind::Any);
    assert!(h.take_events().is_empty());
    // Newly moved-in directories inside root with no cached entries must emit discovery events without evicting cache.
    let expected = [("mem:///workspace/site-a/moved-in", "/workspace/site-a/moved-in"), ("mem:///workspace/site-a/pages/nested/moved", "/workspace/site-a/pages/nested/moved")];
    for (url, _) in expected {
      h.emit(url, WatchEventKind::Any);
    }
    let evs = h.take_events();
    assert_eq!(evs.len(), expected.len());
    for (ev, (_, exp_path)) in evs.iter().zip(expected.iter()) {
      assert_eq!(ev.kind, WatchEventKind::Any);
      assert_eq!(ev.path, Path::new(exp_path));
      assert!(ev.invalidated.is_empty());
    }
    assert_paths(&cache, &["comp/nav.cordis", "pages/index.cordis"], &[]);
  }

  #[test]
  fn cache_dir_prefix_index_invalidation_and_single_file_no_sibling_eviction() {
    let cache = Arc::new(RwLock::new(TemplateCache::new()));
    let (id_c, id_d) = {
      let mut c = cache.write().unwrap();
      let (id_c, id_d) = (c.compile_and_insert("a/b/c.cordis", "<p>c</p>").unwrap().id, c.compile_and_insert("a/b/sub/d.cordis", "<p>d</p>").unwrap().id);
      insert_templates(
        &mut c,
        &[
          "a/b2/e.cordis", "<p>e</p>", "a/other.cordis", "<p>other</p>", "x/y.cordis", "<p>y</p>", "/site/abs/p1.cordis", "<p>p1</p>", "/site/abs/sub/p2.cordis", "<p>p2</p>",
          "/site/abs_sibling.cordis", "<p>sib</p>", "pages/waiter.cordis", "---\nimport M from '../a/b/missing.cordis';\n---\n<M />",
        ],
      );
      (id_c, id_d)
    };
    let h = MemWatcherHarness::with_options("mem:///site", Arc::clone(&cache), TemplateWatchOptions::new().with_root_dir("/site").with_eviction(TemplateWatchEviction::Immediate));
    h.emit("mem:///site/a/b", WatchEventKind::RemoveDir);
    let evs = h.take_events();
    assert!(evs.len() == 1 && evs[0].invalidated.contains(&id_c) && evs[0].invalidated.contains(&id_d));
    assert_paths(&cache, &["a/b2/e.cordis", "a/other.cordis", "x/y.cordis", "/site/abs/p1.cordis", "/site/abs/sub/p2.cordis"], &["a/b/c.cordis", "a/b/sub/d.cordis"]);
    h.emit("mem:///site/abs", WatchEventKind::RemoveDir);
    assert_paths(&cache, &["/site/abs_sibling.cordis"], &["/site/abs/p1.cordis", "/site/abs/sub/p2.cordis"]);
    h.emit("mem:///site/a/other.cordis", WatchEventKind::Any);
    assert_paths(&cache, &["a/b2/e.cordis", "x/y.cordis"], &["a/other.cordis"]);
  }

  #[cfg(unix)]
  #[test]
  fn watcher_rotated_canonical_root_retains_prev_root_for_confinement() {
    use std::os::unix::fs::symlink;
    let tmp = TempDir::new("tpl-rot");
    let (v1, v2, outside, current) = (tmp.path().join("v1"), tmp.path().join("v2"), tmp.path().join("outside"), tmp.path().join("current"));
    for d in [&v1, &v2, &outside] {
      std::fs::create_dir_all(d.join("pages")).unwrap();
    }
    symlink(&v1, &current).unwrap();
    let (v1_canon, outside_canon, cache) = (std::fs::canonicalize(&v1).unwrap(), std::fs::canonicalize(&outside).unwrap(), Arc::new(RwLock::new(TemplateCache::new())));
    cache.write().unwrap().compile_and_insert("pages/home.cordis", "<p>v1</p>").unwrap();
    let h = MemWatcherHarness::with_options(
      url::Url::from_directory_path(&current).unwrap().as_str(),
      Arc::clone(&cache),
      TemplateWatchOptions::new().with_root_dir(&current).with_eviction(TemplateWatchEviction::Immediate),
    );
    std::fs::remove_file(&current).unwrap();
    symlink(&v2, &current).unwrap();
    h.emit(url::Url::from_file_path(outside_canon.join("pages/home.cordis")).unwrap().as_str(), WatchEventKind::Modify);
    assert!(h.take_events().is_empty());
    assert_paths(&cache, &["pages/home.cordis"], &[]);
    h.emit(url::Url::from_file_path(v1_canon.join("pages/home.cordis")).unwrap().as_str(), WatchEventKind::Modify);
    assert_eq!(h.take_events().len(), 1);
    assert_paths(&cache, &[], &["pages/home.cordis"]);
  }
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
mod server {
  use std::sync::Mutex;

  use cordis_server::FinalizedBody;
  use cordis_template::{TemplateInterceptMeta, mount_template_route, mount_template_stream_route};
  use tokio::io::AsyncReadExt;
  use tokio::sync::Notify;

  use super::*;
  use crate::{
    assert_html_security_headers, assert_single_permit_route_contention, drain_finalized_body, extract_csp_nonce, get_req, inject_bytes, inject_stream, install_custom_csp_middleware,
    observe_server_errors, start_server_with_templates, start_tcp_server_with_templates, tcp_get, tcp_open_raw,
  };

  fn mount_empty(ctx: &cordis_core::Context, pairs: &[&str]) {
    pairs.as_chunks::<2>().0.iter().for_each(|p| {
      mount_template_route(ctx, p[0], p[1], |_| HashMap::new()).unwrap();
    });
  }
  fn mount_stream_empty(ctx: &cordis_core::Context, pairs: &[&str]) {
    pairs.as_chunks::<2>().0.iter().for_each(|p| {
      mount_template_stream_route(ctx, p[0], p[1], |_| HashMap::new()).unwrap();
    });
  }

  #[tokio::test]
  async fn server_routes_buffered_streaming_redaction_csp_scoping_semaphore_and_tcp() {
    assert!(matches!(mount_template_route(&cordis_core::Context::new(), "/x", "a.cordis", |_| HashMap::new()), Err(TemplateError::Render(_))));
    let (ctx, server, svc) = start_server_with_templates(None).await;
    let (custom_csp, errors, secret) = ("default-src 'self'; script-src 'strict-dynamic'", observe_server_errors(&ctx), "SECRET_DB_PASSWORD_XYZ");
    install_custom_csp_middleware(&ctx, "/custom-csp", custom_csp);
    svc.register_host_fn("fail_secret", move |_| Err(secret.to_owned()));
    register_templates(
      &svc,
      &[
        "app/child.cordis", "<b>{who}</b>", "app/page.cordis", "---\nimport Child from './child.cordis';\n---\n<div><Child who={who} /></div>", "app/err.cordis", "{fail_secret()}",
        "other/priv.cordis", "<p>priv</p>",
      ],
    );
    mount_template_route(&ctx, "/buf", "app/page.cordis", |_| props([("who", "world".into())])).unwrap();
    mount_template_route(&ctx, "/custom-csp", "app/page.cordis", |_| props([("who", "custom".into())])).unwrap();
    mount_template_stream_route(&ctx, "/stream", "app/page.cordis", |_| props([("who", "stream".into())])).unwrap();
    mount_empty(&ctx, &["/err", "app/err.cordis"]);
    mount_stream_empty(&ctx, &["/missing", "app/does-not-exist.cordis"]);
    let ((st1, h1, b1), (st_csp, h_csp, b_csp), (sts, hs, bs), (ste, _, be)) =
      (inject_bytes(&server, "/buf").await, inject_bytes(&server, "/custom-csp").await, inject_stream(&server, "/stream").await, inject_bytes(&server, "/err").await);
    assert_eq!(
      (st1, b1.as_str(), st_csp, b_csp.as_str(), h_csp.get("content-security-policy"), sts, bs.as_str()),
      (200, "<div><b>world</b></div>", 200, "<div><b>custom</b></div>", Some(custom_csp), 200, "<div><b>stream</b></div>")
    );
    assert_ne!(extract_csp_nonce(h1.get("content-security-policy").unwrap()), extract_csp_nonce(inject_bytes(&server, "/buf").await.1.get("content-security-policy").unwrap()));
    let _ = extract_csp_nonce(hs.get("content-security-policy").unwrap());
    assert_html_security_headers(&hs);
    assert!(ste == 500 && !be.contains(secret) && errors.lock().unwrap().iter().all(|e| !e.contains(secret)) && inject_bytes(&server, "/missing").await.0 == 404);
    let scoped_ctx = ctx.extend().intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("app".into()) });
    assert!(matches!(mount_template_route(&scoped_ctx, "/bad-mount", "../other/priv.cordis", |_| HashMap::new()), Err(TemplateError::Cache(_))));
    mount_template_route(&scoped_ctx, "/scoped-ok", "page.cordis", |_| props([("who", "ns".into())])).unwrap();
    let nested_none = scoped_ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: None });
    mount_template_route(&nested_none, "/nested-ok", "page.cordis", |_| props([("who", "nested".into())])).unwrap();
    let ((st_sc, _, b_sc), (st_ns, _, b_ns)) = (inject_bytes(&server, "/scoped-ok").await, inject_bytes(&server, "/nested-ok").await);
    assert_eq!((st_sc, b_sc.as_str(), st_ns, b_ns.as_str()), (200, "<div><b>ns</b></div>", 200, "<div><b>nested</b></div>"));
    for (ns, route, tpl) in [("other", "/bad-disjoint", "priv.cordis"), ("", "/bad-empty", "app/page.cordis")] {
      assert!(matches!(
        mount_template_route(&scoped_ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some(ns.into()) }), route, tpl, |_| HashMap::new()),
        Err(TemplateError::Cache(_))
      ));
    }
    assert_single_permit_route_contention(TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::ZERO, ..Default::default() }, "/hold", "hold", "done").await;
    let tcp_cfg = TemplateConfig {
      limits: cordis_template::VmLimits { max_allocations: 2 * 1024 * 1024, ..Default::default() },
      max_concurrent_renders: 1,
      render_permit_timeout: Duration::from_secs(2),
      ..Default::default()
    };
    let (tcp_ctx, tcp_srv, tcp_svc, addr) = start_tcp_server_with_templates(tcp_cfg).await;
    let (tcp_errors, tcp_secret) = (observe_server_errors(&tcp_ctx), "secret-live-tcp-stack-trace");
    tcp_svc.register_host_fn("tcp_boom", move |_| Err(tcp_secret.to_owned()));
    register_templates(&tcp_svc, &["ok.cordis", "<p>tcp-ok</p>", "boom.cordis", "<p>{tcp_boom()}</p>", "big.cordis", "{#each xs as x}<p>{pad}</p>{/each}"]);
    mount_empty(&tcp_ctx, &["/tcp-err-buf", "boom.cordis"]);
    mount_stream_empty(&tcp_ctx, &["/tcp-ok", "ok.cordis", "/tcp-err-stream", "boom.cordis"]);
    let chunk_pad = "x".repeat(2048);
    mount_template_stream_route(&tcp_ctx, "/tcp-big", "big.cordis", move |_| {
      props([("xs", TemplateValue::List((0..512).map(TemplateValue::Int).collect())), ("pad", TemplateValue::from(chunk_pad.as_str()))])
    })
    .unwrap();
    let head_nonce = |head: &str| extract_csp_nonce(head.lines().find(|l| l.to_ascii_lowercase().starts_with("content-security-policy:")).unwrap().split_once(':').unwrap().1.trim());
    let (st_ok, head_ok, body_ok) = tcp_get(&addr, "/tcp-ok").await;
    assert!(st_ok == 200 && body_ok == "<p>tcp-ok</p>" && head_nonce(&head_ok) != head_nonce(&tcp_get(&addr, "/tcp-ok").await.1));
    for path in ["/tcp-err-buf", "/tcp-err-stream"] {
      let (st_err, _, body_err) = tcp_get(&addr, path).await;
      assert!(st_err == 500 && !body_err.contains(tcp_secret));
    }
    let seen = tcp_errors.lock().unwrap().clone();
    assert!(seen.len() >= 2 && seen.iter().all(|m| !m.contains(tcp_secret)));
    let (mut disc_stream, mut head_buf) = (tcp_open_raw(&addr, "/tcp-big").await, [0u8; 64]);
    let n = tokio::time::timeout(Duration::from_secs(2), disc_stream.read(&mut head_buf)).await.unwrap().unwrap();
    assert!(n > 0 && std::str::from_utf8(&head_buf[..n]).unwrap_or("").starts_with("HTTP/1.1 200"));
    drop(disc_stream);
    let (st_after, _, body_after) = tokio::time::timeout(Duration::from_secs(2), inject_stream(&tcp_srv, "/tcp-ok")).await.unwrap();
    assert_eq!((st_after, body_after.as_str()), (200, "<p>tcp-ok</p>"));
    tokio::time::timeout(Duration::from_secs(5), tcp_srv.close()).await.unwrap();
    tcp_ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn mounted_stream_route_holds_permit_until_finish_or_drop() {
    let cfg = TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::ZERO, ..Default::default() };
    let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
    svc.register_template("page.cordis", "<main>stream-body</main>").unwrap();
    svc.register_template("buf.cordis", "<p>buffered-ok</p>").unwrap();
    mount_stream_empty(&ctx, &["/stream", "page.cordis"]);
    mount_empty(&ctx, &["/buf", "buf.cordis"]);
    let resp1 = server.inject(get_req("/stream")).await;
    // Active streaming response owns its render permit until finished or dropped.
    let (st_busy, hdr_busy, _) = inject_bytes(&server, "/buf").await;
    assert_eq!((resp1.status, st_busy, hdr_busy.get("retry-after")), (200, 503, Some("1")));
    assert_eq!(drain_finalized_body(resp1.body, "/stream").await, "<main>stream-body</main>");
    let (st_buf, _, body_buf) = inject_bytes(&server, "/buf").await;
    assert_eq!((st_buf, body_buf.as_str()), (200, "<p>buffered-ok</p>"));
    let resp2 = server.inject(get_req("/stream")).await;
    let stream2 = resp2.body.into_native_stream().expect("expected streaming body for second /stream");
    assert_eq!((resp2.status, inject_bytes(&server, "/buf").await.0), (200, 503));
    drop(stream2);
    assert_eq!((inject_bytes(&server, "/buf").await.0, server.inject(get_req("/stream")).await.status), (200, 200));
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn mounted_routes_honor_configured_render_timeout() {
    let custom_timeout = Duration::from_millis(25);
    let (sctx, sserver, ssvc) = start_server_with_templates(Some(TemplateConfig { render_options: RenderOptions::default().with_render_timeout(Some(custom_timeout)), ..Default::default() })).await;
    let (serrors, (short_tx, short_rx)) = (observe_server_errors(&sctx), std::sync::mpsc::channel::<()>());
    let short_rx = Arc::new(Mutex::new(short_rx));
    ssvc.register_host_fn("block_short", move |_| {
      let _ = short_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
      Ok(TemplateValue::String("never".into()))
    });
    ssvc.register_template("slow.cordis", "<p>{block_short()}</p>").unwrap();
    mount_empty(&sctx, &["/slow-buf", "slow.cordis"]);
    mount_stream_empty(&sctx, &["/slow-stream", "slow.cordis"]);
    assert_eq!(ssvc.render_timeout(), Some(custom_timeout));
    tokio::time::pause();
    for path in ["/slow-buf", "/slow-stream"] {
      let mut fut = Box::pin(inject_bytes(&sserver, path));
      for step in [Duration::ZERO, Duration::from_millis(24)] {
        if !step.is_zero() {
          tokio::time::advance(step).await;
        }
        tokio::select! { biased; _ = &mut fut => panic!("expected {path} pending"), _ = tokio::task::yield_now() => {} }
      }
      tokio::time::advance(Duration::from_millis(2)).await;
      assert_eq!(tokio::time::timeout(Duration::from_secs(5), fut).await.unwrap().0, 500, "expected 500 timeout for {path}");
    }
    tokio::time::resume();
    assert!(serrors.lock().unwrap().iter().filter(|e| e.contains(cordis_template::VmErrorKind::Cancelled.redacted_label())).count() >= 2);
    drop(short_tx);
    sctx.fiber().dispose().await.unwrap();
    let (uctx, userver, usvc) = start_server_with_templates(Some(TemplateConfig { render_options: RenderOptions::default().with_render_timeout(None), ..Default::default() })).await;
    usvc.register_template("ok.cordis", "<p>ok</p>").unwrap();
    mount_empty(&uctx, &["/ok", "ok.cordis"]);
    let (st_ok, _, body_ok) = inject_bytes(&userver, "/ok").await;
    assert_eq!((usvc.render_timeout(), st_ok, body_ok.as_str()), (None, 200, "<p>ok</p>"));
    uctx.fiber().dispose().await.unwrap();
  }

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
    let (render_entered, render_steps, render_release) = (Arc::new(Notify::new()), Arc::new(AtomicUsize::new(0)), Arc::new(std::sync::Barrier::new(2)));
    let (re_cb, rs_cb, rr_cb) = (Arc::clone(&render_entered), Arc::clone(&render_steps), Arc::clone(&render_release));
    svc.register_host_fn("stream_step", move |args| {
      rs_cb.fetch_add(1, Ordering::AcqRel);
      if matches!(args.first(), Some(TemplateValue::Int(0)) | None) {
        re_cb.notify_one();
        rr_cb.wait();
      }
      Ok(TemplateValue::String("s".into()))
    });
    register_templates(&svc, &["ok.cordis", "<p>tcp-ok</p>", "large.cordis", "{#each xs as x}<p>{pad}</p>{/each}", "inflight.cordis", "{#each xs as x}{stream_step(x)}{/each}"]);
    mount_stream_empty(&ctx, &["/tcp-ok", "ok.cordis"]);
    let pad = "a".repeat(4096);
    mount_template_stream_route(&ctx, "/tcp-large", "large.cordis", move |_| {
      props([("xs", TemplateValue::List((0..2048).map(TemplateValue::Int).collect())), ("pad", TemplateValue::from(pad.as_str()))])
    })
    .unwrap();
    mount_template_stream_route(&ctx, "/tcp-inflight", "inflight.cordis", |_| props([("xs", TemplateValue::List((0..2048).map(TemplateValue::Int).collect()))])).unwrap();
    let (mut mid_stream, mut head_buf) = (tcp_open_raw(&addr, "/tcp-large").await, [0u8; 64]);
    let n = tokio::time::timeout(Duration::from_secs(2), mid_stream.read(&mut head_buf)).await.unwrap().unwrap();
    assert!(n > 0 && std::str::from_utf8(&head_buf[..n]).unwrap_or("").starts_with("HTTP/1.1 200"));
    drop(mid_stream);
    let (st_after, _, body_after) = tokio::time::timeout(Duration::from_secs(2), tcp_get(&addr, "/tcp-ok")).await.unwrap();
    assert!(st_after == 200 && body_after == "<p>tcp-ok</p>" && svc.try_acquire_render_permit().is_ok());
    let inflight = tcp_open_raw(&addr, "/tcp-inflight").await;
    tokio::time::timeout(Duration::from_secs(2), render_entered.notified()).await.unwrap();
    assert_eq!(svc.try_acquire_render_permit().unwrap_err(), TemplateError::Overloaded);
    drop(inflight);
    render_release.wait();
    let (st_after2, _, body_after2) = tokio::time::timeout(Duration::from_secs(2), tcp_get(&addr, "/tcp-ok")).await.unwrap();
    assert!(st_after2 == 200 && body_after2 == "<p>tcp-ok</p>" && render_steps.load(Ordering::Acquire) >= 1 && svc.try_acquire_render_permit().is_ok());
    tokio::time::timeout(Duration::from_secs(5), srv.close()).await.unwrap();
    ctx.fiber().dispose().await.unwrap();
  }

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
    assert_html_security_headers(&h1);
    assert_ne!(extract_csp_nonce(h1.get("content-security-policy").unwrap()), extract_csp_nonce(inject_stream(&server, "/stream-default").await.1.get("content-security-policy").unwrap()));
    let (st_c, h_c, b_c) = inject_stream(&server, "/stream-custom-csp").await;
    assert_eq!((st_c, b_c.as_str(), h_c.get("content-security-policy")), (200, "<main><p>custom</p></main>", Some(custom_csp)));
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
    assert!(prepared.link_headers().iter().any(|h| h.contains("</app.css>; rel=preload; as=style")));
    struct VecHeaderSink {
      status: Option<u16>,
      headers: Vec<(String, String)>,
    }
    impl cordis_ssr::SsrHeaderSink for VecHeaderSink {
      fn set_status(&mut self, status: u16) {
        self.status = Some(status);
      }
      fn has_header(&self, name: &str) -> bool {
        self.headers.iter().any(|(hk, _)| hk.eq_ignore_ascii_case(name))
      }
      fn set_header(&mut self, name: &str, value: &str) {
        self.headers.push((name.to_owned(), value.to_owned()));
      }
      fn append_header(&mut self, name: &str, value: &str) {
        self.headers.push((name.to_owned(), value.to_owned()));
      }
    }
    let mut sink = VecHeaderSink { status: None, headers: Vec::new() };
    prepared.apply_response_headers_to(&mut sink);
    let (applied_status, hdrs) = (sink.status, sink.headers);
    assert!(
      applied_status == Some(201)
        && hdrs.iter().any(|(k, v)| k == "x-template-mode" && v == "prepared-stream")
        && hdrs.iter().any(|(k, v)| k == "link" && v.contains("</app.css>; rel=preload; as=style"))
    );
    let (big_prop, fm): (String, String) = ("A".repeat(40 * 1024), (1..270).map(|i| format!("const b{i} = b{} + 1;\n", i - 1)).collect());
    register_templates(
      &svc,
      &[
        "fast.cordis",
        "<article><h1>{title}</h1><p>{body}</p></article>",
        "boom_inline.cordis",
        "<p>{1 / 0}</p>",
        "small.cordis",
        "<p>{payload}</p>",
        "heavy_fm.cordis",
        &format!("---\nconst b0 = 1;\n{fm}---\n<span>{{b269}}</span>"),
        "components/header.cordis",
        "<header>v1</header>",
        "pages/home.cordis",
        "---\nimport Header from '../components/header.cordis';\n---\n<main><Header /></main>",
      ],
    );
    mount_template_route(&ctx, "/fast", "fast.cordis", |_| props([("title", "Hi".into()), ("body", "Cached".into())])).unwrap();
    let big_prop_cl = big_prop.clone();
    mount_template_route(&ctx, "/big-prop", "small.cordis", move |_| props([("payload", TemplateValue::String(big_prop_cl.clone()))])).unwrap();
    mount_empty(&ctx, &["/boom-inline", "boom_inline.cordis", "/heavy-fm", "heavy_fm.cordis", "/home", "pages/home.cordis"]);
    let ((stf1, hf1, bf1), (stf2, hf2, bf2)) = (inject_bytes(&server, "/fast").await, inject_bytes(&server, "/fast").await);
    assert_eq!((stf1, bf1.as_str(), stf2, bf2.as_str()), (200, "<article><h1>Hi</h1><p>Cached</p></article>", 200, "<article><h1>Hi</h1><p>Cached</p></article>"));
    assert_ne!(extract_csp_nonce(hf1.get("content-security-policy").unwrap()), extract_csp_nonce(hf2.get("content-security-policy").unwrap()));
    assert_eq!((inject_bytes(&server, "/boom-inline").await.0, inject_bytes(&server, "/boom-inline").await.0), (500, 500));
    for _ in 0..2 {
      let (st, _, body) = inject_bytes(&server, "/big-prop").await;
      assert_eq!((st, body.as_str()), (200, format!("<p>{big_prop}</p>").as_str()));
    }
    let (st_fm, _, body_fm) = inject_bytes(&server, "/heavy-fm").await;
    assert_eq!((st_fm, body_fm.as_str(), inject_bytes(&server, "/home").await.2.as_str()), (200, "<span>270</span>", "<main><header>v1</header></main>"));
    {
      let cache = svc.cache();
      let mut g = cache.write().unwrap();
      assert!(g.reload_source("components/header.cordis", "<header>v2</header>").unwrap().1.len() == 2 && g.get_by_path("pages/home.cordis").is_some());
    }
    assert_eq!(inject_bytes(&server, "/home").await.2, "<main><header>v2</header></main>");
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn transitive_inline_safety_routes_loops_large_and_fanout_through_render_mounted() {
    use std::task::{Context as TaskContext, Poll, Waker};
    let cfg = TemplateConfig {
      render_options: RenderOptions::default().with_render_timeout(Some(Duration::from_millis(15))),
      max_concurrent_renders: 1,
      limits: cordis_template::VmLimits { max_fuel: 5_000_000, max_loop_iterations: 500_000, max_allocations: 16 * 1024 * 1024, ..Default::default() },
      ..Default::default()
    };
    let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
    let big_child = format!("<div>{}</div>", "x".repeat(20 * 1024));
    register_templates(
      &svc,
      &[
        "small_child.cordis", "<span>{label}</span>", "small_root.cordis", "---\nimport Child from './small_child.cordis';\n---\n<p><Child label={msg} /></p>", "loop_root.cordis",
        "{#each xs as x}<span>{x}</span>{/each}", "slow_loop.cordis", "{#each outer as a}{#each inner as b}<i>{a}:{b}</i>{/each}{/each}", "big_child.cordis", &big_child, "big_root.cordis",
        "---\nimport Big from './big_child.cordis';\n---\n<Big />", "fan_0.cordis", "<i>a</i>", "cyc_b.cordis", "---\nimport A from './cyc_a.cordis';\n---\n<A />", "cyc_a.cordis",
        "---\nimport B from './cyc_b.cordis';\n---\n<B />",
      ],
    );
    for i in 1..=9 {
      svc.register_template(if i == 9 { "fan_root.cordis".to_owned() } else { format!("fan_{i}.cordis") }, &format!("---\nimport F from './fan_{}.cordis';\n---\n<F /><F />", i - 1)).unwrap();
    }
    let loop_props = props([("xs", TemplateValue::List((0..20).map(TemplateValue::Int).collect()))]);
    let slow_loop_props = props([("outer", TemplateValue::List((0..400).map(TemplateValue::Int).collect())), ("inner", TemplateValue::List((0..400).map(TemplateValue::Int).collect()))]);
    assert_eq!(svc.render("small_root.cordis", &props([("msg", "ok".into())])).unwrap().html, "<p><span>ok</span></p>");
    assert!(svc.render("loop_root.cordis", &loop_props).is_ok() && svc.render("slow_loop.cordis", &props([("outer", TemplateValue::List(vec![])), ("inner", TemplateValue::List(vec![]))])).is_ok());
    assert!(svc.render("big_root.cordis", &HashMap::new()).is_ok() && svc.render("fan_root.cordis", &HashMap::new()).is_ok());
    assert!(matches!(svc.render("cyc_a.cordis", &HashMap::new()), Err(TemplateError::Render(ref msg)) if msg.contains("maximum component nesting depth")));
    mount_template_route(&ctx, "/small", "small_root.cordis", |_| props([("msg", "ok".into())])).unwrap();
    mount_template_route(&ctx, "/loop", "loop_root.cordis", move |_| loop_props.clone()).unwrap();
    mount_template_route(&ctx, "/slow-loop", "slow_loop.cordis", move |_| slow_loop_props.clone()).unwrap();
    mount_empty(&ctx, &["/big", "big_root.cordis", "/fan", "fan_root.cordis", "/cyc", "cyc_a.cordis"]);
    let mut tcx = TaskContext::from_waker(Waker::noop());
    let mut small_fut = Box::pin(server.inject(get_req("/small")));
    let Poll::Ready(resp) = small_fut.as_mut().poll(&mut tcx) else { panic!("expected `/small` sync inline fast path") };
    let FinalizedBody::Bytes(bytes) = resp.body else { panic!("expected bytes") };
    assert_eq!((resp.status, std::str::from_utf8(&bytes).unwrap()), (200, "<p><span>ok</span></p>"));
    for (_tpl, route, expected_status) in [("loop_root.cordis", "/loop", 200u16), ("big_root.cordis", "/big", 200), ("fan_root.cordis", "/fan", 200), ("cyc_a.cordis", "/cyc", 500)] {
      assert_eq!(server.inject(get_req(route)).await.status, expected_status);
    }
    assert_eq!(inject_bytes(&server, "/slow-loop").await.0, 500);
    {
      let mut drop_fut = Box::pin(server.inject(get_req("/slow-loop")));
      assert!(matches!(drop_fut.as_mut().poll(&mut tcx), Poll::Pending));
    }
    let (st_after_drop, _, body_after_drop) = inject_bytes(&server, "/small").await;
    assert_eq!((st_after_drop, body_after_drop.as_str()), (200, "<p><span>ok</span></p>"));
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn streaming_route_prepare_stream_failure_redacts_ssr_error() {
    for mode in [cordis_ssr::StreamingMode::InOrder, cordis_ssr::StreamingMode::OutOfOrder] {
      let cfg = TemplateConfig { render_options: RenderOptions::default().with_streaming_mode(mode).with_max_output_bytes(Some(4)), ..Default::default() };
      let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
      let (errors, secret) = (observe_server_errors(&ctx), "INTERNAL_STREAM_SECRET_98765");
      svc.register_template("app/oversized.cordis", &format!("<p>{secret}</p>")).unwrap();
      mount_stream_empty(&ctx, &["/stream-fail", "app/oversized.cordis"]);
      let (status, _, body) = inject_bytes(&server, "/stream-fail").await;
      let observed = errors.lock().unwrap().clone();
      assert!(status == 500 && !body.contains(secret) && !body.contains("output limit") && !body.contains("max_output_bytes") && !observed.is_empty());
      assert!(observed.iter().all(|m| m.contains("template render error") && !m.contains(secret) && !m.contains("limit") && !m.contains("bytes") && !m.contains('4')));
      ctx.fiber().dispose().await.unwrap();
    }
  }

  #[tokio::test]
  async fn streaming_route_respects_disabled_timeout_when_render_timeout_is_none() {
    let cfg = TemplateConfig { render_options: RenderOptions::default().with_render_timeout(None).with_streaming_mode(cordis_ssr::StreamingMode::InOrder), ..Default::default() };
    let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
    assert_eq!(svc.render_timeout(), None);
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let rx = Arc::new(Mutex::new(rx));
    svc.register_host_fn("block_none_timeout", move |_| {
      let _ = rx.lock().unwrap().recv_timeout(Duration::from_secs(10));
      Ok(TemplateValue::String("after-5s".into()))
    });
    svc.register_template("hang.cordis", "<p>{block_none_timeout()}</p>").unwrap();
    mount_stream_empty(&ctx, &["/hang-stream", "hang.cordis"]);
    tokio::time::pause();
    let mut fut = Box::pin(inject_stream(&server, "/hang-stream"));
    for step in [Duration::ZERO, Duration::from_millis(5100)] {
      if !step.is_zero() {
        tokio::time::advance(step).await;
      }
      tokio::select! { biased; _ = &mut fut => panic!("expected /hang-stream to remain pending past 5s when render_timeout is None"), _ = tokio::task::yield_now() => {} }
    }
    let _ = tx.send(());
    let (status, _, body) = tokio::time::timeout(Duration::from_secs(5), fut).await.unwrap();
    assert_eq!(status, 200);
    assert!(body.contains("<p>after-5s</p>"), "expected rendered stream body after release: {body}");
    tokio::time::resume();
    ctx.fiber().dispose().await.unwrap();
  }

  #[test]
  fn service_max_source_bytes_and_large_component_graph_plan() {
    let default_svc = TemplateService::new();
    assert_eq!(default_svc.max_source_bytes(), cordis_template::DEFAULT_MAX_SOURCE_BYTES);
    let custom_svc = TemplateService::with_config(TemplateConfig { max_source_bytes: 128 * 1024, ..Default::default() });
    assert_eq!(custom_svc.max_source_bytes(), 128 * 1024);

    // 64-component graph exercises O(1) node_index in build_resolved_plan (> 8 nodes) and ResolvedPlan propagation.
    let mut imports = String::new();
    let mut body = String::new();
    for i in 0..64 {
      custom_svc.register_template(format!("c/c{i}.cordis"), &format!("<i>{i}:{{props.v}}</i>")).unwrap();
      imports.push_str(&format!("import C{i} from './c/c{i}.cordis';\n"));
      body.push_str(&format!("<C{i} v=\"{i}\" />"));
    }
    custom_svc.register_template("root.cordis", &format!("---\n{imports}---\n<div>{body}</div>")).unwrap();
    let r1 = custom_svc.render("root.cordis", &HashMap::new()).unwrap().html;
    let r2 = custom_svc.render("root.cordis", &HashMap::new()).unwrap().html;
    assert_eq!(r1, r2);
    assert!(r1.starts_with("<div><i>0:0</i>") && r1.ends_with("<i>63:63</i></div>"));
    let rc = custom_svc.render_context_for("root.cordis").unwrap();
    let tpl = custom_svc.get_by_path("root.cordis").unwrap();
    assert_eq!(cordis_template::render_to_string(&tpl, &HashMap::new(), &rc).unwrap(), r1);
  }

  #[tokio::test]
  async fn streaming_route_auto_detects_bots_from_user_agent_and_honors_config() {
    async fn inject_ua(server: &cordis_server::Server, path: &str, ua: Option<&str>) -> (u16, String) {
      let mut headers = cordis_server::Headers::new();
      if let Some(v) = ua {
        headers.set("user-agent", v);
      }
      let req = cordis_server::Request::new("GET", path, headers, None, cordis_server::BodyLimit::default());
      let resp = server.inject(req).await;
      (resp.status, drain_finalized_body(resp.body, path).await)
    }
    let setup = |cfg: Option<TemplateConfig>| async move {
      let (ctx, server, svc) = start_server_with_templates(cfg).await;
      svc.register_template("page.cordis", r#"<main><slot name="feed"><em>loading</em></slot></main>"#).unwrap();
      svc.register_async_slot("feed", || async {
        tokio::task::yield_now().await;
        Ok("<p>resolved-feed</p>".into())
      });
      mount_stream_empty(&ctx, &["/page", "page.cordis"]);
      (ctx, server, svc)
    };
    let googlebot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
    let slackbot = "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)";
    let browser = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36";

    let (ctx, server, svc) = setup(None).await;
    assert!(svc.auto_detect_bots());
    for bot_ua in [googlebot, slackbot] {
      let (st, body) = inject_ua(&server, "/page", Some(bot_ua)).await;
      assert_eq!((st, body.as_str()), (200, "<main><p>resolved-feed</p></main>"));
      assert!(!body.contains("<template") && !body.contains("$cordisRC("));
    }
    for non_bot in [Some(browser), None] {
      let (st, body) = inject_ua(&server, "/page", non_bot).await;
      assert!(st == 200 && body.contains("<template") && body.contains("$cordisRC(") && body.contains("<em>loading</em>") && body.contains("<p>resolved-feed</p>"), "unexpected body: {body}");
    }
    ctx.fiber().dispose().await.unwrap();

    let in_order_cfg = TemplateConfig { render_options: RenderOptions::default().with_streaming_mode(cordis_ssr::StreamingMode::InOrder), ..Default::default() };
    let (ctx_io, srv_io, _) = setup(Some(in_order_cfg)).await;
    for ua in [Some(browser), None] {
      let (st, body) = inject_ua(&srv_io, "/page", ua).await;
      assert_eq!((st, body.as_str()), (200, "<main><p>resolved-feed</p></main>"));
    }
    ctx_io.fiber().dispose().await.unwrap();

    let opt_out_cfg = TemplateConfig { auto_detect_bots: false, ..Default::default() };
    let (ctx_no, srv_no, svc_no) = setup(Some(opt_out_cfg)).await;
    assert!(!svc_no.auto_detect_bots());
    for bot_ua in [googlebot, slackbot] {
      let (st, body) = inject_ua(&srv_no, "/page", Some(bot_ua)).await;
      assert!(st == 200 && body.contains("<template") && body.contains("$cordisRC("), "expected out-of-order when opt-out disabled: {body}");
    }
    ctx_no.fiber().dispose().await.unwrap();
  }

  #[derive(serde::Deserialize)]
  struct WireLegacyError {
    status: u16,
    message: String,
    code: Option<String>,
  }
  #[derive(serde::Deserialize)]
  struct WireProblemError {
    #[serde(rename = "type")]
    kind: String,
    title: String,
    status: u16,
    detail: String,
    code: Option<String>,
  }
  fn decode_legacy_error(ct: Option<&str>, raw: &[u8]) -> WireLegacyError {
    match ct {
      Some("application/json") => serde_json::from_slice(raw).unwrap(),
      Some(cordis_server::POSTCARD_CONTENT_TYPE) => cordis_integrity::codec::decode_postcard(raw).unwrap(),
      other => panic!("unexpected legacy error content-type: {other:?}"),
    }
  }
  fn decode_problem_error(ct: Option<&str>, raw: &[u8]) -> WireProblemError {
    match ct {
      Some("application/problem+json") => serde_json::from_slice(raw).unwrap(),
      Some(cordis_server::POSTCARD_CONTENT_TYPE) => cordis_integrity::codec::decode_postcard(raw).unwrap(),
      other => panic!("unexpected problem+json error content-type: {other:?}"),
    }
  }

  #[tokio::test]
  async fn mounted_routes_return_utf8_text_plain_errors_on_404_500_503() {
    use crate::inject_raw;
    let cfg = TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::ZERO, ..Default::default() };
    let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
    let observed = observe_server_errors(&ctx);
    svc.register_host_fn("boom", |_| Err("SECRET_DB_TOKEN_12345".into()));
    svc.register_template("boom.cordis", "<p>{boom()}</p>").unwrap();
    svc.register_template("ok.cordis", "<p>ok</p>").unwrap();
    mount_empty(&ctx, &["/missing-buf", "nope.cordis", "/boom-buf", "boom.cordis", "/ok-buf", "ok.cordis"]);
    mount_stream_empty(&ctx, &["/missing-stream", "nope.cordis", "/boom-stream", "boom.cordis", "/ok-stream", "ok.cordis"]);

    for (path, exp_status, exp_msg, exp_code, expect_retry_after) in [
      ("/missing-buf", 404, "Not Found", "TEMPLATE_NOT_FOUND", false),
      ("/missing-stream", 404, "Not Found", "TEMPLATE_NOT_FOUND", false),
      ("/boom-buf", 500, "Internal Server Error", "INTERNAL_ERROR", false),
      ("/boom-stream", 500, "Internal Server Error", "INTERNAL_ERROR", false),
    ] {
      let (status, headers, raw) = inject_raw(&server, path).await;
      let err = decode_legacy_error(headers.get("content-type"), &raw);
      assert_eq!((status, err.status, err.message.as_str(), err.code.as_deref()), (exp_status, exp_status, exp_msg, Some(exp_code)), "payload for {path}");
      assert_eq!(headers.get("retry-after").is_some(), expect_retry_after, "retry-after for {path}");
      assert!(!String::from_utf8_lossy(&raw).contains("SECRET_DB_TOKEN_12345"));
    }

    let _held = svc.try_acquire_render_permit().unwrap();
    for path in ["/ok-buf", "/ok-stream"] {
      let (status, headers, raw) = inject_raw(&server, path).await;
      let err = decode_legacy_error(headers.get("content-type"), &raw);
      assert_eq!((status, err.status, err.message.as_str()), (503, 503, "Service Unavailable"), "payload for {path}");
      assert_eq!(headers.get("retry-after"), Some("1"), "retry-after for {path}");
    }
    drop(_held);

    let errs = observed.lock().unwrap().clone();
    assert_eq!(errs.len(), 6, "expected 6 ServerErrorEvent observations, got {errs:?}");
    assert!(errs.iter().all(|e| !e.contains("SECRET_DB_TOKEN_12345")), "secret leaked into ServerErrorEvent: {errs:?}");
    ctx.fiber().dispose().await.unwrap();

    // Verify ServerConfig::error_format = ErrorFormat::ProblemDetails is honored by delegated errors.
    let pctx = cordis_core::Context::new();
    let pserver = cordis_server::Server::new_in_memory(&pctx, cordis_server::ServerConfig { error_format: cordis_server::ErrorFormat::ProblemDetails, ..Default::default() }).unwrap();
    pctx.use_component(cordis_template::template_component()).unwrap().await_active().await.unwrap();
    mount_empty(&pctx, &["/missing-pd", "nope.cordis"]);
    let (st, hdrs, raw) = inject_raw(&pserver, "/missing-pd").await;
    let pd = decode_problem_error(hdrs.get("content-type"), &raw);
    assert_eq!((st, pd.kind.as_str(), pd.title.as_str(), pd.status, pd.detail.as_str(), pd.code.as_deref()), (404, "about:blank", "Not Found", 404, "Not Found", Some("TEMPLATE_NOT_FOUND")));
    pctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn warm_mounted_buffered_route_honors_ssr_hooks_and_pre_aborted_signal() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let shell_calls = Arc::new(AtomicUsize::new(0));
    let all_calls = Arc::new(AtomicUsize::new(0));
    let (sh, al) = (Arc::clone(&shell_calls), Arc::clone(&all_calls));
    let cfg = TemplateConfig {
      render_options: RenderOptions::default().with_on_shell_ready(move || _ = sh.fetch_add(1, Ordering::SeqCst)).with_on_all_ready(move || _ = al.fetch_add(1, Ordering::SeqCst)),
      ..Default::default()
    };
    let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
    svc.register_template("warm.cordis", "<p>warm</p>").unwrap();
    mount_empty(&ctx, &["/warm", "warm.cordis"]);
    for _ in 0..2 {
      let (st, _, body) = inject_bytes(&server, "/warm").await;
      assert_eq!((st, body.as_str()), (200, "<p>warm</p>"));
    }
    assert_eq!((shell_calls.load(Ordering::SeqCst), all_calls.load(Ordering::SeqCst)), (2, 2), "both cold and warm requests must fire on_shell_ready and on_all_ready");
    ctx.fiber().dispose().await.unwrap();

    // Pre-aborted abort_signal must not be bypassed on warm cache or masked by per-request AbortController.
    let abort_ctrl = cordis_ssr::AbortController::new();
    abort_ctrl.abort();
    let on_err_calls = Arc::new(AtomicUsize::new(0));
    let oe = Arc::clone(&on_err_calls);
    let abort_cfg =
      TemplateConfig { render_options: RenderOptions::default().with_abort_signal(abort_ctrl.signal()).with_on_error(move |_| _ = oe.fetch_add(1, Ordering::SeqCst)), ..Default::default() };
    let (actx, aserver, asvc) = start_server_with_templates(Some(abort_cfg)).await;
    asvc.register_template("aborted.cordis", "<p>never</p>").unwrap();
    mount_empty(&actx, &["/aborted", "aborted.cordis"]);
    for attempt in 0..2 {
      let (st, _, _) = inject_bytes(&aserver, "/aborted").await;
      assert_eq!(st, 500, "pre-aborted signal must fail on attempt {attempt}");
    }
    assert!(on_err_calls.load(Ordering::SeqCst) >= 2, "expected on_error to fire for cold and warm pre-aborted requests, got {}", on_err_calls.load(Ordering::SeqCst));
    actx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn mounted_route_errors_strip_upstream_headers_and_run_error_hooks_safely() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let cfg = TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::ZERO, ..Default::default() };
    let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
    svc.register_host_fn("boom", |_| Err("TOP_SECRET_CREDENTIAL".into()));
    svc.register_template("boom.cordis", "<p>{boom()}</p>").unwrap();
    svc.register_template("ok.cordis", "<p>ok</p>").unwrap();

    // Upstream middleware injects caching, session, and CORS headers before route runs.
    ctx
      .on_cascade_async::<cordis_server::ServerRequestEvent, _>(
        |p, next| {
          p.res
            .set_header("cache-control", "public, max-age=3600")
            .set_header("set-cookie", "sid=secret")
            .set_header("etag", "\"v1\"")
            .set_header("access-control-allow-origin", "https://app.example")
            .set_header("vary", "Origin");
          Box::pin(next())
        },
        Default::default(),
      )
      .unwrap();

    let global_hits = Arc::new(AtomicUsize::new(0));
    let gh = Arc::clone(&global_hits);
    server
      .on_error(&ctx, move |_err, _req, res| {
        let gh = Arc::clone(&gh);
        async move {
          gh.fetch_add(1, Ordering::SeqCst);
          // Non-finalizing hook setting a header must be reset by cordis-server.
          res.set_header("x-leaked-from-hook", "nope");
          Ok(())
        }
      })
      .unwrap();

    let group_hits = Arc::new(AtomicUsize::new(0));
    let grp_h = Arc::clone(&group_hits);
    let grp = server.group(&ctx, "/scoped");
    grp
      .on_error(move |_err, _req, res| {
        let grp_h = Arc::clone(&grp_h);
        async move {
          grp_h.fetch_add(1, Ordering::SeqCst);
          res.status(418).text("custom-group-error");
          Ok(())
        }
      })
      .unwrap();

    let panic_grp = server.group(&ctx, "/panic");
    panic_grp
      .on_error(|_err, _req, res| async move {
        res.set_header("x-panic-leak", "bad");
        panic!("intentional test hook panic");
      })
      .unwrap();

    mount_empty(&ctx, &["/missing", "nope.cordis", "/boom", "boom.cordis", "/ok", "ok.cordis", "/scoped/missing", "nope.cordis", "/panic/boom", "boom.cordis"]);

    for (path, exp_status) in [("/missing", 404), ("/boom", 500)] {
      let (st, hdrs, body) = inject_bytes(&server, path).await;
      assert_eq!(st, exp_status, "status for {path}");
      assert!(hdrs.get("cache-control").is_none(), "cache-control leaked on {path}");
      assert!(hdrs.get("set-cookie").is_none(), "set-cookie leaked on {path}");
      assert!(hdrs.get("etag").is_none(), "etag leaked on {path}");
      assert!(hdrs.get("x-leaked-from-hook").is_none(), "non-finalizing hook header leaked on {path}");
      assert_eq!(hdrs.get("access-control-allow-origin"), Some("https://app.example"), "CORS header lost on {path}");
      assert_eq!(hdrs.get("vary"), Some("Origin"), "vary header lost on {path}");
      assert!(!body.contains("TOP_SECRET_CREDENTIAL"));
    }

    let _held = svc.try_acquire_render_permit().unwrap();
    let (st503, hdr503, _) = inject_bytes(&server, "/ok").await;
    assert_eq!((st503, hdr503.get("retry-after")), (503, Some("1")));
    assert!(hdr503.get("cache-control").is_none() && hdr503.get("set-cookie").is_none() && hdr503.get("etag").is_none());
    assert_eq!(hdr503.get("access-control-allow-origin"), Some("https://app.example"));
    drop(_held);
    assert_eq!(global_hits.load(Ordering::SeqCst), 3, "Server::on_error must run for 404, 500, and 503");

    // Scoped group.on_error handles /scoped/missing.
    let (st_grp, hdr_grp, body_grp) = inject_bytes(&server, "/scoped/missing").await;
    assert_eq!((st_grp, body_grp.as_str()), (418, "custom-group-error"));
    assert!(hdr_grp.get("cache-control").is_none() && hdr_grp.get("set-cookie").is_none());
    assert_eq!(group_hits.load(Ordering::SeqCst), 1);

    // Panicking on_error hook is caught safely without leaking headers or crashing the server.
    let (st_p, hdr_p, _) = inject_bytes(&server, "/panic/boom").await;
    assert_eq!(st_p, 500);
    assert!(hdr_p.get("x-panic-leak").is_none() && hdr_p.get("set-cookie").is_none());
    ctx.fiber().dispose().await.unwrap();
  }
}

#[test]
fn render_context_for_validates_plan_identity_overrides_and_preserves_host_fns() {
  let svc = TemplateService::new();
  svc.register_host_fn("shout", |args| {
    let s = match args.first() {
      Some(TemplateValue::String(v)) => v.to_uppercase(),
      _ => String::new(),
    };
    Ok(TemplateValue::String(s))
  });
  register_templates(
    &svc,
    &[
      "app/badge.cordis", "<em>{props.a}:{props.b}:{props.c}</em>", "app/card.cordis", "---\nimport Badge from './badge.cordis';\n---\n<section><Badge a=\"1\" b=\"2\" c=\"3\" /><slot /></section>",
      "app/page.cordis", "---\nimport Card from './card.cordis';\n---\n<Card><Extra /></Card>",
    ],
  );
  // Warm up the ResolvedPlan for both app/card.cordis and app/page.cordis.
  assert_eq!(svc.render("app/card.cordis", &HashMap::new()).unwrap().html, "<section><em>1:2:3</em></section>");
  assert_eq!(svc.render("app/card.cordis", &HashMap::new()).unwrap().html, "<section><em>1:2:3</em></section>");
  let _ = svc.render_context_for("app/page.cordis").unwrap();
  let _ = svc.render_context_for("app/page.cordis").unwrap();

  // 1. Mismatched template with fewer props must not panic in MappedProps or dispatch wrong component.
  let rc_card = svc.render_context_for("app/card.cordis").unwrap();
  let mismatched = compile("<Other x=\"1\" y=\"2\" />");
  let err = cordis_template::render_to_string(&mismatched, &HashMap::new(), &rc_card).unwrap_err();
  assert!(matches!(err, TemplateError::Render(ref m) if m.contains("Other")), "expected unregistered Other error, got {err:?}");

  // 2. Host functions registered on TemplateService must be preserved even when target template has no host calls.
  let host_tpl = compile("<p>{shout('hello')}</p>");
  assert_eq!(cordis_template::render_to_string(&host_tpl, &HashMap::new(), &rc_card).unwrap(), "<p>HELLO</p>");

  // 3. Mutating rc.components (adding a new component + overriding an imported component with a host call)
  //    must be honored even after ResolvedPlan is warm.
  let page_tpl = svc.get_by_path("app/page.cordis").unwrap();
  let mut rc_add = svc.render_context_for("app/page.cordis").unwrap();
  Arc::make_mut(&mut rc_add.components).insert("Extra".into(), Arc::new(compile("<b>{shout('hi')}</b>")));
  assert_eq!(cordis_template::render_to_string(&page_tpl, &HashMap::new(), &rc_add).unwrap(), "<section><em>1:2:3</em><b>HI</b></section>");

  let mut rc_override = svc.render_context_for("app/page.cordis").unwrap();
  {
    let comps = Arc::make_mut(&mut rc_override.components);
    comps.insert("Card".into(), Arc::new(compile("<div class=\"custom\">{shout('ok')}<slot /></div>")));
    comps.insert("Extra".into(), Arc::new(compile("<span>!</span>")));
  }
  assert_eq!(cordis_template::render_to_string(&page_tpl, &HashMap::new(), &rc_override).unwrap(), "<div class=\"custom\">OK<span>!</span></div>");

  // 4. Removing an imported component from rc.components must not fall back to stale ResolvedPlan / scoped map.
  let mut rc_removed = svc.render_context_for("app/page.cordis").unwrap();
  Arc::make_mut(&mut rc_removed.components).remove("Card");
  let err = cordis_template::render_to_string(&page_tpl, &HashMap::new(), &rc_removed).unwrap_err();
  assert!(matches!(err, TemplateError::Render(ref m) if m.contains("Card")), "expected unregistered Card error, got {err:?}");
}

#[cfg(feature = "server")]
#[tokio::test]
async fn ssr_head_and_slot_resolver_enforce_timeouts_error_modes_output_limit_and_cancellation() {
  use crate::get_req;
  use cordis_server::{Server, ServerConfig};
  use cordis_ssr::{ErrorMode, Html, RenderHead, RenderOptions};
  use cordis_template::{
    SERVICE_TEMPLATE_SLOT_RESOLVER, SlotFuture, TemplateConfig, TemplateService, TemplateSlotResolver, TemplateSlotResolverService, mount_template_route, mount_template_stream_route,
  };
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::time::Duration;

  struct DropFlag(Arc<AtomicBool>);
  impl Drop for DropFlag {
    fn drop(&mut self) {
      self.0.store(true, Ordering::SeqCst);
    }
  }
  struct ResumeTimeOnDrop;
  impl Drop for ResumeTimeOnDrop {
    fn drop(&mut self) {
      tokio::time::resume();
    }
  }
  enum ResolverMode {
    Slow(Arc<tokio::sync::Notify>),
    Fail,
    Oversized,
    WaitCancel(Arc<AtomicBool>, Arc<tokio::sync::Notify>),
  }
  struct TestSlotResolver(ResolverMode);
  impl TemplateSlotResolver for TestSlotResolver {
    fn has_providers(&self) -> bool {
      true
    }
    fn resolve_slot(&self, slot_name: &str, _props: &[u8]) -> SlotFuture {
      if slot_name != "target" {
        return Box::pin(async { Ok(None) });
      }
      match &self.0 {
        ResolverMode::Slow(entered) => {
          let entered = Arc::clone(entered);
          Box::pin(async move {
            entered.notify_one();
            futures_util::future::pending().await
          })
        }
        ResolverMode::Fail => Box::pin(async { Err(TemplateError::Render("slot provider boom".to_owned())) }),
        ResolverMode::Oversized => Box::pin(async { Ok(Some("X".repeat(256))) }),
        ResolverMode::WaitCancel(d, e) => {
          let (d, e) = (Arc::clone(d), Arc::clone(e));
          Box::pin(async move {
            let _guard = DropFlag(d);
            e.notify_one();
            futures_util::future::pending::<Result<Option<String>, TemplateError>>().await
          })
        }
      }
    }
  }

  let cfg_opts = |opts: RenderOptions| TemplateConfig { render_options: opts, ..Default::default() };
  let slow_head = |entered: Arc<tokio::sync::Notify>| {
    let mut h = RenderHead::new();
    h.register_async_fn(move |_| {
      let entered = Arc::clone(&entered);
      async move {
        entered.notify_one();
        futures_util::future::pending::<Vec<Html>>().await
      }
    });
    h
  };
  async fn run_case(cfg: TemplateConfig, resolver: Option<ResolverMode>, head: Option<RenderHead>, stream: bool) -> (u16, String, Vec<String>) {
    use futures_util::StreamExt as _;
    let ctx = cordis_core::Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    let svc = Arc::new(TemplateService::with_config(cfg));
    svc.register_template("page.cordis", "<div><slot name=\"target\">FALLBACK_VAL</slot></div>").unwrap();
    let _tp = ctx.provide(Arc::clone(&svc)).unwrap();
    let _rp = resolver.map(|m| ctx.provide_named(SERVICE_TEMPLATE_SLOT_RESOLVER, Arc::new(TemplateSlotResolverService::new(Arc::new(TestSlotResolver(m))))).unwrap());
    let _hp = head.map(|h| ctx.provide_named("std:ssr", Arc::new(h)).unwrap());
    svc.bind_context(&ctx);
    if stream {
      mount_template_stream_route(&ctx, "/p", "page.cordis", |_| HashMap::new()).unwrap();
    } else {
      mount_template_route(&ctx, "/p", "page.cordis", |_| HashMap::new()).unwrap();
    }
    let resp = server.inject(get_req("/p")).await;
    let mut stream_errors = Vec::new();
    let body = match resp.body {
      cordis_server::FinalizedBody::Empty | cordis_server::FinalizedBody::Head { .. } => String::new(),
      cordis_server::FinalizedBody::Bytes(b) => crate::decode_body_str(resp.headers.get("content-type"), b.to_vec()),
      cordis_server::FinalizedBody::Stream { mut stream, .. } => {
        let mut out = Vec::new();
        while let Some(chunk) = stream.next().await {
          match chunk {
            Ok(b) => out.extend_from_slice(&b),
            Err(err) => stream_errors.push(err.to_string()),
          }
        }
        String::from_utf8(out).unwrap()
      }
      cordis_server::FinalizedBody::NativeStream { mut stream, .. } => {
        let mut out = Vec::new();
        while let Some(chunk) = stream.next().await {
          match chunk {
            Ok(b) => out.extend_from_slice(&b),
            Err(err) => stream_errors.push(err.to_string()),
          }
        }
        String::from_utf8(out).unwrap()
      }
    };
    ctx.fiber().dispose().await.unwrap();
    (resp.status, body, stream_errors)
  }
  async fn run_case_with_advance(
    cfg: TemplateConfig, resolver: Option<ResolverMode>, head: Option<RenderHead>, stream: bool, entered: Arc<tokio::sync::Notify>, advance: Duration,
  ) -> (u16, String, Vec<String>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context as TaskContext, Poll, Wake, Waker};
    struct WakeCounter {
      wakes: AtomicUsize,
      notify: tokio::sync::Notify,
    }
    impl Wake for WakeCounter {
      fn wake(self: Arc<Self>) {
        self.wake_by_ref();
      }
      fn wake_by_ref(self: &Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
        self.notify.notify_one();
      }
    }
    let has_head = head.is_some();
    let mut fut = std::pin::pin!(run_case(cfg, resolver, head, stream));
    let counter = Arc::new(WakeCounter { wakes: AtomicUsize::new(0), notify: tokio::sync::Notify::new() });
    let waker = Waker::from(Arc::clone(&counter));
    fn poll_once<F: Future>(f: &mut std::pin::Pin<&mut F>, waker: &Waker) -> Option<F::Output> {
      let mut cx = TaskContext::from_waker(waker);
      match f.as_mut().poll(&mut cx) {
        Poll::Ready(res) => Some(res),
        Poll::Pending => None,
      }
    }
    let (mut got_entered, mut wakes_at_enter) = (false, 0usize);
    while !got_entered {
      wakes_at_enter = counter.wakes.load(Ordering::SeqCst);
      if let Some(res) = poll_once(&mut fut, &waker) {
        panic!("expected slow case to enter pending future before completing: {res:?}");
      }
      tokio::select! {
        biased;
        _ = entered.notified() => got_entered = true,
        _ = counter.notify.notified() => {}
      }
    }
    // When RenderHead runs concurrently with spawn_blocking template eval, wait for the blocking
    // render task to complete and settle into try_join's Done state before jumping virtual time.
    if has_head {
      if counter.wakes.load(Ordering::SeqCst) == wakes_at_enter {
        counter.notify.notified().await;
      }
      assert!(poll_once(&mut fut, &waker).is_none(), "expected slow head case to stay pending after render settled");
    }
    let _resume = ResumeTimeOnDrop;
    tokio::time::pause();
    tokio::time::advance(advance).await;
    tokio::time::timeout(Duration::from_secs(5), fut).await.expect("timed-out case must complete after deterministic advance")
  }

  // 1. Slow slot resolver respects boundary_timeout + ErrorMode::Fallback vs Strict (buffered & streaming).
  let to = Some(Duration::from_secs(1));
  let advance = Duration::from_secs(2);
  let fb_cfg = cfg_opts(RenderOptions::default().with_boundary_timeout(to).with_error_mode(ErrorMode::Fallback));
  let entered = Arc::new(tokio::sync::Notify::new());
  let (st_fb, body_fb, errs_fb) = run_case_with_advance(fb_cfg.clone(), Some(ResolverMode::Slow(Arc::clone(&entered))), None, false, entered, advance).await;
  assert_eq!((st_fb, body_fb.as_str(), errs_fb.is_empty()), (200, "<div>FALLBACK_VAL</div>", true));
  let entered = Arc::new(tokio::sync::Notify::new());
  let (st_fb_s, body_fb_s, errs_fb_s) = run_case_with_advance(fb_cfg, Some(ResolverMode::Slow(Arc::clone(&entered))), None, true, entered, advance).await;
  assert_eq!(st_fb_s, 200);
  assert!(errs_fb_s.is_empty(), "streaming fallback slow slot must not emit stream errors: {errs_fb_s:?}");
  assert!(body_fb_s.contains("FALLBACK_VAL"), "streaming fallback: {body_fb_s}");
  let strict_cfg = cfg_opts(RenderOptions::default().with_boundary_timeout(to).with_error_mode(ErrorMode::Strict));
  let entered = Arc::new(tokio::sync::Notify::new());
  assert_eq!(run_case_with_advance(strict_cfg.clone(), Some(ResolverMode::Slow(Arc::clone(&entered))), None, false, entered, advance).await.0, 500);
  let entered = Arc::new(tokio::sync::Notify::new());
  let (st_strict_s, _, errs_strict_s) = run_case_with_advance(strict_cfg.clone(), Some(ResolverMode::Slow(Arc::clone(&entered))), None, true, entered, advance).await;
  assert!(st_strict_s == 500 || !errs_strict_s.is_empty(), "streaming strict slow slot must fail: status={st_strict_s}, errs={errs_strict_s:?}");

  // 2. Failing slot resolver respects ErrorMode::Fallback vs Strict (buffered & streaming).
  let err_fb_cfg = cfg_opts(RenderOptions::default().with_error_mode(ErrorMode::Fallback));
  let (st_err_fb, body_err_fb, errs_err_fb) = run_case(err_fb_cfg.clone(), Some(ResolverMode::Fail), None, false).await;
  assert_eq!((st_err_fb, body_err_fb.as_str(), errs_err_fb.is_empty()), (200, "<div>FALLBACK_VAL</div>", true));
  let (st_err_fb_s, body_err_fb_s, errs_err_fb_s) = run_case(err_fb_cfg, Some(ResolverMode::Fail), None, true).await;
  assert_eq!(st_err_fb_s, 200);
  assert!(errs_err_fb_s.is_empty(), "streaming fallback failing slot must not emit stream errors: {errs_err_fb_s:?}");
  assert!(body_err_fb_s.contains("FALLBACK_VAL"), "streaming fallback failing slot: {body_err_fb_s}");
  assert_eq!(run_case(strict_cfg.clone(), Some(ResolverMode::Fail), None, false).await.0, 500);
  let (st_err_strict_s, _, errs_err_strict_s) = run_case(strict_cfg, Some(ResolverMode::Fail), None, true).await;
  assert!(st_err_strict_s == 500 || !errs_err_strict_s.is_empty(), "streaming strict failing slot must fail: status={st_err_strict_s}, errs={errs_err_strict_s:?}");

  // 3. Slow RenderHead async hook respects render_timeout and ErrorMode (Fallback vs Strict, buffered & streaming).
  let head_fb_cfg = cfg_opts(RenderOptions::default().with_render_timeout(to).with_error_mode(ErrorMode::Fallback));
  let head_strict_cfg = cfg_opts(RenderOptions::default().with_render_timeout(to).with_error_mode(ErrorMode::Strict));
  for stream in [false, true] {
    let entered = Arc::new(tokio::sync::Notify::new());
    let (st, body, errs) = run_case_with_advance(head_fb_cfg.clone(), None, Some(slow_head(Arc::clone(&entered))), stream, entered, advance).await;
    assert_eq!((st, body.as_str(), errs.is_empty()), (200, "<div>FALLBACK_VAL</div>", true), "slow head fallback stream={stream}: errs={errs:?}");
    let entered = Arc::new(tokio::sync::Notify::new());
    let (st_s, _, _) = run_case_with_advance(head_strict_cfg.clone(), None, Some(slow_head(Arc::clone(&entered))), stream, entered, advance).await;
    assert_eq!(st_s, 500, "slow head strict stream={stream}");
  }

  // 4. Oversized slot output and oversized head output respect max_output_bytes (buffered & streaming).
  let cap_cfg = cfg_opts(RenderOptions::default().with_max_output_bytes(Some(64)));
  assert_eq!(run_case(cap_cfg.clone(), Some(ResolverMode::Oversized), None, false).await.0, 500);
  let (st_ov_slot_s, _, errs_ov_slot_s) = run_case(cap_cfg.clone(), Some(ResolverMode::Oversized), None, true).await;
  assert!(st_ov_slot_s == 500 || !errs_ov_slot_s.is_empty(), "streaming oversized slot must fail: status={st_ov_slot_s}, errs={errs_ov_slot_s:?}");
  let mk_big_head = || {
    let mut big_head = RenderHead::new();
    big_head.register_fn(|_| vec![Html::Raw(format!("<meta name=\"description\" content=\"{}\">", "A".repeat(128)).into())]);
    big_head
  };
  assert_eq!(run_case(cap_cfg.clone(), None, Some(mk_big_head()), false).await.0, 500);
  let (st_ov_head_s, _, errs_ov_head_s) = run_case(cap_cfg, None, Some(mk_big_head()), true).await;
  assert!(st_ov_head_s == 500 || !errs_ov_head_s.is_empty(), "streaming oversized head must fail: status={st_ov_head_s}, errs={errs_ov_head_s:?}");

  // 5. Dropping an in-flight request cancels the slot resolver future immediately (CancelOnDrop).
  let dropped = Arc::new(AtomicBool::new(false));
  let entered = Arc::new(tokio::sync::Notify::new());
  let ctx = cordis_core::Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
  let svc = Arc::new(TemplateService::new());
  svc.register_template("cancel.cordis", "<div><slot name=\"target\">FB</slot></div>").unwrap();
  let _tp = ctx.provide(Arc::clone(&svc)).unwrap();
  let _rp = ctx
    .provide_named(SERVICE_TEMPLATE_SLOT_RESOLVER, Arc::new(TemplateSlotResolverService::new(Arc::new(TestSlotResolver(ResolverMode::WaitCancel(Arc::clone(&dropped), Arc::clone(&entered)))))))
    .unwrap();
  svc.bind_context(&ctx);
  mount_template_route(&ctx, "/cancel", "cancel.cordis", |_| HashMap::new()).unwrap();
  let handle = tokio::spawn(async move { server.inject(get_req("/cancel")).await });
  entered.notified().await;
  assert!(!dropped.load(Ordering::SeqCst));
  handle.abort();
  let _ = handle.await;
  assert!(dropped.load(Ordering::SeqCst), "slot resolver future must be dropped when request future is cancelled");
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn slot_resolver_per_slot_provider_check_300_item_loop_and_nested_fallback_slots() {
  use cordis_template::{SlotFuture, TemplateSlotResolver, TemplateSlotResolverService, render_to_string};

  struct SelectiveResolver {
    calls: Arc<AtomicUsize>,
  }
  impl TemplateSlotResolver for SelectiveResolver {
    fn has_providers(&self) -> bool {
      true
    }
    fn has_provider_for(&self, slot_name: &str) -> bool {
      matches!(slot_name, "matched" | "outer" | "inner")
    }
    fn resolve_slot(&self, slot_name: &str, _props: &[u8]) -> SlotFuture {
      self.calls.fetch_add(1, Ordering::SeqCst);
      match slot_name {
        "matched" => Box::pin(async { Ok(Some("<b>MATCHED</b>".to_owned())) }),
        "outer" => Box::pin(async { Ok(None) }),
        "inner" => Box::pin(async { Ok(Some("<em>INNER_RESOLVED</em>".to_owned())) }),
        other => panic!("unexpected resolve_slot call for unmatched slot `{other}`"),
      }
    }
  }

  let calls = Arc::new(AtomicUsize::new(0));
  let resolver = TemplateSlotResolverService::new(Arc::new(SelectiveResolver { calls: Arc::clone(&calls) }));
  let mut ctx = RenderContext::new().with_options(no_nonce_opts()).with_slot_resolver(resolver);
  ctx.options.max_suspense_boundaries = Some(4);

  // 1. Sync render_to_string succeeds on unmatched named slot even though another provider is active.
  let unmatched_tpl = compile(r#"<section><slot name="unmatched"><span>sync-fallback</span></slot></section>"#);
  assert_eq!(render_to_string(&unmatched_tpl, &HashMap::new(), &ctx).unwrap(), "<section><span>sync-fallback</span></section>");
  assert_eq!(calls.load(Ordering::SeqCst), 0);

  // 2. 300-item streaming loop with unmatched named slots does not exhaust max_suspense_boundaries (4) and emits zero swap scripts.
  let loop_tpl = compile(r#"<ul>{#each items as x}<li><slot name="unmatched">{x}</slot></li>{/each}</ul>"#);
  let items = props([("items", TemplateValue::List((0..300).map(TemplateValue::Int).collect()))]);
  let streamed_loop = collect_stream(render_stream(&loop_tpl, &items, &ctx).unwrap()).await;
  assert!(streamed_loop.starts_with("<ul><li>0</li>") && streamed_loop.ends_with("<li>299</li></ul>"));
  assert!(!streamed_loop.contains("<template") && !streamed_loop.contains("$cordisRC("), "expected zero swap scripts: {streamed_loop}");
  assert_eq!(calls.load(Ordering::SeqCst), 0);
  assert_eq!(render_to_string(&loop_tpl, &items, &ctx).unwrap(), streamed_loop);

  // 3. Nested named slot inside fallback content resolves cleanly when outer returns Ok(None).
  let nested_tpl = compile(r#"<article><slot name="outer"><div><slot name="inner">inner-fb</slot></div></slot></article>"#);
  let async_nested = render_to_string_async(&nested_tpl, &HashMap::new(), &ctx).await.unwrap();
  assert_eq!(async_nested, "<article><div><em>INNER_RESOLVED</em></div></article>");
  let mut in_order_ctx = ctx.clone();
  in_order_ctx.options.streaming_mode = cordis_ssr::StreamingMode::InOrder;
  let stream_nested = collect_stream(render_stream(&nested_tpl, &HashMap::new(), &in_order_ctx).unwrap()).await;
  assert_eq!(stream_nested, "<article><div><em>INNER_RESOLVED</em></div></article>");
  let ooo_nested = collect_stream(render_stream(&nested_tpl, &HashMap::new(), &ctx).unwrap()).await;
  assert!(ooo_nested.contains("inner-fb") && ooo_nested.contains("<em>INNER_RESOLVED</em>"), "unexpected OOO nested output: {ooo_nested}");

  // 4. Nested named slot inside error fallback resolves when outer async_slot fails in ErrorMode::Fallback.
  let mut err_ctx = RenderContext::new()
    .with_options(no_nonce_opts().with_error_mode(cordis_ssr::ErrorMode::Fallback).with_streaming_mode(cordis_ssr::StreamingMode::InOrder))
    .with_async_slot("outer", || async { Err(TemplateError::Render("outer boom".into())) })
    .with_async_slot("inner", || async { Ok("<i>RECOVERED</i>".into()) });
  assert_eq!(render_to_string_async(&nested_tpl, &HashMap::new(), &err_ctx).await.unwrap(), "<article><div><i>RECOVERED</i></div></article>");
  assert_eq!(collect_stream(render_stream(&nested_tpl, &HashMap::new(), &err_ctx).unwrap()).await, "<article><div><i>RECOVERED</i></div></article>");
  err_ctx.options.error_mode = cordis_ssr::ErrorMode::Strict;
  let strict_err = render_to_string_async(&nested_tpl, &HashMap::new(), &err_ctx).await.expect_err("strict mode must propagate async slot error");
  assert!(matches!(&strict_err, TemplateError::Render(m) if m.contains("outer boom")), "expected Render error containing `outer boom`, got {strict_err:?}");
}

#[cfg(feature = "server")]
#[tokio::test]
async fn mounted_routes_resolve_late_bound_head_and_slot_resolver_dynamically() {
  use crate::{inject_bytes, inject_stream, start_server_with_templates};
  use cordis_ssr::{RenderHead, h};
  use cordis_template::{SERVICE_TEMPLATE_SLOT_RESOLVER, SlotFuture, TemplateSlotResolver, TemplateSlotResolverService, mount_template_route, mount_template_stream_route};

  struct LateResolver(&'static str);
  impl TemplateSlotResolver for LateResolver {
    fn has_providers(&self) -> bool {
      true
    }
    fn has_provider_for(&self, slot_name: &str) -> bool {
      slot_name == "banner"
    }
    fn resolve_slot(&self, slot_name: &str, _props: &[u8]) -> SlotFuture {
      let val = self.0;
      let hit = slot_name == "banner";
      Box::pin(async move { Ok(hit.then(|| format!("<b>{val}</b>"))) })
    }
  }

  let (ctx, server, svc) = start_server_with_templates(None).await;
  svc.register_template("doc.cordis", r#"<!doctype html><html><head><title>T</title></head><body><slot name="banner">fallback</slot></body></html>"#).unwrap();
  mount_template_route(&ctx, "/buf", "doc.cordis", |_| HashMap::new()).unwrap();
  mount_template_stream_route(&ctx, "/stream", "doc.cordis", |_| HashMap::new()).unwrap();

  // Before late registration: no head injection, fallback slot rendered.
  let (st1, _, b1) = inject_bytes(&server, "/buf").await;
  let (sts1, _, bs1) = inject_stream(&server, "/stream").await;
  assert_eq!(
    (st1, b1.as_str(), sts1, bs1.as_str()),
    (200, "<!doctype html><html><head><title>T</title></head><body>fallback</body></html>", 200, "<!doctype html><html><head><title>T</title></head><body>fallback</body></html>")
  );

  // Late-register RenderHead and TemplateSlotResolverService AFTER mount.
  let mut head = RenderHead::new();
  head.register_fn(|_| vec![h("meta").attr("name", "late").attr("content", "yes")]);
  let _hp = ctx.provide_named("std:ssr", Arc::new(head)).unwrap();
  let _rp = ctx.provide_named(SERVICE_TEMPLATE_SLOT_RESOLVER, Arc::new(TemplateSlotResolverService::new(Arc::new(LateResolver("LATE_SLOT"))))).unwrap();

  let (st2, _, b2) = inject_bytes(&server, "/buf").await;
  let (sts2, _, bs2) = inject_stream(&server, "/stream").await;
  assert_eq!(st2, 200);
  assert_eq!(sts2, 200);
  assert!(b2.contains(r#"<meta name="late" content="yes"></head>"#) && b2.contains("<body><b>LATE_SLOT</b></body>"), "buf: {b2}");
  assert!(bs2.contains(r#"<meta name="late" content="yes"></head>"#) && bs2.contains("<b>LATE_SLOT</b>"), "stream: {bs2}");

  // Context-first precedence over TemplateService::set_slot_resolver.
  svc.set_slot_resolver(Some(TemplateSlotResolverService::new(Arc::new(LateResolver("BOUND_SLOT")))));
  let (_, _, b3) = inject_bytes(&server, "/buf").await;
  assert!(b3.contains("<b>LATE_SLOT</b>"), "context resolver must take precedence over bound resolver: {b3}");

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "server")]
#[tokio::test]
async fn native_ssr_head_hoisting_html5_markers_attrs_response_meta_link_headers_and_partials() {
  use crate::{extract_csp_nonce, inject_bytes, inject_stream, start_server_with_templates};
  use cordis_ssr::{RenderHead, RenderOptions, body_attrs, h, html_attrs};
  use cordis_template::{SERVICE_TEMPLATE_SLOT_RESOLVER, SlotFuture, TemplateConfig, TemplateSlotResolver, TemplateSlotResolverService, mount_template_route, mount_template_stream_route};

  // Resolver with no slot providers must NOT suppress native Rust RenderHead.
  struct ZeroWasmHeadResolver;
  impl TemplateSlotResolver for ZeroWasmHeadResolver {
    fn has_providers(&self) -> bool {
      false
    }
    fn resolve_slot(&self, _slot_name: &str, _props: &[u8]) -> SlotFuture {
      Box::pin(async { Ok(None) })
    }
  }

  let cfg = TemplateConfig { render_options: RenderOptions::default().with_emit_link_headers(true), ..Default::default() };
  let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
  let mut head = RenderHead::new();
  head.register_fn(|page| {
    page.response.set_status(201);
    page.response.insert_header("x-head-hook", "applied");
    vec![
      h("meta").attr("name", "injected").attr("content", page.path.clone()),
      h("link").attr("rel", "preload").attr("href", "/app.css").attr("as", "style"),
      h("script").text("window.__init=1"),
      html_attrs().attr("data-theme", "dark"),
      body_attrs().attr("class", "extra"),
    ]
  });
  let _hp = ctx.provide_named("std:ssr", Arc::new(head)).unwrap();
  let _rp = ctx.provide_named(SERVICE_TEMPLATE_SLOT_RESOLVER, Arc::new(TemplateSlotResolverService::new(Arc::new(ZeroWasmHeadResolver)))).unwrap();

  let tricky_doc = concat!(
    "<!doctype html><html lang=\"en\"><head>", "<!-- </head> -->", "<script>const s = \"</head>\";</script>", "<style>/* </head> */</style>", "<meta name=\"trap\" content=\"</head>\">",
    "<title>Tricky</title>", "</head >", "<body class=\"base\"><main>ok</main></body></html>"
  );
  svc.register_template("tricky.cordis", tricky_doc).unwrap();
  svc.register_template("partial.cordis", "<div class=\"frag\">hello</div>").unwrap();
  mount_template_route(&ctx, "/tricky-buf", "tricky.cordis", |_| HashMap::new()).unwrap();
  mount_template_stream_route(&ctx, "/tricky-stream", "tricky.cordis", |_| HashMap::new()).unwrap();
  mount_template_route(&ctx, "/partial-buf", "partial.cordis", |_| HashMap::new()).unwrap();
  mount_template_stream_route(&ctx, "/partial-stream", "partial.cordis", |_| HashMap::new()).unwrap();

  for (path, is_stream) in [("/tricky-buf", false), ("/tricky-stream", true)] {
    let (st, hdrs, body) = if is_stream { inject_stream(&server, path).await } else { inject_bytes(&server, path).await };
    assert_eq!((st, hdrs.get("x-head-hook")), (201, Some("applied")), "route {path}");
    assert!(hdrs.get("link").is_some_and(|l| l.contains("</app.css>; rel=preload; as=style")), "missing Link header on {path}: {:?}", hdrs.get("link"));
    let nonce = extract_csp_nonce(hdrs.get("content-security-policy").unwrap());
    let injected_meta = format!(r#"<meta name="injected" content="{path}">"#);
    let real_close = body.find("</head >").expect("real </head > preserved");
    let meta_pos = body.find(&injected_meta).expect("injected meta present");
    let trap_pos = body.find("<title>Tricky</title>").expect("title present");
    assert!(meta_pos > trap_pos && meta_pos < real_close, "head must be spliced before real </head > on {path}: {body}");
    assert!(body.contains(r#"<html lang="en" data-theme="dark">"#), "HtmlAttrs not merged on {path}: {body}");
    assert!(body.contains(r#"<body class="base extra">"#), "BodyAttrs not merged on {path}: {body}");
    assert!(body.contains(&format!(r#"<script nonce="{nonce}">window.__init=1</script>"#)), "CSP nonce not applied to head script on {path}: {body}");
  }

  // Partial fragments with non-empty head hooks remain unwrapped (no <!doctype html> / <html> / <body>).
  for (path, is_stream) in [("/partial-buf", false), ("/partial-stream", true)] {
    let (st, _, body) = if is_stream { inject_stream(&server, path).await } else { inject_bytes(&server, path).await };
    assert_eq!(st, 201);
    assert!(!body.contains("<!doctype") && !body.contains("<html") && !body.contains("<body") && body.ends_with("<div class=\"frag\">hello</div>"), "partial wrapped on {path}: {body}");
  }
  ctx.fiber().dispose().await.unwrap();

  // Partial fragments with an empty RenderHead (0 hooks) are returned unchanged and keep the sync inline fast path.
  let (ctx2, server2, svc2) = start_server_with_templates(None).await;
  let _hp2 = ctx2.provide_named("std:ssr", Arc::new(RenderHead::new())).unwrap();
  svc2.register_template("partial.cordis", "<div class=\"frag\">bare</div>").unwrap();
  mount_template_route(&ctx2, "/bare-buf", "partial.cordis", |_| HashMap::new()).unwrap();
  mount_template_stream_route(&ctx2, "/bare-stream", "partial.cordis", |_| HashMap::new()).unwrap();
  assert_eq!(inject_bytes(&server2, "/bare-buf").await.2, "<div class=\"frag\">bare</div>");
  {
    use std::task::{Context as TaskContext, Poll, Waker};
    let mut tcx = TaskContext::from_waker(Waker::noop());
    let mut fut = std::pin::pin!(server2.inject(crate::get_req("/bare-buf")));
    let Poll::Ready(resp) = fut.as_mut().poll(&mut tcx) else { panic!("empty RenderHead must keep head_active=false and stay on sync inline fast path") };
    let cordis_server::FinalizedBody::Bytes(bytes) = resp.body else { panic!("expected buffered bytes") };
    assert_eq!((resp.status, std::str::from_utf8(&bytes).unwrap()), (200, "<div class=\"frag\">bare</div>"));
  }
  assert_eq!(inject_stream(&server2, "/bare-stream").await.2, "<div class=\"frag\">bare</div>");
  ctx2.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn multi_comment_inline_css_sanitization_regression() {
  use cordis_ssr::{HeadElement, IntoHtml as _, is_safe_css, render_to_string as ssr_render_to_string};
  use cordis_template::render_to_string;

  let ctx = RenderContext::new();
  let empty = HashMap::new();

  // Safe CSS with two or more /* ... */ comments is preserved in style="..." and <style> (HeadElement::Style & template raw <style>).
  for safe_css in ["color: red; /* first */ background: blue; /* second */", "/* a */ display: flex; /* b */ gap: 8px; /* c */"] {
    assert!(is_safe_css(safe_css), "safe multi-comment CSS must pass: {safe_css:?}");
    let head_html = ssr_render_to_string(HeadElement::Style(safe_css.into()).into_html()).await;
    assert_eq!(head_html, format!("<style>{safe_css}</style>"));
    let static_tpl = compile(&format!("<div style=\"{safe_css}\"></div>"));
    assert_eq!(render_to_string(&static_tpl, &empty, &ctx).unwrap(), format!("<div style=\"{safe_css}\"></div>"));
    let dyn_tpl = compile("<div style={css}></div>");
    assert_eq!(render_to_string(&dyn_tpl, &props([("css", safe_css.into())]), &ctx).unwrap(), format!("<div style=\"{safe_css}\"></div>"));
  }
  let safe_sheet = "body { /* header */ margin: 0; /* body */ padding: 4px; }";
  assert!(is_safe_css(safe_sheet));
  assert_eq!(ssr_render_to_string(HeadElement::Style(safe_sheet.into()).into_html()).await, format!("<style>{safe_sheet}</style>"));
  assert_eq!(render_to_string(&compile(&format!("<style>{safe_sheet}</style>")), &empty, &ctx).unwrap(), format!("<style>{safe_sheet}</style>"));

  // Malicious CSS split across two or more /* ... */ comments is rejected in both style="..." and <style>.
  for bad_css in [
    "background: u/*1*/r/*2*/l(https://evil.test/x)", "width: expr/*1*/es/*2*/sion(alert(1))", "color: red; /*1*/ /*2*/ java/*3*/script:alert(1)", "/*1*/ @/*2*/im/*3*/port 'https://evil.test/a.css'",
    "color: red; /*1*/ behavior/*2*/: /*3*/ url(x.htc)", "color: red; /*1*/ -moz-/*2*/bind/*3*/ing: x",
  ] {
    assert!(!is_safe_css(bad_css), "malicious multi-comment CSS must be rejected: {bad_css:?}");
    assert_eq!(ssr_render_to_string(HeadElement::Style(bad_css.into()).into_html()).await, "");
    let static_tpl = compile(&format!("<div style=\"{bad_css}\"></div>"));
    assert_eq!(render_to_string(&static_tpl, &empty, &ctx).unwrap(), "<div style=\"\"></div>");
    let dyn_tpl = compile("<div style={css}></div>");
    assert_eq!(render_to_string(&dyn_tpl, &props([("css", bad_css.into())]), &ctx).unwrap(), "<div style=\"\"></div>");
  }
}

#[cfg(feature = "server")]
#[tokio::test]
async fn buffered_async_slot_offloads_eval_root_to_spawn_blocking() {
  use crate::{inject_bytes, start_server_with_templates};
  use cordis_template::mount_template_route;
  use std::sync::Mutex;

  let (ctx, server, svc) = start_server_with_templates(None).await;
  let caller_tid = std::thread::current().id();
  let eval_tid: Arc<Mutex<Option<std::thread::ThreadId>>> = Arc::new(Mutex::new(None));
  let eval_tid_cb = Arc::clone(&eval_tid);
  svc.register_host_fn("record_tid", move |_| {
    *eval_tid_cb.lock().unwrap() = Some(std::thread::current().id());
    Ok(TemplateValue::String("ok".into()))
  });
  svc.register_async_slot("slot_a", || async { Ok("<span>async</span>".into()) });
  svc.register_template("offload.cordis", r#"<div>{record_tid()}:<slot name="slot_a">fb</slot></div>"#).unwrap();
  mount_template_route(&ctx, "/offload", "offload.cordis", |_| HashMap::new()).unwrap();

  let (st, _, body) = inject_bytes(&server, "/offload").await;
  assert_eq!((st, body.as_str()), (200, "<div>ok:<span>async</span></div>"));
  let ran_on = eval_tid.lock().unwrap().expect("host fn must have executed");
  assert_ne!(ran_on, caller_tid, "eval_async_segments must run on spawn_blocking, not the async worker thread");
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "server")]
#[tokio::test(start_paused = true)]
async fn mounted_routes_share_single_unified_render_timeout_deadline_across_phases() {
  use crate::{inject_bytes, start_server_with_templates};
  use cordis_ssr::{ErrorMode, RenderHead, RenderOptions, h};
  use cordis_template::{TemplateConfig, mount_template_route};

  let cfg = TemplateConfig {
    render_options: RenderOptions::default().with_render_timeout(Some(Duration::from_millis(50))).with_boundary_timeout(None).with_error_mode(ErrorMode::Strict),
    ..Default::default()
  };
  let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
  let mut head = RenderHead::new();
  head.register_async_fn(|_| async {
    tokio::time::sleep(Duration::from_millis(35)).await;
    vec![h("meta").attr("name", "late").attr("content", "1")]
  });
  let _hp = ctx.provide_named("std:ssr", Arc::new(head)).unwrap();
  svc.register_async_slot("slow", || async {
    tokio::time::sleep(Duration::from_millis(35)).await;
    Ok("<p>done</p>".into())
  });
  svc.register_template("two_phase.cordis", r#"<!doctype html><html><head></head><body><slot name="slow">fb</slot></body></html>"#).unwrap();
  mount_template_route(&ctx, "/two-phase", "two_phase.cordis", |_| HashMap::new()).unwrap();

  // Concurrent async slot (35ms) + async head (35ms) complete in ~35ms < 50ms unified deadline -> 200 OK!
  let (st_ok, _, body_ok) = tokio::time::timeout(Duration::from_secs(1), inject_bytes(&server, "/two-phase")).await.unwrap();
  assert_eq!(st_ok, 200, "concurrent slot + head under 50ms deadline must succeed: {body_ok}");
  assert!(body_ok.contains("<p>done</p>") && body_ok.contains(r#"<meta name="late" content="1">"#), "expected slot and head output: {body_ok}");

  // Sequential phases exceeding the single unified 50ms deadline (35ms head + 35ms streaming in-order slot = 70ms > 50ms) still fail!
  let cfg_stream = TemplateConfig {
    render_options: RenderOptions::default()
      .with_render_timeout(Some(Duration::from_millis(50)))
      .with_boundary_timeout(None)
      .with_streaming_mode(cordis_ssr::StreamingMode::InOrder)
      .with_error_mode(ErrorMode::Strict),
    ..Default::default()
  };
  let (ctx_s, server_s, svc_s) = start_server_with_templates(Some(cfg_stream)).await;
  let mut head_s = RenderHead::new();
  head_s.register_async_fn(|_| async {
    tokio::time::sleep(Duration::from_millis(35)).await;
    vec![h("meta").attr("name", "late").attr("content", "1")]
  });
  let _hp_s = ctx_s.provide_named("std:ssr", Arc::new(head_s)).unwrap();
  svc_s.register_async_slot("slow", || async {
    tokio::time::sleep(Duration::from_millis(35)).await;
    Ok("<p>done</p>".into())
  });
  svc_s.register_template("two_phase.cordis", r#"<!doctype html><html><head></head><body><slot name="slow">fb</slot></body></html>"#).unwrap();
  cordis_template::mount_template_stream_route(&ctx_s, "/two-phase-stream", "two_phase.cordis", |_| HashMap::new()).unwrap();
  let mut fut = Box::pin(async {
    use futures_util::StreamExt as _;
    let resp = server_s.inject(crate::get_req("/two-phase-stream")).await;
    let mut stream_err = false;
    if let Some(mut stream) = resp.body.into_native_stream() {
      while let Some(chunk) = stream.next().await {
        if chunk.is_err() {
          stream_err = true;
        }
      }
    }
    (resp.status, stream_err)
  });
  tokio::select! { biased; _ = &mut fut => panic!("expected pending before 50ms"), _ = tokio::time::sleep(Duration::from_millis(49)) => {} }
  tokio::time::advance(Duration::from_millis(5)).await;
  let (st, stream_err) = tokio::time::timeout(Duration::from_secs(1), fut).await.unwrap();
  assert!(st == 500 || stream_err, "combined phases exceeding 1x render_timeout must fail (status={st}, stream_err={stream_err})");
  ctx_s.fiber().dispose().await.unwrap();
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "server")]
#[tokio::test]
async fn conditional_render_head_hooks_toggle_inline_fast_path_and_preserve_native_hooks() {
  use crate::{inject_bytes, start_server_with_templates};
  use cordis_server::{FinalizedBody, Request};
  use cordis_ssr::{RenderHead, h};
  use cordis_template::mount_template_route;
  use std::future::Future;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::task::{Context as TaskContext, Poll, Waker};

  let (ctx, server, svc) = start_server_with_templates(None).await;
  svc.register_template("frag.cordis", "<section>OK</section>").unwrap();
  mount_template_route(&ctx, "/frag", "frag.cordis", |_| HashMap::new()).unwrap();
  // Warm template cache so inline fast path is eligible.
  assert_eq!(svc.render("frag.cordis", &HashMap::new()).unwrap().html, "<section>OK</section>");

  let cond_active = Arc::new(AtomicBool::new(false));
  let cond_invocations = Arc::new(AtomicUsize::new(0));
  let mut head = RenderHead::new();
  let pred = Arc::clone(&cond_active);
  let calls = Arc::clone(&cond_invocations);
  head.register_async_fn_when(
    move || pred.load(Ordering::Acquire),
    move |_| {
      let calls = Arc::clone(&calls);
      async move {
        calls.fetch_add(1, Ordering::Relaxed);
        vec![h("meta").attr("name", "cond").attr("content", "on")]
      }
    },
  );
  assert!(!head.is_empty() && !head.has_active_hooks());
  let hp = ctx.provide_named("std:ssr", Arc::new(head)).unwrap();

  // Dormant conditional hook -> O(1) inline fast path resolves in a single poll without invoking hook.
  let mut tcx = TaskContext::from_waker(Waker::noop());
  let mut fast_fut = Box::pin(server.inject(Request::get("/frag")));
  let Poll::Ready(fast_resp) = fast_fut.as_mut().poll(&mut tcx) else {
    panic!("expected /frag to take O(1) inline fast path when conditional head hook is dormant");
  };
  let FinalizedBody::Bytes(fast_bytes) = fast_resp.body else { panic!("expected buffered bytes") };
  assert_eq!((fast_resp.status, std::str::from_utf8(&fast_bytes).unwrap()), (200, "<section>OK</section>"));
  assert_eq!(cond_invocations.load(Ordering::Relaxed), 0);

  // Activating conditional hook injects meta tag without wrapping partial fragment.
  cond_active.store(true, Ordering::Release);
  let (st_on, _, body_on) = inject_bytes(&server, "/frag").await;
  assert_eq!(st_on, 200);
  assert!(!body_on.to_ascii_lowercase().starts_with("<!doctype html>"), "partial must remain unwrapped: {body_on}");
  assert!(body_on.contains(r#"<meta name="cond" content="on">"#), "expected conditional meta: {body_on}");
  assert_eq!(cond_invocations.load(Ordering::Relaxed), 1);

  // Deactivating restores O(1) inline fast path immediately.
  cond_active.store(false, Ordering::Release);
  let mut restored_fut = Box::pin(server.inject(Request::get("/frag")));
  let Poll::Ready(restored_resp) = restored_fut.as_mut().poll(&mut tcx) else {
    panic!("expected /frag to restore O(1) inline fast path once conditional hook becomes dormant");
  };
  let FinalizedBody::Bytes(restored_bytes) = restored_resp.body else { panic!("expected buffered bytes") };
  assert_eq!((restored_resp.status, std::str::from_utf8(&restored_bytes).unwrap()), (200, "<section>OK</section>"));
  assert_eq!(cond_invocations.load(Ordering::Relaxed), 1);
  hp.dispose().await.unwrap();

  // Coexistence: native RenderHead hook + dormant conditional hook -> has_active_hooks() is true and only native runs.
  let mut mixed = RenderHead::new();
  mixed.register_fn(|_| vec![h("meta").attr("name", "native").attr("content", "yes")]);
  let pred2 = Arc::clone(&cond_active);
  let calls2 = Arc::clone(&cond_invocations);
  mixed.register_async_fn_when(
    move || pred2.load(Ordering::Acquire),
    move |_| {
      let calls2 = Arc::clone(&calls2);
      async move {
        calls2.fetch_add(1, Ordering::Relaxed);
        vec![h("meta").attr("name", "cond").attr("content", "on")]
      }
    },
  );
  assert!(mixed.has_active_hooks());
  let _hp2 = ctx.provide_named("std:ssr", Arc::new(mixed)).unwrap();
  let (st_mix, _, body_mix) = inject_bytes(&server, "/frag").await;
  assert_eq!(st_mix, 200);
  assert!(body_mix.contains(r#"<meta name="native" content="yes">"#), "native hook must run: {body_mix}");
  assert!(!body_mix.contains(r#"name="cond""#), "dormant conditional hook must not run: {body_mix}");
  assert_eq!(cond_invocations.load(Ordering::Relaxed), 1);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn bootstrap_validation_and_injection_across_sync_async_stream_and_service() {
  use cordis_ssr::NoncePolicy;
  use cordis_template::render_to_string;
  use futures_util::StreamExt;

  let static_tpl = compile("<!DOCTYPE html><html><body><p>ok</p></body></html>");
  let slot_tpl = compile("<!DOCTYPE html><html><body><slot name=\"feed\">fb</slot></body></html>");
  let empty_props = HashMap::new();

  let assert_render_err = |err: TemplateError, expected_needles: &[&str], label: &str| match err {
    TemplateError::Render(msg) => {
      for needle in expected_needles {
        assert!(msg.contains(needle), "{label}: expected TemplateError::Render containing {needle:?}, got {msg:?}");
      }
    }
    other => panic!("{label}: expected TemplateError::Render containing {expected_needles:?}, got {other:?}"),
  };

  // 1. Fail-closed rejection on cross-origin, protocol-relative, CRLF, and missing per-request nonce
  // across render_to_string, render_to_string_async (0-slot & 1-slot), and render_stream.
  let bad_cases: [(RenderOptions, &[&str]); 6] = [
    (RenderOptions::default().with_nonce("nonce-valid-123").with_bootstrap_scripts(["//evil.com/x.js"]), &["invalid bootstrap script URL", "//evil.com/x.js"]),
    (RenderOptions::default().with_nonce("nonce-valid-123").with_bootstrap_modules(["https://evil.com/m.js"]), &["invalid bootstrap script URL", "https://evil.com/m.js"]),
    (RenderOptions::default().with_nonce("nonce-valid-123").with_bootstrap_scripts(["/app.js\r\nX-Injected: 1"]), &["invalid bootstrap script URL", r"\r\n"]),
    (RenderOptions::default().with_nonce("nonce-valid-123").with_bootstrap_modules(["/mod.js\r\nX-Injected: 1"]), &["invalid bootstrap script URL", r"\r\n"]),
    (RenderOptions::default().with_nonce_policy(NoncePolicy::PerRequest).with_bootstrap_scripts(["/app.js"]), &["missing CSP nonce for NoncePolicy::PerRequest"]),
    (RenderOptions::default().with_nonce_policy(NoncePolicy::PerRequest).with_bootstrap_modules(["/mod.mjs"]), &["missing CSP nonce for NoncePolicy::PerRequest"]),
  ];
  for (opts, expected) in bad_cases {
    let ctx0 = RenderContext::new().with_options(opts.clone());
    assert_render_err(render_to_string(&static_tpl, &empty_props, &ctx0).expect_err("render_to_string must reject"), expected, "render_to_string");
    assert_render_err(render_to_string_async(&static_tpl, &empty_props, &ctx0).await.expect_err("render_to_string_async (0-slot) must reject"), expected, "render_to_string_async (0-slot)");
    let stream_err = match render_stream(&static_tpl, &empty_props, &ctx0) {
      Ok(mut s) => s.next().await.expect("render_stream (0-slot) must yield an error").expect_err("render_stream (0-slot) chunk must be Err"),
      Err(err) => err,
    };
    assert_render_err(stream_err, expected, "render_stream (0-slot)");

    let ctx1 = RenderContext::new().with_options(opts.clone()).with_async_slot("feed", || async { Ok("<span>live</span>".into()) });
    assert_render_err(render_to_string_async(&slot_tpl, &empty_props, &ctx1).await.expect_err("render_to_string_async (1-slot) must reject"), expected, "render_to_string_async (1-slot)");
  }

  // 2. Valid bootstrap scripts and modules emit nonce-bearing tags before </body></html> on all paths.
  let valid_opts = RenderOptions::default().with_nonce("nonce-abc-123").with_bootstrap_scripts(["/app.js"]).with_bootstrap_modules(["/mod.mjs"]);
  let expected_script = r#"<script nonce="nonce-abc-123" src="/app.js" async></script>"#;
  let expected_module = r#"<script nonce="nonce-abc-123" type="module" src="/mod.mjs" async></script>"#;

  let ctx0 = RenderContext::new().with_options(valid_opts.clone());
  let sync_html = render_to_string(&static_tpl, &empty_props, &ctx0).unwrap();
  let async0_html = render_to_string_async(&static_tpl, &empty_props, &ctx0).await.unwrap();
  let stream0_html = collect_stream(render_stream(&static_tpl, &empty_props, &ctx0).unwrap()).await;
  for (label, html) in [("render_to_string", &sync_html), ("render_to_string_async(0-slot)", &async0_html), ("render_stream(0-slot)", &stream0_html)] {
    assert!(html.contains(expected_script) && html.contains(expected_module), "{label} missing bootstrap tags: {html}");
    assert!(html.ends_with("</body></html>"), "{label} should inject before closing tail: {html}");
  }
  assert_eq!(sync_html, async0_html);
  assert_eq!(sync_html, stream0_html);

  let ctx1 = RenderContext::new().with_options(valid_opts.clone()).with_async_slot("feed", || async { Ok("<span>live</span>".into()) });
  let async1_html = render_to_string_async(&slot_tpl, &empty_props, &ctx1).await.unwrap();
  assert!(async1_html.contains("<span>live</span>") && async1_html.contains(expected_script) && async1_html.contains(expected_module), "1-slot async missing bootstrap tags: {async1_html}");
  assert!(async1_html.ends_with("</body></html>"), "1-slot async should inject before closing tail: {async1_html}");

  // 3. max_output_bytes enforcement accounts for bootstrap script tags.
  let tight_opts = valid_opts.with_max_output_bytes(Some(sync_html.len() - 1));
  let tight_ctx0 = RenderContext::new().with_options(tight_opts.clone());
  assert_render_err(
    render_to_string(&static_tpl, &empty_props, &tight_ctx0).expect_err("render_to_string must enforce max_output_bytes"),
    &["max output bytes"],
    "render_to_string (max_output_bytes)",
  );
  assert_render_err(
    render_to_string_async(&static_tpl, &empty_props, &tight_ctx0).await.expect_err("render_to_string_async (0-slot) must enforce max_output_bytes"),
    &["max output bytes"],
    "render_to_string_async (0-slot, max_output_bytes)",
  );
  let tight_stream_err = match render_stream(&static_tpl, &empty_props, &tight_ctx0) {
    Ok(mut s) => s.next().await.expect("render_stream (max_output_bytes) must yield an error").expect_err("render_stream (max_output_bytes) chunk must be Err"),
    Err(err) => err,
  };
  assert_render_err(tight_stream_err, &["max output bytes"], "render_stream (0-slot, max_output_bytes)");
  let tight_ctx1 = RenderContext::new().with_options(tight_opts).with_async_slot("feed", || async { Ok("<span>live</span>".into()) });
  assert_render_err(
    render_to_string_async(&slot_tpl, &empty_props, &tight_ctx1).await.expect_err("render_to_string_async (1-slot) must enforce max_output_bytes"),
    &["max output bytes"],
    "render_to_string_async (1-slot, max_output_bytes)",
  );

  // 4. TemplateService::render, render_with_cancel, and render_stream validate and emit bootstrap tags.
  for (bad_url, expected_frag) in [("//evil.com/x.js", "//evil.com/x.js"), ("/app.js\r\nX-Injected: 1", r"\r\n")] {
    let expected = ["invalid bootstrap script URL", expected_frag];
    let bad_cfg = TemplateConfig { render_options: RenderOptions::default().with_bootstrap_scripts([bad_url]), ..Default::default() };
    let (app, svc) = start_template_service_with_config(bad_cfg).await;
    svc.register_template("page.cordis", "<!DOCTYPE html><html><body><p>ok</p></body></html>").unwrap();
    assert_render_err(svc.render("page.cordis", &empty_props).expect_err("TemplateService::render must reject"), &expected, "TemplateService::render");
    assert_render_err(
      svc.render_with_cancel("page.cordis", &empty_props, Arc::new(AtomicBool::new(false))).expect_err("TemplateService::render_with_cancel must reject"),
      &expected,
      "TemplateService::render_with_cancel",
    );
    let svc_stream_err = match svc.render_stream("page.cordis", &empty_props) {
      Ok(mut s) => s.next().await.expect("TemplateService::render_stream must yield an error").expect_err("TemplateService::render_stream chunk must be Err"),
      Err(err) => err,
    };
    assert_render_err(svc_stream_err, &expected, "TemplateService::render_stream");
    app.fiber().dispose().await.unwrap();
  }

  let good_cfg = TemplateConfig { render_options: RenderOptions::default().with_bootstrap_scripts(["/app.js"]).with_bootstrap_modules(["/mod.mjs"]), ..Default::default() };
  let (app, svc) = start_template_service_with_config(good_cfg).await;
  svc.register_template("page.cordis", "<!DOCTYPE html><html><body><p>ok</p></body></html>").unwrap();
  let r1 = svc.render("page.cordis", &empty_props).unwrap().html;
  let r2 = svc.render_with_cancel("page.cordis", &empty_props, Arc::new(AtomicBool::new(false))).unwrap().html;
  let r3 = collect_stream(svc.render_stream("page.cordis", &empty_props).unwrap()).await;
  for (label, html) in [("svc.render", &r1), ("svc.render_with_cancel", &r2), ("svc.render_stream", &r3)] {
    assert!(html.contains(r#"src="/app.js" async></script>"#) && html.contains(r#"type="module" src="/mod.mjs" async></script>"#), "{label} missing bootstrap tags: {html}");
    assert!(html.contains("nonce=\""), "{label} missing per-request CSP nonce: {html}");
    assert!(html.ends_with("</body></html>"), "{label} should inject before closing tail: {html}");
  }
  app.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn mounted_http_routes_validate_bootstrap_and_emit_scripts_and_link_headers() {
  use crate::{extract_csp_nonce, inject_bytes, start_server_with_templates};
  use cordis_ssr::h;
  use cordis_template::{mount_template_route, mount_template_stream_route};

  // 1. Valid bootstrap scripts (with duplicate) + modules + inline content with emit_link_headers = true
  // across inline-eligible buffered, 1-slot buffered, head-hook buffered, and streaming routes.
  let cfg = TemplateConfig {
    render_options: RenderOptions::default()
      .with_emit_link_headers(true)
      .with_bootstrap_script_content("window.__BOOT__=1;")
      .with_bootstrap_scripts(["/app.js", "/app.js"])
      .with_bootstrap_modules(["/mod.mjs"]),
    ..Default::default()
  };
  let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
  svc.register_template("static.cordis", "<!DOCTYPE html><html><head></head><body><p>static</p></body></html>").unwrap();
  svc.register_template("slot.cordis", "<!DOCTYPE html><html><head></head><body><slot name=\"s\">fb</slot></body></html>").unwrap();
  // Warm cache so static.cordis would be inline-safe if bootstrap were not configured.
  assert!(svc.render("static.cordis", &HashMap::new()).is_ok());

  mount_template_route(&ctx, "/buf-static", "static.cordis", |_| HashMap::new()).unwrap();
  mount_template_stream_route(&ctx, "/stream-static", "static.cordis", |_| HashMap::new()).unwrap();

  let assert_valid_response = |label: &str, status: u16, headers: &cordis_server::Headers, body: &str| {
    assert_eq!(status, 200, "{label} status");
    let nonce = extract_csp_nonce(headers.get("content-security-policy").expect("CSP header"));
    let exp_inline = format!(r#"<script nonce="{nonce}">window.__BOOT__=1;</script>"#);
    let exp_script = format!(r#"<script nonce="{nonce}" src="/app.js" async></script>"#);
    let exp_mod = format!(r#"<script nonce="{nonce}" type="module" src="/mod.mjs" async></script>"#);
    assert_eq!(body.matches(&exp_inline).count(), 1, "{label} expected inline bootstrap script once with CSP nonce: {body}");
    assert!(body.contains(&exp_script) && body.contains(&exp_mod), "{label} missing nonce-bearing bootstrap tags: {body}");
    assert!(body.ends_with("</body></html>"), "{label} closing tail: {body}");
    let links: Vec<&str> = headers.get_all("link").into_iter().collect();
    assert_eq!(links, vec!["</app.js>; rel=preload; as=script", "</mod.mjs>; rel=modulepreload"], "{label} expected deduplicated Link preload headers, got {links:?}");
  };

  let (st_b, hdr_b, body_b) = inject_bytes(&server, "/buf-static").await;
  assert_valid_response("buf-static", st_b, &hdr_b, &body_b);
  assert_eq!(body_b.matches(r#"type="module" src="/mod.mjs""#).count(), 1);

  let resp_s = server.inject(crate::get_req("/stream-static")).await;
  let body_s = crate::drain_finalized_body(resp_s.body, "/stream-static").await;
  assert_eq!(resp_s.status, 200, "stream-static status");
  let nonce_s = extract_csp_nonce(resp_s.headers.get("content-security-policy").expect("CSP header"));
  assert_eq!(body_s.matches(&format!(r#"<script nonce="{nonce_s}">window.__BOOT__=1;</script>"#)).count(), 1);
  assert!(body_s.contains(&format!(r#"<script nonce="{nonce_s}" src="/app.js" async></script>"#)));
  assert!(body_s.contains(&format!(r#"<script nonce="{nonce_s}" type="module" src="/mod.mjs" async></script>"#)));
  assert!(body_s.ends_with("</body></html>"));
  let eh_links: Vec<&str> = resp_s.early_hints.iter().flat_map(|h| h.get_all("link")).collect();
  assert_eq!(eh_links, vec!["</app.js>; rel=preload; as=script", "</mod.mjs>; rel=modulepreload"], "stream-static expected 103 Early Hints Link headers");
  assert!(resp_s.headers.get_all("link").is_empty(), "stream-static must not duplicate Link headers already sent in 103 Early Hints");

  // 1-slot buffered route (exercises resolve_async_segments 1-slot fast path guard).
  svc.register_async_slot("s", || async { Ok("<span>slot</span>".into()) });
  mount_template_route(&ctx, "/buf-slot", "slot.cordis", |_| HashMap::new()).unwrap();
  let (st_sl, hdr_sl, body_sl) = inject_bytes(&server, "/buf-slot").await;
  assert_valid_response("buf-slot", st_sl, &hdr_sl, &body_sl);
  assert!(body_sl.contains("<span>slot</span>"));

  // Active RenderHead hook + bootstrap must NOT duplicate inline bootstrap content, scripts, or Link headers.
  let mut head = RenderHead::new();
  head.register_fn(|_| vec![h("meta").attr("name", "x").attr("content", "1")]);
  let _hp = ctx.provide_named("std:ssr", Arc::new(head)).unwrap();
  let (st_h, hdr_h, body_h) = inject_bytes(&server, "/buf-static").await;
  assert_valid_response("buf-static-with-head", st_h, &hdr_h, &body_h);
  assert!(body_h.contains(r#"<meta name="x" content="1">"#));
  assert_eq!(body_h.matches(r#"type="module" src="/mod.mjs""#).count(), 1, "bootstrap module must not be duplicated with RenderHead: {body_h}");
  let (st_slh, hdr_slh, body_slh) = inject_bytes(&server, "/buf-slot").await;
  assert_valid_response("buf-slot-with-head", st_slh, &hdr_slh, &body_slh);
  assert!(body_slh.contains(r#"<meta name="x" content="1">"#) && body_slh.contains("<span>slot</span>"));
  ctx.fiber().dispose().await.unwrap();

  // 1b. Empty bootstrap_script_content (Some("")) emits no script tag even with an active RenderHead hook.
  let empty_inline_cfg = TemplateConfig { render_options: RenderOptions::default().with_bootstrap_script_content(""), ..Default::default() };
  let (ctx_e, server_e, svc_e) = start_server_with_templates(Some(empty_inline_cfg)).await;
  svc_e.register_template("empty.cordis", "<!DOCTYPE html><html><head></head><body><p>empty</p></body></html>").unwrap();
  let mut head_e = RenderHead::new();
  head_e.register_fn(|_| vec![h("meta").attr("name", "e").attr("content", "1")]);
  let _hp_e = ctx_e.provide_named("std:ssr", Arc::new(head_e)).unwrap();
  mount_template_route(&ctx_e, "/empty-inline", "empty.cordis", |_| HashMap::new()).unwrap();
  let (st_e, _, body_e) = inject_bytes(&server_e, "/empty-inline").await;
  assert_eq!(st_e, 200);
  assert!(body_e.contains(r#"<meta name="e" content="1">"#) && !body_e.contains("<script"), "empty bootstrap_script_content must emit no script tag: {body_e}");
  ctx_e.fiber().dispose().await.unwrap();

  // 2. emit_link_headers = false still emits bootstrap scripts but omits Link headers.
  let no_link_cfg = TemplateConfig { render_options: RenderOptions::default().with_emit_link_headers(false).with_bootstrap_scripts(["/app.js"]), ..Default::default() };
  let (ctx2, server2, svc2) = start_server_with_templates(Some(no_link_cfg)).await;
  svc2.register_template("p.cordis", "<p>no-link</p>").unwrap();
  mount_template_route(&ctx2, "/no-link", "p.cordis", |_| HashMap::new()).unwrap();
  let (st2, hdr2, body2) = inject_bytes(&server2, "/no-link").await;
  assert_eq!(st2, 200);
  let nonce2 = extract_csp_nonce(hdr2.get("content-security-policy").expect("CSP header"));
  assert!(body2.contains(&format!(r#"<script nonce="{nonce2}" src="/app.js" async></script>"#)));
  assert!(hdr2.get_all("link").is_empty(), "expected no Link header when emit_link_headers=false");
  ctx2.fiber().dispose().await.unwrap();

  // 3. Invalid bootstrap URLs fail closed with 500 on both buffered and streaming mounted routes.
  for bad_url in ["//evil.com/x.js", "/app.js\r\nX-Injected: 1"] {
    let bad_cfg = TemplateConfig { render_options: RenderOptions::default().with_bootstrap_scripts([bad_url]), ..Default::default() };
    let (bctx, bsrv, bsvc) = start_server_with_templates(Some(bad_cfg)).await;
    bsvc.register_template("p.cordis", "<p>ok</p>").unwrap();
    mount_template_route(&bctx, "/bad-buf", "p.cordis", |_| HashMap::new()).unwrap();
    mount_template_stream_route(&bctx, "/bad-stream", "p.cordis", |_| HashMap::new()).unwrap();
    let (st_buf, _, _) = inject_bytes(&bsrv, "/bad-buf").await;
    let (st_str, _, _) = inject_bytes(&bsrv, "/bad-stream").await;
    assert_eq!((st_buf, st_str), (500, 500), "expected 500 fail-closed for {bad_url}");
    bctx.fiber().dispose().await.unwrap();
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn buffered_template_response_preserves_nonce_link_headers_and_serde_compat() {
  use cordis_core::CallableService;
  use cordis_ssr::NoncePolicy;
  use cordis_template::{TEMPLATE_SERVICE_NAME, TemplateResponse};
  use serde_json::json;

  // 1. Declaratively deserialize TemplateConfig with bootstrap_scripts and bootstrap_modules.
  let cfg: TemplateConfig = serde_json::from_value(json!({
    "render_options": {
      "nonce_policy": "per_request",
      "emit_link_headers": true,
      "bootstrap_scripts": ["/assets/app.js", "/assets/app.js"],
      "bootstrap_modules": ["/assets/mod.mjs"]
    }
  }))
  .expect("declarative TemplateConfig with bootstrap fields");

  let root = cordis_core::Context::new();
  let svc = Arc::new(TemplateService::with_config(cfg));
  let _prov = root.provide(Arc::clone(&svc)).unwrap();
  let scoped = root.get_named::<TemplateService>(TEMPLATE_SERVICE_NAME).expect("scoped TemplateService");

  let formatted_tpl = "<!DOCTYPE html>\n<html>\n<head></head>\n<body>\n  <p>Hello {name}</p>\n</body>\n</html>\n";
  svc.register_template("page.cordis", formatted_tpl).unwrap();
  let p = props([("name", TemplateValue::String("Cordis".into()))]);
  let expected_links = vec!["</assets/app.js>; rel=preload; as=script".to_owned(), "</assets/mod.mjs>; rel=modulepreload".to_owned()];

  let verify_resp = |label: &str, resp: &TemplateResponse| -> String {
    let nonce = resp.nonce.clone().unwrap_or_else(|| panic!("{label}: expected non-empty CSP nonce"));
    assert_eq!(nonce.len(), 22, "{label}: nonce length");
    let exp_script = format!(r#"<script nonce="{nonce}" src="/assets/app.js" async></script>"#);
    let exp_mod = format!(r#"<script nonce="{nonce}" type="module" src="/assets/mod.mjs" async></script>"#);
    assert!(resp.html.contains(&exp_script) && resp.html.contains(&exp_mod), "{label}: missing nonce-bearing scripts in {}", resp.html);
    assert!(resp.html.ends_with(&format!("{exp_script}{exp_mod}</body>\n</html>\n")), "{label}: scripts must precede formatted closing tail: {}", resp.html);
    assert_eq!(resp.link_headers, expected_links, "{label}: link_headers");
    nonce
  };

  let r_render = svc.render("page.cordis", &p).unwrap();
  let r_cancel = svc.render_with_cancel("page.cordis", &p, None).unwrap();
  let r_call = TemplateService::call_with_cancel(&scoped, TemplateRequest { path: "page.cordis".into(), props: p.clone() }, None).unwrap();
  let permit = svc.try_acquire_render_permit().unwrap();
  let r_permit = TemplateService::call_with_permit_and_cancel(&scoped, TemplateRequest { path: "page.cordis".into(), props: p.clone() }, permit, None).unwrap();
  let r_invoke = svc.invoke(&scoped, TemplateRequest { path: "page.cordis".into(), props: p.clone() }).unwrap();

  let n1 = verify_resp("render", &r_render);
  let n2 = verify_resp("render_with_cancel", &r_cancel);
  let n3 = verify_resp("call_with_cancel", &r_call);
  let n4 = verify_resp("call_with_permit_and_cancel", &r_permit);
  let n5 = verify_resp("CallableService::invoke", &r_invoke);
  let unique: HashSet<&str> = [n1.as_str(), n2.as_str(), n3.as_str(), n4.as_str(), n5.as_str()].into_iter().collect();
  assert_eq!(unique.len(), 5, "per-request nonces must rotate across buffered entry points");

  // 2. serde_json round-trip, legacy JSON (without nonce/link_headers) deserialization, and postcard round-trip.
  let json_val = serde_json::to_value(&r_render).unwrap();
  let roundtrip_json: TemplateResponse = serde_json::from_value(json_val).unwrap();
  assert_eq!(roundtrip_json, r_render);

  let legacy_json = json!({ "digest": r_render.digest, "html": "<p>legacy</p>" });
  let legacy: TemplateResponse = serde_json::from_value(legacy_json).unwrap();
  assert_eq!(legacy.digest, r_render.digest);
  assert_eq!(legacy.html, "<p>legacy</p>");
  assert_eq!(legacy.nonce, None);
  assert!(legacy.link_headers.is_empty());

  let encoded = cordis_integrity::encode_postcard(&r_render).unwrap();
  let decoded: TemplateResponse = cordis_integrity::decode_postcard(&encoded).unwrap();
  assert_eq!(decoded, r_render);

  // 3. emit_link_headers = false preserves nonce and omits link_headers.
  let no_link_svc =
    TemplateService::with_config(TemplateConfig { render_options: RenderOptions::default().with_emit_link_headers(false).with_bootstrap_scripts(["/assets/app.js"]), ..Default::default() });
  no_link_svc.register_template("p.cordis", "<p>x</p>").unwrap();
  let r_nolink = no_link_svc.render("p.cordis", &HashMap::new()).unwrap();
  assert!(r_nolink.nonce.is_some());
  assert!(r_nolink.link_headers.is_empty());

  // 4. NoncePolicy::Disabled returns nonce = None while still returning link_headers.
  let disabled_svc =
    TemplateService::with_config(TemplateConfig { render_options: RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled).with_bootstrap_scripts(["/assets/app.js"]), ..Default::default() });
  disabled_svc.register_template("p.cordis", "<p>x</p>").unwrap();
  let r_disabled = disabled_svc.render("p.cordis", &HashMap::new()).unwrap();
  assert_eq!(r_disabled.nonce, None);
  assert_eq!(r_disabled.link_headers, vec!["</assets/app.js>; rel=preload; as=script".to_owned()]);

  // 5. Without bootstrap scripts, default PerRequest still mints a per-request nonce while link_headers is empty.
  let plain_svc = TemplateService::new();
  plain_svc.register_template("p.cordis", "<p>plain</p>").unwrap();
  let r_plain = plain_svc.render("p.cordis", &HashMap::new()).unwrap();
  assert!(r_plain.nonce.as_deref().is_some_and(|n| !n.is_empty()));
  assert!(r_plain.link_headers.is_empty());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn watcher_ancestor_dir_index_boundaries_strict_cordis_dirs_relative_root_and_cleanup() {
  use cordis_fs::WatchEventKind;
  use std::sync::RwLock;

  let cache = Arc::new(RwLock::new(TemplateCache::new()));
  {
    let mut c = cache.write().unwrap();
    insert_templates(
      &mut c,
      &[
        "/app/comp/a.cordis", "<p>comp-a</p>", "/app/components/b.cordis", "<p>components-b</p>", "/app/foo.cordis/bar.cordis", "<p>nested-in-cordis-dir</p>", "/app/baz.cordis", "<p>baz-file</p>",
        "/app/baz.cordis_extra.cordis", "<p>baz-extra</p>", "rel/page.cordis", "<p>rel</p>",
      ],
    );
  }
  let harness = crate::MemWatcherHarness::new("mem:///app", Arc::clone(&cache));

  // 1. Component-boundary matching: /app/comp must not match /app/components/b.cordis.
  harness.emit("mem:///app/comp", WatchEventKind::RemoveDir);
  let evs = harness.take_events();
  assert_eq!(evs.len(), 1);
  assert_eq!(evs[0].invalidated.len(), 1);
  assert!(cache.read().unwrap().get_by_path("/app/comp/a.cordis").is_none());
  assert!(cache.read().unwrap().get_by_path("/app/components/b.cordis").is_some());

  // 2. Stale index cleanup: after /app/comp is empty, Any on /app/comp emits no event.
  harness.emit("mem:///app/comp", WatchEventKind::Any);
  assert!(harness.take_events().is_empty());

  // 3. Strict .cordis directory edge case: Any on /app/foo.cordis evicts /app/foo.cordis/bar.cordis.
  harness.emit("mem:///app/foo.cordis", WatchEventKind::Any);
  let evs = harness.take_events();
  assert_eq!(evs.len(), 1);
  assert_eq!(evs[0].invalidated.len(), 1);
  assert!(cache.read().unwrap().get_by_path("/app/foo.cordis/bar.cordis").is_none());

  // 4. Exact .cordis file event does not touch sibling prefix-sharing file.
  harness.emit("mem:///app/baz.cordis", WatchEventKind::Any);
  let evs = harness.take_events();
  assert_eq!(evs.len(), 1);
  assert_eq!(evs[0].invalidated.len(), 1);
  assert!(cache.read().unwrap().get_by_path("/app/baz.cordis").is_none());
  assert!(cache.read().unwrap().get_by_path("/app/baz.cordis_extra.cordis").is_some());

  // 5. Waiting dependency directory index + cleanup on removal/eviction.
  {
    let mut c = cache.write().unwrap();
    c.set_max_artifacts(4);
    c.compile_and_insert("/app/parent.cordis", "---\nimport Missing from './wait_sub/missing.cordis';\n---\n<Missing />").unwrap();
    // Force unbound entry for wait_sub/missing.cordis into waiting_deps by filling unbound slots.
    for i in 0..16 {
      c.intern_path(format!("/app/noise_{i}.cordis"));
    }
  }
  harness.emit("mem:///app/wait_sub", WatchEventKind::RemoveDir);
  let evs = harness.take_events();
  assert_eq!(evs.len(), 1);
  assert!(!evs[0].invalidated.is_empty(), "removing dir of waiting dep must invalidate parent");
  // While parent is still cached, waiting_deps stays intact so another Any on /app/wait_sub still invalidates parent.
  harness.emit("mem:///app/wait_sub", WatchEventKind::Any);
  let evs = harness.take_events();
  assert_eq!(evs.len(), 1);
  assert!(!evs[0].invalidated.is_empty(), "surviving parent must remain in waiting_deps until evicted or dep binds");
  // Once the waiting parent itself is evicted, its waiting_deps directory index entry is cleaned up.
  assert!(!cache.write().unwrap().remove_path("/app/parent.cordis").is_empty());
  harness.emit("mem:///app/wait_sub", WatchEventKind::Any);
  assert!(harness.take_events().is_empty());

  // 6. Relative path root eviction (include_relative = true on root event).
  assert!(cache.read().unwrap().get_by_path("rel/page.cordis").is_some());
  harness.emit("mem:///app", WatchEventKind::RemoveDir);
  let evs = harness.take_events();
  assert_eq!(evs.len(), 1);
  assert!(cache.read().unwrap().get_by_path("rel/page.cordis").is_none());
  assert!(cache.read().unwrap().get_by_path("/app/components/b.cordis").is_none());
  assert!(cache.read().unwrap().get_by_path("/app/baz.cordis_extra.cordis").is_none());
}

#[test]
fn resolved_cache_sharded_versions_preserve_cross_shard_inserts_under_concurrent_invalidations() {
  let svc = Arc::new(TemplateService::with_config(TemplateConfig { max_artifacts: 1024, render_options: no_nonce_opts(), ..Default::default() }));
  let churn_path = "churn/target.cordis";
  let churn_shard = fnv_shard(churn_path);
  svc.register_template(churn_path, "<p>c0</p>").unwrap();
  svc.register_template("shared/leaf.cordis", "<span>leaf</span>").unwrap();

  let mut cross_paths = Vec::with_capacity(256);
  let mut idx = 0usize;
  while cross_paths.len() < 256 {
    let p = format!("shared/page_{idx}.cordis");
    idx += 1;
    if fnv_shard(&p) != churn_shard {
      svc.register_template(&p, "---\nimport Leaf from './leaf.cordis';\n---\n<div><Leaf /></div>").unwrap();
      cross_paths.push(p);
    }
  }

  let stop = Arc::new(AtomicBool::new(false));
  let start = Arc::new(std::sync::Barrier::new(5));
  let (s_bg, st_bg, b_bg) = (Arc::clone(&svc), Arc::clone(&stop), Arc::clone(&start));
  let invalidator = std::thread::spawn(move || {
    let cache = s_bg.cache();
    b_bg.wait();
    let mut n = 1u64;
    while !st_bg.load(Ordering::Relaxed) {
      let mut g = cache.write().unwrap();
      let _ = g.compile_and_insert(churn_path, &format!("<p>c{n}</p>"));
      drop(g);
      n += 1;
    }
  });

  let workers: Vec<_> = (0..4)
    .map(|wid| {
      let (s, b) = (Arc::clone(&svc), Arc::clone(&start));
      let chunk: Vec<String> = cross_paths[wid * 64..(wid + 1) * 64].to_vec();
      std::thread::spawn(move || {
        b.wait();
        for p in &chunk {
          let c1 = s.render_context_for(p).unwrap();
          let c2 = s.render_context_for(p).unwrap();
          assert!(Arc::ptr_eq(&c1.components, &c2.components), "cross-shard ResolvedCache insert for `{p}` was dropped by unrelated invalidation");
        }
      })
    })
    .collect();

  for w in workers {
    w.join().unwrap();
  }
  stop.store(true, Ordering::Release);
  invalidator.join().unwrap();

  // Verify real dependency invalidation still invalidates dependents across shards.
  let before = svc.render_context_for(&cross_paths[0]).unwrap();
  svc.register_template("shared/leaf.cordis", "<span>leaf-v2</span>").unwrap();
  let after = svc.render_context_for(&cross_paths[0]).unwrap();
  assert!(!Arc::ptr_eq(&before.components, &after.components));
  assert_eq!(svc.render(&cross_paths[0], &HashMap::new()).unwrap().html, "<div><span>leaf-v2</span></div>");
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn mounted_http_routes_run_head_hooks_concurrently_with_async_slots_and_handle_aborts() {
  use crate::{extract_csp_nonce, inject_bytes, inject_stream, start_server_with_templates};
  use cordis_ssr::{ErrorMode, Html, RenderHead, RenderOptions, h};
  use cordis_template::{TemplateConfig, mount_template_route, mount_template_stream_route};
  use std::sync::atomic::{AtomicUsize, Ordering};

  struct DropCounter(Arc<AtomicUsize>);
  impl Drop for DropCounter {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  // 1. Non-streaming route: async slot and async RenderHead hook synchronize on a Barrier(2),
  // proving true overlapping execution rather than a sequential render-then-head waterfall,
  // while preserving shared ResponseMeta headers and single-emission bootstrap scripts/content.
  let cfg = TemplateConfig {
    render_options: RenderOptions::default().with_emit_link_headers(true).with_bootstrap_script_content("window.__CONCURRENT__=1;").with_bootstrap_scripts(["/boot.js"]),
    ..Default::default()
  };
  let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
  let barrier = Arc::new(tokio::sync::Barrier::new(2));
  let (b_slot, b_head) = (Arc::clone(&barrier), Arc::clone(&barrier));
  svc.register_async_slot("widget", move || {
    let b = Arc::clone(&b_slot);
    async move {
      b.wait().await;
      Ok("<section>widget</section>".into())
    }
  });
  let mut head = RenderHead::new();
  head.register_async_fn(move |page| {
    let b = Arc::clone(&b_head);
    let resp = page.response.clone();
    async move {
      b.wait().await;
      resp.insert_header("x-head-concurrent", "yes");
      vec![h("meta").attr("name", "concurrent").attr("content", "ok")]
    }
  });
  let _hp = ctx.provide_named("std:ssr", Arc::new(head)).unwrap();
  svc.register_template("concurrent.cordis", "<!DOCTYPE html><html><head></head><body><slot name=\"widget\">fb</slot></body></html>").unwrap();
  mount_template_route(&ctx, "/concurrent-buf", "concurrent.cordis", |_| HashMap::new()).unwrap();

  let (st, hdrs, body) = tokio::time::timeout(Duration::from_secs(5), inject_bytes(&server, "/concurrent-buf"))
    .await
    .expect("non-streaming async slot and RenderHead hook must overlap concurrently (not deadlock sequentially)");
  assert_eq!(st, 200);
  assert_eq!(hdrs.get("x-head-concurrent"), Some("yes"));
  assert!(body.contains(r#"<meta name="concurrent" content="ok">"#), "missing head node: {body}");
  assert!(body.contains("<section>widget</section>"), "missing slot output: {body}");
  let nonce = extract_csp_nonce(hdrs.get("content-security-policy").expect("CSP header"));
  let exp_inline = format!(r#"<script nonce="{nonce}">window.__CONCURRENT__=1;</script>"#);
  let exp_script = format!(r#"<script nonce="{nonce}" src="/boot.js" async></script>"#);
  assert_eq!(body.matches(&exp_inline).count(), 1, "inline bootstrap script must appear once: {body}");
  assert_eq!(body.matches(&exp_script).count(), 1, "bootstrap script must appear once: {body}");
  let links: Vec<&str> = hdrs.get_all("link").into_iter().collect();
  assert_eq!(links, vec!["</boot.js>; rel=preload; as=script"]);
  ctx.fiber().dispose().await.unwrap();

  // 2. Streaming route: template evaluation (spawn_blocking) and async RenderHead hook overlap concurrently.
  let (ctx_s, server_s, svc_s) = start_server_with_templates(None).await;
  let (tx_eval, rx_eval) = tokio::sync::oneshot::channel::<()>();
  let (tx_head, rx_head) = std::sync::mpsc::sync_channel::<()>(1);
  let tx_eval = Arc::new(std::sync::Mutex::new(Some(tx_eval)));
  let rx_head = Arc::new(std::sync::Mutex::new(rx_head));
  svc_s.register_host_fn("sync_point", move |_| {
    if let Some(tx) = tx_eval.lock().unwrap().take() {
      let _ = tx.send(());
    }
    rx_head.lock().unwrap().recv().map_err(|e| e.to_string())?;
    Ok(TemplateValue::String("stream-ok".into()))
  });
  let rx_eval = Arc::new(tokio::sync::Mutex::new(Some(rx_eval)));
  let mut head_s = RenderHead::new();
  head_s.register_async_fn(move |page| {
    let tx_head = tx_head.clone();
    let rx_eval = Arc::clone(&rx_eval);
    let resp = page.response.clone();
    async move {
      let _ = tx_head.send(());
      if let Some(rx) = rx_eval.lock().await.take() {
        let _ = rx.await;
      }
      resp.insert_header("x-stream-head", "ok");
      vec![h("meta").attr("name", "stream-concurrent").attr("content", "1")]
    }
  });
  let _hp_s = ctx_s.provide_named("std:ssr", Arc::new(head_s)).unwrap();
  svc_s.register_template("stream_concurrent.cordis", "<!DOCTYPE html><html><head></head><body><p>{sync_point()}</p></body></html>").unwrap();
  mount_template_stream_route(&ctx_s, "/concurrent-stream", "stream_concurrent.cordis", |_| HashMap::new()).unwrap();

  let (st_s, hdrs_s, body_s) =
    tokio::time::timeout(Duration::from_secs(5), inject_stream(&server_s, "/concurrent-stream")).await.expect("streaming template evaluation and RenderHead hook must overlap concurrently");
  assert_eq!(st_s, 200);
  assert_eq!(hdrs_s.get("x-stream-head"), Some("ok"));
  assert!(body_s.contains(r#"<meta name="stream-concurrent" content="1">"#), "missing streaming head node: {body_s}");
  assert!(body_s.contains("<p>stream-ok</p>"), "missing streaming body: {body_s}");
  ctx_s.fiber().dispose().await.unwrap();

  // 3. Error cancellation: strict slot failure immediately cancels/drops an in-flight async RenderHead hook.
  let strict_cfg = TemplateConfig { render_options: RenderOptions::default().with_error_mode(ErrorMode::Strict), ..Default::default() };
  let (ctx_e, server_e, svc_e) = start_server_with_templates(Some(strict_cfg)).await;
  let head_entered = Arc::new(tokio::sync::Notify::new());
  let head_drops = Arc::new(AtomicUsize::new(0));
  let (he_head, he_slot, hd_head) = (Arc::clone(&head_entered), Arc::clone(&head_entered), Arc::clone(&head_drops));
  let mut head_e = RenderHead::new();
  head_e.register_async_fn(move |_| {
    let (entered, drops) = (Arc::clone(&he_head), Arc::clone(&hd_head));
    async move {
      let _guard = DropCounter(drops);
      entered.notify_one();
      futures_util::future::pending::<Vec<Html>>().await
    }
  });
  let _hp_e = ctx_e.provide_named("std:ssr", Arc::new(head_e)).unwrap();
  svc_e.register_async_slot("boom", move || {
    let entered = Arc::clone(&he_slot);
    async move {
      entered.notified().await;
      Err(TemplateError::Render("slot boom".into()))
    }
  });
  svc_e.register_template("err_cancel.cordis", "<!DOCTYPE html><html><head></head><body><slot name=\"boom\">fb</slot></body></html>").unwrap();
  mount_template_route(&ctx_e, "/err-cancel", "err_cancel.cordis", |_| HashMap::new()).unwrap();

  let (st_e, _, _) = tokio::time::timeout(Duration::from_secs(5), inject_bytes(&server_e, "/err-cancel")).await.unwrap();
  assert_eq!(st_e, 500, "strict slot error must return 500");
  assert_eq!(head_drops.load(Ordering::SeqCst), 1, "in-flight RenderHead future must be dropped when sibling slot fails");
  ctx_e.fiber().dispose().await.unwrap();

  // 4. Deadline abort: when render_timeout expires in ErrorMode::Strict, both pending slot and pending head hook drop.
  struct ResumeTimeOnDrop;
  impl Drop for ResumeTimeOnDrop {
    fn drop(&mut self) {
      tokio::time::resume();
    }
  }
  let to_cfg =
    TemplateConfig { render_options: RenderOptions::default().with_error_mode(ErrorMode::Strict).with_boundary_timeout(None).with_render_timeout(Some(Duration::from_secs(1))), ..Default::default() };
  let (ctx_t, server_t, svc_t) = start_server_with_templates(Some(to_cfg)).await;
  let (slot_entered, head_entered_t) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
  let (slot_drops, head_drops_t) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (se, sd) = (Arc::clone(&slot_entered), Arc::clone(&slot_drops));
  svc_t.register_async_slot("hang", move || {
    let (entered, drops) = (Arc::clone(&se), Arc::clone(&sd));
    async move {
      let _guard = DropCounter(drops);
      entered.notify_one();
      futures_util::future::pending::<Result<String, TemplateError>>().await
    }
  });
  let (he, hd) = (Arc::clone(&head_entered_t), Arc::clone(&head_drops_t));
  let mut head_t = RenderHead::new();
  head_t.register_async_fn(move |_| {
    let (entered, drops) = (Arc::clone(&he), Arc::clone(&hd));
    async move {
      let _guard = DropCounter(drops);
      entered.notify_one();
      futures_util::future::pending::<Vec<Html>>().await
    }
  });
  let _hp_t = ctx_t.provide_named("std:ssr", Arc::new(head_t)).unwrap();
  svc_t.register_template("hang.cordis", "<!DOCTYPE html><html><head></head><body><slot name=\"hang\">fb</slot></body></html>").unwrap();
  mount_template_route(&ctx_t, "/hang", "hang.cordis", |_| HashMap::new()).unwrap();

  let mut fut = std::pin::pin!(inject_bytes(&server_t, "/hang"));
  let (mut got_s, mut got_h) = (false, false);
  while !got_s || !got_h {
    tokio::select! {
      biased;
      _ = slot_entered.notified(), if !got_s => got_s = true,
      _ = head_entered_t.notified(), if !got_h => got_h = true,
      res = &mut fut => panic!("expected pending hang route before deadline: {res:?}"),
    }
  }
  let _resume = ResumeTimeOnDrop;
  tokio::time::pause();
  tokio::time::advance(Duration::from_secs(2)).await;
  let (st_t, _, _) = tokio::time::timeout(Duration::from_secs(5), fut).await.expect("deadline abort must complete");
  assert_eq!(st_t, 500, "deadline timeout in Strict mode must return 500");
  assert_eq!((slot_drops.load(Ordering::SeqCst), head_drops_t.load(Ordering::SeqCst)), (1, 1), "both pending slot and head futures must drop on deadline abort");
  ctx_t.fiber().dispose().await.unwrap();
}

#[test]
fn waiting_deps_fifo_overflow_restores_reverse_deps_and_invalidates_shards_and_all() {
  let svc = TemplateService::with_config(TemplateConfig { max_artifacts: 3, render_options: no_nonce_opts(), ..Default::default() });
  let empty = HashMap::new();

  // 1. Register parent importing a missing component `./late.cordis`.
  svc.register_template("app/parent.cordis", "---\nimport Late from './late.cordis';\n---\n<div><Late /></div>").unwrap();

  // 2. Push `app/late.cordis` out of unbound placeholders into WaitingDeps, then overflow WaitingDeps (cap = 2 * max_artifacts = 6)
  //    so `parent -> late.cordis` is FIFO-evicted from WaitingDeps.
  let mut other_imports = String::from("---\n");
  for i in 0..8 {
    other_imports.push_str(&format!("import M{i} from './missing_{i}.cordis';\n"));
  }
  other_imports.push_str("---\n<p>other</p>");
  svc.register_template("app/other.cordis", &other_imports).unwrap();
  {
    let cache = svc.cache();
    let mut c = cache.write().unwrap();
    for i in 0..16 {
      c.intern_path(format!("app/noise_{i}.cordis"));
    }
  }

  // 3. Late-bind `app/late.cordis` (v1), render parent (populates per-root shard) and build `resolved.all` via `render_context`.
  svc.register_template("app/late.cordis", "<span>v1</span>").unwrap();
  assert_eq!(svc.render("app/parent.cordis", &empty).unwrap().html, "<div><span>v1</span></div>");
  let parent_tpl = svc.cache().read().unwrap().get_by_path("app/parent.cordis").unwrap();
  let all_ctx_v1 = svc.render_context().unwrap();
  assert_eq!(cordis_template::render_to_string(&parent_tpl, &empty, &all_ctx_v1).unwrap(), "<div><span>v1</span></div>");

  // 4. Update `app/late.cordis` (v2): both per-root shard and `resolved.all` must reflect v2.
  svc.register_template("app/late.cordis", "<span>v2</span>").unwrap();
  assert_eq!(svc.render("app/parent.cordis", &empty).unwrap().html, "<div><span>v2</span></div>");
  let all_ctx_v2 = svc.render_context().unwrap();
  assert_eq!(cordis_template::render_to_string(&parent_tpl, &empty, &all_ctx_v2).unwrap(), "<div><span>v2</span></div>");

  // 5. Remove `app/late.cordis`: both per-root shard and `resolved.all` must be invalidated.
  svc.cache().write().unwrap().remove_path("app/late.cordis");
  let per_root_err = svc.render("app/parent.cordis", &empty).expect_err("per-root shard must be invalidated when late-bound dep is removed");
  assert!(matches!(&per_root_err, TemplateError::Render(m) if m.contains("not registered")), "expected unregistered component error, got {per_root_err:?}");
  let all_ctx_removed = svc.render_context().unwrap();
  let all_err = cordis_template::render_to_string(&parent_tpl, &empty, &all_ctx_removed).expect_err("resolved.all must be invalidated when late-bound dep is removed");
  assert!(matches!(&all_err, TemplateError::Render(m) if m.contains("not registered")), "expected unregistered component error, got {all_err:?}");

  // 6. Shrinking `max_artifacts` via `set_max_artifacts` triggers `WaitingDeps::evict_to` and records overflowed parents
  //    WITHOUT re-registering `s/p.cordis`; late bind + update + interning unrelated missing imports must preserve relinking.
  let svc2 = TemplateService::with_config(TemplateConfig { max_artifacts: 8, render_options: no_nonce_opts(), ..Default::default() });
  svc2.register_template("s/p.cordis", "---\nimport L from './l.cordis';\n---\n<b><L /></b>").unwrap();
  {
    let cache2 = svc2.cache();
    let mut c = cache2.write().unwrap();
    for i in 0..20 {
      c.intern_path(format!("s/n_{i}.cordis"));
    }
    // Insert a second template with missing imports, churn unbound entries so `s/p.cordis -> s/l.cordis`
    // is in `waiting_deps`, then shrink `max_artifacts` to 2 to trigger `WaitingDeps::evict_to` directly.
    c.compile_and_insert(
      "s/q.cordis", "---\nimport A from './a.cordis';\nimport B from './b.cordis';\nimport C from './c.cordis';\nimport D from './d.cordis';\nimport E from './e.cordis';\n---\n<i>q</i>",
    )
    .unwrap();
    for i in 0..10 {
      c.intern_path(format!("s/m_{i}.cordis"));
    }
    c.set_max_artifacts(2);
    // `s/p.cordis` must remain cached (not evicted because max_artifacts=2 holds p and q) and overflowed.
    assert!(c.get_by_path("s/p.cordis").is_some(), "s/p.cordis must remain cached after shrink to 2");
    // Interning `s/l.cordis` via another template must NOT prematurely prune `s/p.cordis` from overflowed_parents.
    c.set_max_artifacts(4);
    c.compile_and_insert("s/other.cordis", "---\nimport L from './l.cordis';\n---\n<u><L /></u>").unwrap();
    // `remove_path` on the missing dep must still find overflowed parent `s/p.cordis`.
    assert!(!c.remove_path("s/l.cordis").is_empty(), "remove_path on overflowed missing dep must report affected parent");
  }
  // Do NOT re-register `s/p.cordis`: directly bind `s/l.cordis` and verify `s/p.cordis` relinks and updates!
  svc2.register_template("s/l.cordis", "<em>one</em>").unwrap();
  assert_eq!(svc2.render("s/p.cordis", &empty).unwrap().html, "<b><em>one</em></b>");
  svc2.register_template("s/l.cordis", "<em>two</em>").unwrap();
  assert_eq!(svc2.render("s/p.cordis", &empty).unwrap().html, "<b><em>two</em></b>");
}

#[test]
fn waiting_deps_by_path_survives_remove_path_and_relinks_on_late_bind() {
  let svc = TemplateService::with_config(TemplateConfig { max_artifacts: 4, render_options: no_nonce_opts(), ..Default::default() });
  let empty = HashMap::new();

  svc.register_template("app/parent.cordis", "---\nimport Late from './late.cordis';\n---\n<div><Late /></div>").unwrap();
  {
    let cache = svc.cache();
    let mut c = cache.write().unwrap();
    // Prune `app/late.cordis` from unbound entries (cap = 2 * 4 = 8) into `waiting_deps.by_path` without overflowing it.
    for i in 0..10 {
      c.intern_path(format!("app/noise_{i}.cordis"));
    }
    assert!(!c.remove_path("app/late.cordis").is_empty(), "remove_path must report waiting parent");
    assert!(!c.remove_path("app/late.cordis").is_empty(), "waiting_deps.by_path must survive remove_path");
  }

  svc.register_template("app/late.cordis", "<span>v1</span>").unwrap();
  assert_eq!(svc.render("app/parent.cordis", &empty).unwrap().html, "<div><span>v1</span></div>");
  let parent_tpl = svc.cache().read().unwrap().get_by_path("app/parent.cordis").unwrap();
  let all_ctx_v1 = svc.render_context().unwrap();
  assert_eq!(cordis_template::render_to_string(&parent_tpl, &empty, &all_ctx_v1).unwrap(), "<div><span>v1</span></div>");

  svc.register_template("app/late.cordis", "<span>v2</span>").unwrap();
  assert_eq!(svc.render("app/parent.cordis", &empty).unwrap().html, "<div><span>v2</span></div>");
  let all_ctx_v2 = svc.render_context().unwrap();
  assert_eq!(cordis_template::render_to_string(&parent_tpl, &empty, &all_ctx_v2).unwrap(), "<div><span>v2</span></div>");

  // Evicting a waiting parent itself must still clean up its waiting_deps entries.
  svc.register_template("app/ephemeral.cordis", "---\nimport Ghost from './ghost.cordis';\n---\n<p><Ghost /></p>").unwrap();
  {
    let cache = svc.cache();
    let mut c = cache.write().unwrap();
    for i in 0..10 {
      c.intern_path(format!("app/cleanup_noise_{i}.cordis"));
    }
    assert!(!c.remove_path("app/ephemeral.cordis").is_empty());
    assert!(c.remove_path("app/ghost.cordis").is_empty(), "evicted waiting parent must be removed from waiting_deps");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn waiting_deps_by_path_survives_watcher_create_and_remove_dir_events() {
  use cordis_fs::WatchEventKind;

  let svc = TemplateService::with_config(TemplateConfig { max_artifacts: 4, render_options: no_nonce_opts(), ..Default::default() });
  let empty = HashMap::new();
  let harness = crate::MemWatcherHarness::new("mem:///site", svc.cache());

  svc.register_template("/site/page.cordis", "---\nimport Late from './components/late.cordis';\n---\n<main><Late /></main>").unwrap();
  {
    let cache = svc.cache();
    let mut c = cache.write().unwrap();
    for i in 0..10 {
      c.intern_path(format!("/site/noise_{i}.cordis"));
    }
  }

  // Directory removal on waiting dep prefix must invalidate the parent without erasing waiting_deps.by_path.
  harness.emit("mem:///site/components", WatchEventKind::RemoveDir);
  let dir_evs = harness.take_events();
  assert_eq!(dir_evs.len(), 1);
  assert!(!dir_evs[0].invalidated.is_empty(), "RemoveDir must report waiting parent");

  // File creation event (default Immediate eviction) must also preserve waiting_deps.by_path until bind runs.
  harness.emit("mem:///site/components/late.cordis", WatchEventKind::Create);
  let create_evs = harness.take_events();
  assert_eq!(create_evs.len(), 1);
  assert!(!create_evs[0].invalidated.is_empty(), "Create must still see waiting parent after RemoveDir");

  svc.register_template("/site/components/late.cordis", "<span>v1</span>").unwrap();
  assert_eq!(svc.render("/site/page.cordis", &empty).unwrap().html, "<main><span>v1</span></main>");

  svc.register_template("/site/components/late.cordis", "<span>v2</span>").unwrap();
  assert_eq!(svc.render("/site/page.cordis", &empty).unwrap().html, "<main><span>v2</span></main>");
}

#[test]
fn bind_mid_loop_unbound_stub_pruning_tracks_preexisting_and_duplicate_imports() {
  let empty = HashMap::new();

  // 1. Pre-existing unbound stub pruned mid-loop by subsequent missing imports in the same bind call.
  let svc = TemplateService::with_config(TemplateConfig { max_artifacts: 2, render_options: no_nonce_opts(), ..Default::default() });
  svc.cache().write().unwrap().intern_path("app/preexisting.cordis");
  svc
    .register_template(
      "app/parent.cordis",
      "---\nimport Pre from './preexisting.cordis';\nimport M0 from './m0.cordis';\nimport M1 from './m1.cordis';\nimport M2 from './m2.cordis';\nimport M3 from './m3.cordis';\nimport M4 from './m4.cordis';\n---\n<div><Pre /></div>",
    )
    .unwrap();
  svc.register_template("app/preexisting.cordis", "<span>v1</span>").unwrap();
  assert_eq!(svc.render("app/parent.cordis", &empty).unwrap().html, "<div><span>v1</span></div>");
  svc.register_template("app/preexisting.cordis", "<span>v2</span>").unwrap();
  assert_eq!(svc.render("app/parent.cordis", &empty).unwrap().html, "<div><span>v2</span></div>");

  // 2. Duplicate missing import whose first stub is pruned mid-loop and re-interned later in the same bind loop.
  let svc2 = TemplateService::with_config(TemplateConfig { max_artifacts: 2, render_options: no_nonce_opts(), ..Default::default() });
  svc2
    .register_template(
      "dup/parent.cordis",
      "---\nimport First from './dup.cordis';\nimport M0 from './m0.cordis';\nimport M1 from './m1.cordis';\nimport M2 from './m2.cordis';\nimport M3 from './m3.cordis';\nimport M4 from './m4.cordis';\nimport Second from './dup.cordis';\n---\n<div><First />|<Second /></div>",
    )
    .unwrap();
  svc2.register_template("dup/dup.cordis", "<b>v1</b>").unwrap();
  assert_eq!(svc2.render("dup/parent.cordis", &empty).unwrap().html, "<div><b>v1</b>|<b>v1</b></div>");
  svc2.register_template("dup/dup.cordis", "<b>v2</b>").unwrap();
  assert_eq!(svc2.render("dup/parent.cordis", &empty).unwrap().html, "<div><b>v2</b>|<b>v2</b></div>");
  assert!(!svc2.cache().write().unwrap().remove_path("dup/dup.cordis").is_empty());
  let dup_err = svc2.render("dup/parent.cordis", &empty).expect_err("removing dup component must fail render");
  assert!(matches!(&dup_err, TemplateError::Render(m) if m.contains("not registered")), "expected unregistered component error, got {dup_err:?}");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn lazy_dir_index_builds_on_first_dir_invalidation_and_stays_accurate() {
  use cordis_fs::WatchEventKind;
  let cache = Arc::new(std::sync::RwLock::new(TemplateCache::new()));
  {
    let mut c = cache.write().unwrap();
    for i in 0..32 {
      c.compile_and_insert(format!("/site/dir_a/p{i}.cordis"), &format!("<p>a{i}</p>")).unwrap();
      c.compile_and_insert(format!("/site/dir_b/p{i}.cordis"), &format!("<p>b{i}</p>")).unwrap();
    }
  }
  let harness = crate::MemWatcherHarness::new("mem:///site", Arc::clone(&cache));
  // First directory removal lazily initializes DirIndex and evicts only dir_a.
  harness.emit("mem:///site/dir_a", WatchEventKind::RemoveDir);
  let evs = harness.take_events();
  assert_eq!(evs.len(), 1);
  assert_eq!(evs[0].invalidated.len(), 32);
  assert!(cache.read().unwrap().get_by_path("/site/dir_a/p0.cordis").is_none());
  assert!(cache.read().unwrap().get_by_path("/site/dir_b/p0.cordis").is_some());

  // Subsequent inserts after lazy initialization must be tracked by the initialized DirIndex.
  cache.write().unwrap().compile_and_insert("/site/dir_c/new.cordis", "<p>new</p>").unwrap();
  harness.emit("mem:///site/dir_c", WatchEventKind::RemoveDir);
  let evs = harness.take_events();
  assert_eq!(evs.len(), 1);
  assert_eq!(evs[0].invalidated.len(), 1);
  assert!(cache.read().unwrap().get_by_path("/site/dir_c/new.cordis").is_none());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn multithreaded_per_shard_render_and_hot_reload_consistency() {
  let svc = Arc::new(TemplateService::with_config(TemplateConfig { render_options: no_nonce_opts(), ..Default::default() }));
  for i in 0..16 {
    svc.register_template(format!("mt/page_{i}.cordis"), &format!("<p>p{i}:v0:{{val}}</p>")).unwrap();
  }
  let stop = Arc::new(AtomicBool::new(false));
  let start = Arc::new(std::sync::Barrier::new(5));
  let readers: Vec<_> = (0..4)
    .map(|tid| {
      let (s, st, b) = (Arc::clone(&svc), Arc::clone(&stop), Arc::clone(&start));
      std::thread::spawn(move || {
        let p = props([("val", TemplateValue::Int(tid as i64))]);
        b.wait();
        let mut count = 0usize;
        while !st.load(Ordering::Acquire) || count < 64 {
          let idx = (tid * 4 + count) % 16;
          let html = s.render(format!("mt/page_{idx}.cordis"), &p).unwrap().html;
          assert!(html.starts_with(&format!("<p>p{idx}:v")) && html.ends_with(&format!(":{tid}</p>")), "unexpected render output: {html}");
          count += 1;
        }
      })
    })
    .collect();

  start.wait();
  for rev in 1..=20 {
    for i in 0..16 {
      svc.register_template(format!("mt/page_{i}.cordis"), &format!("<p>p{i}:v{rev}:{{val}}</p>")).unwrap();
    }
  }
  stop.store(true, Ordering::Release);
  for r in readers {
    r.join().unwrap();
  }
  let p = props([("val", TemplateValue::Int(99))]);
  for i in 0..16 {
    assert_eq!(svc.render(format!("mt/page_{i}.cordis"), &p).unwrap().html, format!("<p>p{i}:v20:99</p>"));
  }
}

#[test]
fn overflowed_parents_pruned_on_full_resolution_and_kept_on_partial() {
  // max_artifacts = 6 -> waiting_deps cap = 12.
  let svc = TemplateService::with_config(TemplateConfig { max_artifacts: 6, render_options: no_nonce_opts(), ..Default::default() });
  let cache = svc.cache();
  let page_id = svc.register_template("/app/page.cordis", "---\nimport A from './parts/a.cordis';\nimport B from './parts/b.cordis';\n---\n<div><A /><B /></div>").unwrap().id;

  // Overflow both unbound placeholders and waiting_deps FIFO cap (2 * 12 = 24) so /app/page.cordis moves into overflowed_parents.
  let mut filler_src = String::from("---\n");
  for i in 0..28 {
    filler_src.push_str(&format!("import M{i} from './miss/m{i}.cordis';\n"));
  }
  filler_src.push_str("---\n<div>filler</div>");
  let filler_id = svc.register_template("/app/filler.cordis", &filler_src).unwrap().id;

  // Partial resolution: bind ./parts/a.cordis only; ./parts/b.cordis is still missing & untracked.
  svc.register_template("/app/parts/a.cordis", "<span>A1</span>").unwrap();
  let (_, affected_a) = cache.write().unwrap().reload_source("/app/parts/a.cordis", "<span>A2</span>").unwrap();
  assert!(affected_a.contains(&page_id), "partial resolution must link /app/parts/a.cordis to overflowed parent");

  // Because ./parts/b.cordis was still untracked, parent remained in overflowed_parents and must link when b arrives.
  svc.register_template("/app/parts/b.cordis", "<span>B1</span>").unwrap();
  let (_, affected_b) = cache.write().unwrap().reload_source("/app/parts/b.cordis", "<span>B2</span>").unwrap();
  assert!(affected_b.contains(&page_id), "second missing import must link to overflowed parent after partial resolution");

  // Evict filler so no overflowed parents remain at all, then verify resolved.all delta-patching works on leaf updates.
  cache.write().unwrap().invalidate(filler_id);
  svc.register_template("/app/leaf.cordis", "<p>v1</p>").unwrap();
  let all_before = svc.render_context().unwrap().components;
  svc.register_template("/app/leaf.cordis", "<p>v2</p>").unwrap();
  let all_after = svc.render_context().unwrap().components;
  assert!(Arc::ptr_eq(&all_before, &all_after), "once overflowed_parents is pruned, resolved.all must delta-patch without full rebuild");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn directory_hmr_invalidates_overflowed_parents() {
  use cordis_fs::{WatchEvent, WatchEventKind, WatchOptions, Watcher};
  use cordis_template::{TemplateWatchInvalidation, TemplateWatcher};
  use std::sync::{Mutex, RwLock};

  let mut tc = TemplateCache::new();
  tc.set_max_artifacts(4);
  let cache = Arc::new(RwLock::new(tc));
  let root_url = url::Url::parse("file:///app/").unwrap();
  let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));
  let events: Arc<Mutex<Vec<TemplateWatchInvalidation>>> = Arc::new(Mutex::new(Vec::new()));
  let ev_sink = Arc::clone(&events);
  let _tw = TemplateWatcher::attach(Arc::clone(&watcher), Arc::clone(&cache), Some(Arc::new(move |inv| ev_sink.lock().unwrap().push(inv))));

  let mut filler_src = String::from("---\n");
  for i in 0..20 {
    filler_src.push_str(&format!("import M{i} from './other/m{i}.cordis';\n"));
  }
  filler_src.push_str("---\n<p>f</p>");

  // 1. CreateDir on /app/sub invalidates overflowed parent importing ./sub/missing.cordis.
  let page_id = cache.write().unwrap().compile_and_insert("/app/page.cordis", "---\nimport S from './sub/missing.cordis';\n---\n<S />").unwrap().id;
  let filler_id = cache.write().unwrap().compile_and_insert("/app/filler.cordis", &filler_src).unwrap().id;

  // Unrelated directory event must NOT fire invalidation for /app/page.cordis.
  watcher.emit_event(WatchEvent { url: url::Url::parse("file:///app/unrelated").unwrap(), kind: WatchEventKind::CreateDir, from_url: None });
  assert!(events.lock().unwrap().is_empty(), "unrelated directory event must not invalidate overflowed parent");

  watcher.emit_event(WatchEvent { url: url::Url::parse("file:///app/sub").unwrap(), kind: WatchEventKind::CreateDir, from_url: None });
  {
    let log = events.lock().unwrap();
    assert_eq!(log.len(), 1, "CreateDir on /app/sub must trigger invalidation for overflowed parent");
    assert!(log[0].invalidated.contains(&page_id), "overflowed parent must be invalidated by CreateDir: {:?}", log[0].invalidated);
    assert!(!log[0].invalidated.contains(&filler_id), "unrelated filler must not be invalidated");
  }
  events.lock().unwrap().clear();

  // 2. RemoveDir on /app/sub also invalidates overflowed parent via single-lock RemoveDir path.
  watcher.emit_event(WatchEvent { url: url::Url::parse("file:///app/sub").unwrap(), kind: WatchEventKind::RemoveDir, from_url: None });
  {
    let log = events.lock().unwrap();
    assert_eq!(log.len(), 1, "RemoveDir on /app/sub must trigger invalidation for overflowed parent");
    assert!(log[0].invalidated.contains(&page_id), "overflowed parent must be invalidated by RemoveDir: {:?}", log[0].invalidated);
  }
  events.lock().unwrap().clear();

  // 3. Rename and RenameDir evict both source and destination entries.
  let a_id = cache.write().unwrap().compile_and_insert("/app/a.cordis", "<p>a</p>").unwrap().id;
  let b_id = cache.write().unwrap().compile_and_insert("/app/b.cordis", "<p>b</p>").unwrap().id;
  watcher.emit_event(WatchEvent { url: url::Url::parse("file:///app/b.cordis").unwrap(), kind: WatchEventKind::Rename, from_url: Some(url::Url::parse("file:///app/a.cordis").unwrap()) });
  {
    let g = cache.read().unwrap();
    assert!(g.get_by_path("/app/a.cordis").is_none() && g.get_by_path("/app/b.cordis").is_none());
    let log = events.lock().unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].kind, WatchEventKind::Rename);
    assert!(log[0].invalidated.contains(&a_id) && log[0].invalidated.contains(&b_id));
  }
  events.lock().unwrap().clear();

  let d1_id = cache.write().unwrap().compile_and_insert("/app/dir1/x.cordis", "<p>x</p>").unwrap().id;
  let d2_id = cache.write().unwrap().compile_and_insert("/app/dir2/y.cordis", "<p>y</p>").unwrap().id;
  watcher.emit_event(WatchEvent { url: url::Url::parse("file:///app/dir2/").unwrap(), kind: WatchEventKind::RenameDir, from_url: Some(url::Url::parse("file:///app/dir1/").unwrap()) });
  {
    let g = cache.read().unwrap();
    assert!(g.get_by_path("/app/dir1/x.cordis").is_none() && g.get_by_path("/app/dir2/y.cordis").is_none());
    let log = events.lock().unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].kind, WatchEventKind::RenameDir);
    assert!(log[0].invalidated.contains(&d1_id) && log[0].invalidated.contains(&d2_id));
  }
}

#[tokio::test]
async fn slot_props_postcard_helpers_and_scoped_render_with_slots_and_head() {
  use cordis_core::Context;
  use cordis_integrity::codec::{decode_postcard_bounded, encode_postcard};
  use cordis_ssr::{RenderHead, h};
  use cordis_template::{SERVICE_TEMPLATE_SLOT_RESOLVER, SlotFuture, TemplateRequest, TemplateService, TemplateSlotResolver, TemplateSlotResolverService};
  use std::collections::BTreeMap;
  use std::sync::atomic::AtomicBool;

  struct PropsEchoResolver;
  impl TemplateSlotResolver for PropsEchoResolver {
    fn has_providers(&self) -> bool {
      true
    }
    fn has_provider_for(&self, slot_name: &str) -> bool {
      slot_name == "widget"
    }
    fn resolve_slot(&self, slot_name: &str, props: &[u8]) -> SlotFuture {
      let (slot, raw) = (slot_name.to_owned(), props.to_vec());
      Box::pin(async move {
        assert!(!raw.is_empty(), "slot props must be non-empty postcard payload");
        let decoded: BTreeMap<String, TemplateValue> = decode_postcard_bounded(&raw).unwrap();
        let user = match decoded.get("user") {
          Some(TemplateValue::String(s)) => s.as_str(),
          other => panic!("expected string `user` prop, got {other:?}"),
        };
        Ok(Some(format!("<section data-slot=\"{slot}\">{user}</section>")))
      })
    }
  }

  let ctx = Context::new();
  let svc = Arc::new(TemplateService::new());
  svc
    .register_template(
      "page.cordis", r#"<!doctype html><html><head><title>{title}</title></head><body><h1>{shout(user)}</h1><slot name="widget">fb</slot><slot name="async_box">afb</slot></body></html>"#,
    )
    .unwrap();
  svc.register_async_slot("async_box", || async { Ok("<span>ASYNC_OK</span>".to_owned()) });
  svc
    .try_register_postcard_host_fn("shout", 4096, |req_bytes| {
      let args: Vec<TemplateValue> = decode_postcard_bounded(req_bytes).map_err(|e| e.to_string())?;
      let text = match args.first() {
        Some(TemplateValue::String(s)) => s.to_ascii_uppercase(),
        _ => String::new(),
      };
      encode_postcard(&TemplateValue::String(format!("{text}!"))).map_err(|e| e.to_string())
    })
    .unwrap();
  assert!(svc.has_host_fn("shout"));
  let dup_host_err = svc.try_register_postcard_host_fn("shout", 4096, |_| Ok(Vec::new())).expect_err("duplicate helper name must be rejected");
  assert!(dup_host_err.contains("already registered"), "expected duplicate helper message, got {dup_host_err}");

  let mut head = RenderHead::new();
  head.register_fn(|page| vec![h("meta").attr("name", "page-title").attr("content", page.title.clone())]);
  let _hp = ctx.provide_named("std:ssr", Arc::new(head)).unwrap();
  let _rp = ctx.provide_named(SERVICE_TEMPLATE_SLOT_RESOLVER, Arc::new(TemplateSlotResolverService::new(Arc::new(PropsEchoResolver)))).unwrap();
  let _tp = ctx.provide(Arc::clone(&svc)).unwrap();

  let scoped = ctx.get_service::<TemplateService>().unwrap();
  let permit = scoped.acquire_render_permit().await.unwrap();
  let req = TemplateRequest { path: "page.cordis".into(), props: HashMap::from([("title".into(), TemplateValue::String("Home".into())), ("user".into(), TemplateValue::String("ada".into()))]) };
  let resp = TemplateService::render_scoped_with_permit_and_cancel_with_scope(&scoped, Some(&ctx), req.clone(), permit, Arc::new(AtomicBool::new(false)), || ()).await.unwrap();
  assert!(resp.html.contains(r#"<meta name="page-title" content="Home"></head>"#), "head hook missing: {}", resp.html);
  assert!(resp.html.contains("<h1>ADA!</h1>"), "postcard helper output missing: {}", resp.html);
  assert!(resp.html.contains(r#"<section data-slot="widget">ada</section>"#), "slot props missing: {}", resp.html);
  assert!(resp.html.contains("<span>ASYNC_OK</span>"), "async slot missing: {}", resp.html);

  assert!(svc.unregister_host_fn("shout"));
  assert!(!svc.has_host_fn("shout") && !svc.unregister_host_fn("shout"));
  let permit2 = scoped.acquire_render_permit().await.unwrap();
  let err = TemplateService::render_scoped_with_permit_and_cancel_with_scope(&scoped, Some(&ctx), req, permit2, Arc::new(AtomicBool::new(false)), || ()).await.unwrap_err();
  assert!(err.to_string().contains("shout"), "expected unknown helper error after unregister, got: {err}");
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn wave35a_postcard_host_faults_slot_props_typed_errors_past_64_and_single_pass_head() {
  use cordis_core::Context;
  use cordis_integrity::codec::{decode_postcard_bounded, encode_postcard};
  use cordis_ssr::{ErrorMode, RenderHead, RenderOptions, h};
  use cordis_template::{SERVICE_TEMPLATE_SLOT_RESOLVER, SlotFuture, TemplateRequest, TemplateSlotResolver, TemplateSlotResolverService};
  use std::collections::BTreeMap;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

  // 1. call_postcard_host fault/boundary cases: payload limit exceeded, invalid postcard response, host error.
  let svc = TemplateService::new();
  svc.register_template("pc.cordis", "<p>{pc_small(val)}</p>").unwrap();
  svc
    .try_register_postcard_host_fn("pc_small", 8, |req| {
      let args: Vec<TemplateValue> = decode_postcard_bounded(req).map_err(|e| e.to_string())?;
      encode_postcard(&args[0]).map_err(|e| e.to_string())
    })
    .unwrap();
  let err_oversize = svc.render("pc.cordis", &props([("val", TemplateValue::String("0123456789abcdef".into()))])).unwrap_err();
  assert!(matches!(err_oversize, TemplateError::Vm { kind: cordis_template::VmErrorKind::HostCallFailed(_), .. }));

  svc.try_register_postcard_host_fn("pc_bad_resp", 64, |_| Ok(vec![0xff, 0xff, 0xff])).unwrap();
  svc.register_template("pc_bad.cordis", "<p>{pc_bad_resp()}</p>").unwrap();
  let err_bad = svc.render("pc_bad.cordis", &HashMap::new()).unwrap_err();
  assert!(matches!(err_bad, TemplateError::Vm { kind: cordis_template::VmErrorKind::HostCallFailed(_), .. }));

  svc.try_register_postcard_host_fn("pc_err", 64, |_| Err("host-boom".into())).unwrap();
  svc.register_template("pc_err.cordis", "<p>{pc_err()}</p>").unwrap();
  let err_fn = svc.render("pc_err.cordis", &HashMap::new()).unwrap_err();
  assert!(err_fn.to_string().contains("host-boom"));

  // 2. encode_slot_props: empty props -> empty slice; merged props + prop_schema defaults -> postcard map.
  struct EmptyAndDefaultResolver;
  impl TemplateSlotResolver for EmptyAndDefaultResolver {
    fn has_providers(&self) -> bool {
      true
    }
    fn has_provider_for(&self, slot_name: &str) -> bool {
      slot_name == "empty_slot" || slot_name == "default_slot"
    }
    fn resolve_slot(&self, slot_name: &str, raw_props: &[u8]) -> SlotFuture {
      let (slot, raw) = (slot_name.to_owned(), raw_props.to_vec());
      Box::pin(async move {
        if slot == "empty_slot" {
          assert!(raw.is_empty(), "empty props must encode to empty slice");
          Ok(Some("<span>EMPTY</span>".into()))
        } else {
          let decoded: BTreeMap<String, TemplateValue> = decode_postcard_bounded(&raw).unwrap();
          let theme = match decoded.get("theme") {
            Some(TemplateValue::String(s)) => s.clone(),
            other => panic!("expected default theme prop, got {other:?}"),
          };
          Ok(Some(format!("<span>{theme}</span>")))
        }
      })
    }
  }
  let ctx = Context::new();
  let svc_p = Arc::new(TemplateService::new());
  svc_p.register_template("empty.cordis", r#"<slot name="empty_slot">fb</slot>"#).unwrap();
  let resolver = Arc::new(TemplateSlotResolverService::new(Arc::new(EmptyAndDefaultResolver)));
  let _rp = ctx.provide_named(SERVICE_TEMPLATE_SLOT_RESOLVER, Arc::clone(&resolver)).unwrap();
  let _tp = ctx.provide(Arc::clone(&svc_p)).unwrap();
  let scoped = ctx.get_service::<TemplateService>().unwrap();
  let p1 = scoped.acquire_render_permit().await.unwrap();
  let r1 = TemplateService::render_scoped_with_permit_and_cancel_with_scope(
    &scoped,
    Some(&ctx),
    TemplateRequest { path: "empty.cordis".into(), props: HashMap::new() },
    p1,
    Arc::new(AtomicBool::new(false)),
    || (),
  )
  .await
  .unwrap();
  assert_eq!(r1.html, "<span>EMPTY</span>");
  let schema = BTreeMap::from([("theme".into(), Some(TemplateValue::String("dark".into())))]);
  let default_tpl = cordis_template::TemplateCompiler::new().compile_with_props(r#"<slot name="default_slot">fb</slot>"#, schema).unwrap();
  let r2 = render_to_string_async(&default_tpl, &HashMap::new(), &RenderContext::new().with_slot_resolver((*resolver).clone())).await.unwrap();
  assert_eq!(r2, "<span>dark</span>");

  // Pre-cancelled render_scoped_with_permit_and_cancel returns Cancelled and releases permit.
  let p3 = scoped.acquire_render_permit().await.unwrap();
  let err_c = TemplateService::render_scoped_with_permit_and_cancel_with_scope(
    &scoped,
    Some(&ctx),
    TemplateRequest { path: "empty.cordis".into(), props: HashMap::new() },
    p3,
    Arc::new(AtomicBool::new(true)),
    || (),
  )
  .await
  .unwrap_err();
  assert!(matches!(err_c, TemplateError::Vm { kind: cordis_template::VmErrorKind::Cancelled, .. }));

  // 3. Typed deferred slot errors past 64 entries: 70 slots failing with TemplateError::Cache must NOT downgrade to Render.
  let svc_err = TemplateService::with_config(TemplateConfig { render_options: RenderOptions::new().with_error_mode(ErrorMode::Strict).with_nonce("nonceTYPEDERR6400001"), ..Default::default() });
  let slots_html: String = (0..70).map(|i| format!(r#"<slot name="s{i}">fb</slot>"#)).collect();
  svc_err.register_template("many_err.cordis", &format!("<div>{slots_html}</div>")).unwrap();
  for i in 0..70 {
    svc_err.register_async_slot(format!("s{i}"), move || async move { Err(TemplateError::Cache(format!("missing-slot-{i}"))) });
  }
  let tpl70 = svc_err.cache().read().unwrap().get_by_path("many_err.cordis").unwrap();
  let ctx70 = svc_err.render_context_for("many_err.cordis").unwrap();
  let err70 = render_to_string_async(&tpl70, &HashMap::new(), &ctx70).await.unwrap_err();
  assert!(matches!(err70, TemplateError::Cache(_)), "expected typed TemplateError::Cache preserved past 64 slots, got: {err70:?}");

  // 4. Single-pass RenderHead + bootstrap: template evaluates once, bootstrap script emitted once, head merged cleanly.
  let ctx_h = Context::new();
  let calls = Arc::new(AtomicUsize::new(0));
  let calls_fn = Arc::clone(&calls);
  let svc_h =
    Arc::new(TemplateService::with_config(TemplateConfig { render_options: RenderOptions::new().with_nonce("nonceSINGLEPASS0001").with_bootstrap_scripts(["/app.js"]), ..Default::default() }));
  svc_h.register_host_fn("count_eval", move |_| {
    let n = calls_fn.fetch_add(1, Ordering::Relaxed) + 1;
    Ok(TemplateValue::Int(n as i64))
  });
  svc_h.register_template("head_once.cordis", "<!doctype html><html><head><title>Once</title></head><body><p>{count_eval()}</p><slot name=\"a\">fb</slot></body></html>").unwrap();
  svc_h.register_async_slot("a", || async { Ok("<span>A</span>".into()) });
  let mut head = RenderHead::new();
  head.register_fn(|page| vec![h("meta").attr("name", "x-once").attr("content", page.title.clone())]);
  let _hp = ctx_h.provide_named("std:ssr", Arc::new(head)).unwrap();
  let _tp = ctx_h.provide(Arc::clone(&svc_h)).unwrap();
  let scoped_h = ctx_h.get_service::<TemplateService>().unwrap();
  let ph = scoped_h.acquire_render_permit().await.unwrap();
  let rh = TemplateService::render_scoped_with_permit_and_cancel_with_scope(
    &scoped_h,
    Some(&ctx_h),
    TemplateRequest { path: "head_once.cordis".into(), props: props([("title", TemplateValue::String("Once".into()))]) },
    ph,
    Arc::new(AtomicBool::new(false)),
    || (),
  )
  .await
  .unwrap();
  assert_eq!(calls.load(Ordering::Relaxed), 1, "template must be evaluated once");
  assert_eq!(rh.html.matches(r#"src="/app.js""#).count(), 1, "bootstrap script must appear exactly once: {}", rh.html);
  assert!(rh.html.contains(r#"<meta name="x-once" content="Once">"#), "RenderHead node missing: {}", rh.html);
  assert!(rh.html.contains("<span>A</span>"), "async slot missing: {}", rh.html);

  ctx.fiber().dispose().await.unwrap();
  ctx_h.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn flat_async_failing_slots_prefer_inline_fallback_over_error_fallback() {
  use cordis_ssr::{ErrorMode, ErrorRedaction, FALLBACK, StreamingMode};

  let mk_opts = |fb_calls: Arc<AtomicUsize>, err_calls: Arc<AtomicUsize>, with_global_fb: bool| {
    let mut opts = no_nonce_opts().with_error_mode(ErrorMode::Fallback).with_streaming_mode(StreamingMode::InOrder).with_on_error(move |_| {
      err_calls.fetch_add(1, Ordering::SeqCst);
    });
    if with_global_fb {
      opts = opts.with_error_fallback(move |_| {
        fb_calls.fetch_add(1, Ordering::SeqCst);
        "<span>global-fb</span>".into()
      });
    }
    opts
  };

  // 1. Single failing slot with non-empty inline fallback: matches render_stream and skips error_fallback.
  let inline_tpl = compile(r#"<section><slot name="a"><span>inline-a</span></slot></section>"#);
  let (fb_calls, err_calls) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let ctx_inline = RenderContext::new().with_options(mk_opts(Arc::clone(&fb_calls), Arc::clone(&err_calls), true)).with_async_slot("a", || async { Err(TemplateError::Render("slot-a boom".into())) });
  let buffered = render_to_string_async(&inline_tpl, &HashMap::new(), &ctx_inline).await.unwrap();
  let streamed = collect_stream(render_stream(&inline_tpl, &HashMap::new(), &ctx_inline).unwrap()).await;
  assert_eq!(buffered, "<section><span>inline-a</span></section>");
  assert_eq!(buffered, streamed);
  assert_eq!(fb_calls.load(Ordering::SeqCst), 0, "error_fallback must not be called when inline fallback is non-empty");
  assert_eq!(err_calls.load(Ordering::SeqCst), 2, "on_error must still fire for both buffered and streamed renders");

  // Strict mode still fails early.
  let mut strict_ctx = ctx_inline.clone();
  strict_ctx.options.error_mode = ErrorMode::Strict;
  let strict_err = render_to_string_async(&inline_tpl, &HashMap::new(), &strict_ctx).await.expect_err("strict mode must fail on slot error");
  assert!(matches!(&strict_err, TemplateError::Render(m) if m.contains("slot-a boom")), "expected Render error containing `slot-a boom`, got {strict_err:?}");

  // 2. Single failing slot with empty inline fallback: invokes error_fallback when set, else FALLBACK.
  let empty_tpl = compile(r#"<section><slot name="a"></slot></section>"#);
  let (fb_calls_e, err_calls_e) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let ctx_empty =
    RenderContext::new().with_options(mk_opts(Arc::clone(&fb_calls_e), Arc::clone(&err_calls_e), true)).with_async_slot("a", || async { Err(TemplateError::Render("slot-a boom".into())) });
  let buffered_e = render_to_string_async(&empty_tpl, &HashMap::new(), &ctx_empty).await.unwrap();
  assert_eq!(fb_calls_e.load(Ordering::SeqCst), 1);
  let streamed_e = collect_stream(render_stream(&empty_tpl, &HashMap::new(), &ctx_empty).unwrap()).await;
  assert_eq!(buffered_e, "<section><span>global-fb</span></section>");
  assert_eq!(buffered_e, streamed_e);
  assert_eq!(fb_calls_e.load(Ordering::SeqCst), 2);

  let ctx_default_fb =
    RenderContext::new().with_options(mk_opts(Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), false)).with_async_slot("a", || async { Err(TemplateError::Render("slot-a boom".into())) });
  let buffered_def = render_to_string_async(&empty_tpl, &HashMap::new(), &ctx_default_fb).await.unwrap();
  let streamed_def = collect_stream(render_stream(&empty_tpl, &HashMap::new(), &ctx_default_fb).unwrap()).await;
  assert_eq!(buffered_def, streamed_def);
  assert!(buffered_def.contains("data-cordis-error-digest=\"") && buffered_def.contains("This section is temporarily unavailable.") && !buffered_def.contains("slot-a boom"), "{buffered_def}");

  let ctx_exposed_fb = RenderContext::new()
    .with_options(mk_opts(Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), false).with_error_redaction(ErrorRedaction::Expose))
    .with_async_slot("a", || async { Err(TemplateError::Render("slot-a boom".into())) });
  let buffered_exp = render_to_string_async(&empty_tpl, &HashMap::new(), &ctx_exposed_fb).await.unwrap();
  let streamed_exp = collect_stream(render_stream(&empty_tpl, &HashMap::new(), &ctx_exposed_fb).unwrap()).await;
  assert_eq!(buffered_exp, format!("<section>{FALLBACK}</section>"));
  assert_eq!(buffered_exp, streamed_exp);

  // 3. Multi-slot flat path: non-empty inline fallback skips error_fallback while empty fallback uses it.
  let multi_tpl = compile(r#"<section><slot name="a"><span>inline-a</span></slot><slot name="b"></slot></section>"#);
  let (fb_calls_m, err_calls_m) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let ctx_multi = RenderContext::new()
    .with_options(mk_opts(Arc::clone(&fb_calls_m), Arc::clone(&err_calls_m), true))
    .with_async_slot("a", || async { Err(TemplateError::Render("slot-a boom".into())) })
    .with_async_slot("b", || async { Err(TemplateError::Render("slot-b boom".into())) });
  let buffered_m = render_to_string_async(&multi_tpl, &HashMap::new(), &ctx_multi).await.unwrap();
  assert_eq!(fb_calls_m.load(Ordering::SeqCst), 1, "error_fallback must only be called for the empty-fallback slot");
  let streamed_m = collect_stream(render_stream(&multi_tpl, &HashMap::new(), &ctx_multi).unwrap()).await;
  assert_eq!(buffered_m, "<section><span>inline-a</span><span>global-fb</span></section>");
  assert_eq!(buffered_m, streamed_m);
  assert_eq!(fb_calls_m.load(Ordering::SeqCst), 2);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn flat_async_timed_out_slots_prefer_inline_fallback_over_error_fallback() {
  use cordis_ssr::{ErrorMode, ErrorRedaction, FALLBACK, StreamingMode};

  let mk_opts = |fb_calls: Arc<AtomicUsize>, err_calls: Arc<AtomicUsize>, with_global_fb: bool| {
    let mut opts =
      no_nonce_opts().with_error_mode(ErrorMode::Fallback).with_streaming_mode(StreamingMode::InOrder).with_boundary_timeout(Some(Duration::from_millis(50))).with_render_timeout(None).with_on_error(
        move |_| {
          err_calls.fetch_add(1, Ordering::SeqCst);
        },
      );
    if with_global_fb {
      opts = opts.with_error_fallback(move |_| {
        fb_calls.fetch_add(1, Ordering::SeqCst);
        "<span>global-timeout</span>".into()
      });
    }
    opts
  };

  // 1. Timed-out slot with non-empty inline fallback: matches render_stream and does not call error_fallback.
  let inline_tpl = compile(r#"<section><slot name="slow"><span>inline-timeout</span></slot></section>"#);
  let (fb_calls, err_calls) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let ctx_inline = RenderContext::new().with_options(mk_opts(Arc::clone(&fb_calls), Arc::clone(&err_calls), true)).with_async_slot("slow", std::future::pending::<Result<String, TemplateError>>);
  let buffered = render_to_string_async(&inline_tpl, &HashMap::new(), &ctx_inline).await.unwrap();
  let streamed = collect_stream(render_stream(&inline_tpl, &HashMap::new(), &ctx_inline).unwrap()).await;
  assert_eq!(buffered, "<section><span>inline-timeout</span></section>");
  assert_eq!(buffered, streamed);
  assert_eq!(fb_calls.load(Ordering::SeqCst), 0, "error_fallback must not be called on timeout when inline fallback is non-empty");
  assert_eq!(err_calls.load(Ordering::SeqCst), 2);

  // 2. Timed-out slot with empty inline fallback: invokes error_fallback when set, else FALLBACK.
  let empty_tpl = compile(r#"<section><slot name="slow" /></section>"#);
  let (fb_calls_e, err_calls_e) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let ctx_empty = RenderContext::new().with_options(mk_opts(Arc::clone(&fb_calls_e), Arc::clone(&err_calls_e), true)).with_async_slot("slow", std::future::pending::<Result<String, TemplateError>>);
  let buffered_e = render_to_string_async(&empty_tpl, &HashMap::new(), &ctx_empty).await.unwrap();
  assert_eq!(fb_calls_e.load(Ordering::SeqCst), 1);
  let streamed_e = collect_stream(render_stream(&empty_tpl, &HashMap::new(), &ctx_empty).unwrap()).await;
  assert_eq!(buffered_e, "<section><span>global-timeout</span></section>");
  assert_eq!(buffered_e, streamed_e);
  assert_eq!(fb_calls_e.load(Ordering::SeqCst), 2);

  let ctx_default_fb =
    RenderContext::new().with_options(mk_opts(Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), false)).with_async_slot("slow", std::future::pending::<Result<String, TemplateError>>);
  let buffered_def = render_to_string_async(&empty_tpl, &HashMap::new(), &ctx_default_fb).await.unwrap();
  let streamed_def = collect_stream(render_stream(&empty_tpl, &HashMap::new(), &ctx_default_fb).unwrap()).await;
  assert_eq!(buffered_def, streamed_def);
  assert!(buffered_def.contains("data-cordis-error-digest=\"") && buffered_def.contains("This section is temporarily unavailable."), "{buffered_def}");

  let ctx_exposed_fb = RenderContext::new()
    .with_options(mk_opts(Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), false).with_error_redaction(ErrorRedaction::Expose))
    .with_async_slot("slow", std::future::pending::<Result<String, TemplateError>>);
  let buffered_exp = render_to_string_async(&empty_tpl, &HashMap::new(), &ctx_exposed_fb).await.unwrap();
  let streamed_exp = collect_stream(render_stream(&empty_tpl, &HashMap::new(), &ctx_exposed_fb).unwrap()).await;
  assert_eq!(buffered_exp, format!("<section>{FALLBACK}</section>"));
  assert_eq!(buffered_exp, streamed_exp);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn cooperative_cancel_aborts_head_collection_and_html_assembly_and_releases_permit() {
  use cordis_core::Context;
  use cordis_ssr::{RenderHead, h};
  use cordis_template::{TemplateRequest, VmErrorKind};
  use std::sync::atomic::{AtomicBool, Ordering};
  use tokio::sync::Notify;

  // 1. Cancel flipped during async head collection (no async slots) aborts promptly with Cancelled and drops permit.
  let entered = Arc::new(Notify::new());
  let resume = Arc::new(Notify::new());
  let (e_cl, r_cl) = (Arc::clone(&entered), Arc::clone(&resume));
  let mut head = RenderHead::new();
  head.register_async_fn(move |_| {
    let (e, r) = (Arc::clone(&e_cl), Arc::clone(&r_cl));
    async move {
      e.notify_one();
      r.notified().await;
      vec![h("meta").attr("name", "late").attr("content", "should-not-render")]
    }
  });

  let ctx = Context::new();
  let svc = Arc::new(TemplateService::with_config(TemplateConfig { max_concurrent_renders: 1, ..TemplateConfig::default() }));
  svc.register_template("page.cordis", "<!doctype html><html><head><title>{title}</title></head><body><p>ok</p></body></html>").unwrap();
  let _hp = ctx.provide_named("std:ssr", Arc::new(head)).unwrap();
  let _tp = ctx.provide(Arc::clone(&svc)).unwrap();
  let scoped = ctx.get_service::<TemplateService>().unwrap();

  let cancel = Arc::new(AtomicBool::new(false));
  let permit = scoped.try_acquire_render_permit().unwrap();
  let permit_err = scoped.try_acquire_render_permit().expect_err("single permit must be held while render is in flight");
  assert!(matches!(permit_err, TemplateError::Overloaded), "expected Overloaded error, got {permit_err:?}");
  let req = TemplateRequest { path: "page.cordis".into(), props: HashMap::from([("title".into(), TemplateValue::String("T".into()))]) };
  let (scoped_t, ctx_t, req_t, cancel_t) = (scoped.clone(), ctx.clone(), req.clone(), Arc::clone(&cancel));
  let task = tokio::spawn(async move { TemplateService::render_scoped_with_permit_and_cancel_with_scope(&scoped_t, Some(&ctx_t), req_t, permit, cancel_t, || ()).await });

  entered.notified().await;
  cancel.store(true, Ordering::Release);
  resume.notify_one();
  let err = task.await.unwrap().expect_err("cancelled head collection must return Cancelled");
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }), "expected VmErrorKind::Cancelled, got: {err:?}");
  let p_after = scoped.try_acquire_render_permit().expect("permit must be released immediately after cancelled head collection");
  drop(p_after);
  ctx.fiber().dispose().await.unwrap();

  // 2. Cancel flipped just as head collection finishes is caught by finish_html_with_head (both empty-nodes fast path and non-empty nodes path).
  for emit_node in [false, true] {
    let cancel_late = Arc::new(AtomicBool::new(false));
    let cancel_hook = Arc::clone(&cancel_late);
    let mut head_late = RenderHead::new();
    head_late.register_async_fn(move |_| {
      let c = Arc::clone(&cancel_hook);
      async move {
        c.store(true, Ordering::Release);
        if emit_node { vec![h("meta").attr("name", "late").attr("content", "1")] } else { Vec::new() }
      }
    });

    let ctx2 = Context::new();
    let svc2 = Arc::new(TemplateService::with_config(TemplateConfig { max_concurrent_renders: 1, ..TemplateConfig::default() }));
    svc2.register_template("page.cordis", "<!doctype html><html><head><title>{title}</title></head><body><p>ok</p></body></html>").unwrap();
    let _hp2 = ctx2.provide_named("std:ssr", Arc::new(head_late)).unwrap();
    let _tp2 = ctx2.provide(Arc::clone(&svc2)).unwrap();
    let scoped2 = ctx2.get_service::<TemplateService>().unwrap();

    let permit2 = scoped2.try_acquire_render_permit().unwrap();
    let err2 = TemplateService::render_scoped_with_permit_and_cancel_with_scope(&scoped2, Some(&ctx2), req.clone(), permit2, Arc::clone(&cancel_late), || ())
      .await
      .expect_err("late cancel before finish_html_with_head must return Cancelled");
    assert!(matches!(err2, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }), "emit_node={emit_node}: expected Cancelled, got: {err2:?}");
    let p_after2 = scoped2.try_acquire_render_permit().expect("permit must be released after late cancel in finish_html_with_head");
    drop(p_after2);
    ctx2.fiber().dispose().await.unwrap();
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn scoped_postcard_host_fns_isolate_namespaces_shadow_global_and_cleanup_on_unregister() {
  use cordis_core::Context;
  use cordis_integrity::codec::encode_postcard;
  use cordis_template::{TemplateInterceptMeta, TemplateRequest};

  let svc = Arc::new(TemplateService::new());
  let ctx = Context::new();
  let _tp = ctx.provide(Arc::clone(&svc)).unwrap();

  // Global helper for fallback & shadowing checks.
  svc.try_register_postcard_host_fn("fmt", 1024, |_| encode_postcard(&TemplateValue::String("GLOBAL".into())).map_err(|e| e.to_string())).unwrap();
  svc.try_register_postcard_host_fn("global_only", 1024, |_| encode_postcard(&TemplateValue::String("G_ONLY".into())).map_err(|e| e.to_string())).unwrap();

  // Distinct namespaces that previously collided under underscore folding all register `fmt` without collision.
  let namespaces = ["foo-bar", "foo_bar", "foo/bar", "foo.bar", "_foo_bar_", "42", "a", "a/b", "a-b", "b"];
  for ns in namespaces {
    let label = format!("NS:{ns}");
    svc.try_register_scoped_postcard_host_fn(ns, "fmt", 1024, move |_| encode_postcard(&TemplateValue::String(label.clone())).map_err(|e| e.to_string())).unwrap();
    assert!(svc.has_scoped_host_fn(ns, "fmt"));
    svc.register_template(format!("{ns}/view.cordis"), "<p>{fmt()}|{global_only()}</p>").unwrap();
  }

  // Namespace `a` registering `b__fmt` does not collide with `a/b` or `a-b` registering `fmt`.
  svc.try_register_scoped_postcard_host_fn("a", "b__fmt", 1024, |_| encode_postcard(&TemplateValue::String("A_SQUAT".into())).map_err(|e| e.to_string())).unwrap();
  svc.try_register_scoped_postcard_host_fn("b", "only_b", 1024, |_| encode_postcard(&TemplateValue::String("ONLY_B".into())).map_err(|e| e.to_string())).unwrap();
  svc.register_template("a/cross.cordis", "<p>{only_b()}</p>").unwrap();

  // Duplicate within same canonical namespace (including non-canonical spelling) is rejected; invalid namespaces are rejected.
  let dup_err = svc.try_register_scoped_postcard_host_fn("foo/./bar", "fmt", 1024, |_| Ok(Vec::new())).unwrap_err();
  assert!(dup_err.contains("already registered"), "unexpected duplicate namespace error: {dup_err}");
  for bad_ns in ["", "../escape", "/abs"] {
    let err = svc.try_register_scoped_postcard_host_fn(bad_ns, "fmt", 1024, |_| Ok(Vec::new())).unwrap_err();
    assert!(err.contains("invalid template namespace"), "unexpected error for `{bad_ns}`: {err}");
  }

  // Each namespace invokes its own `fmt()` (shadowing global `fmt`) and falls back to `global_only()`.
  for ns in namespaces {
    let ns_ctx = ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some(ns.into()) });
    let scoped = ns_ctx.get_service::<TemplateService>().unwrap();
    let resp = TemplateService::call_with_cancel(&scoped, TemplateRequest { path: "view.cordis".into(), props: HashMap::new() }, None).unwrap();
    assert_eq!(resp.html, format!("<p>NS:{ns}|G_ONLY</p>"));
  }

  // Unscoped render falls back to global `fmt()` (does not see scoped helpers).
  let unscoped_resp = svc.render("a/view.cordis", &HashMap::new()).unwrap();
  assert_eq!(unscoped_resp.html, "<p>GLOBAL|G_ONLY</p>");

  // Namespace `a` cannot invoke namespace `b`'s helper.
  let a_ctx = ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("a".into()) });
  let a_scoped = a_ctx.get_service::<TemplateService>().unwrap();
  let cross_err = TemplateService::call_with_cancel(&a_scoped, TemplateRequest { path: "cross.cordis".into(), props: HashMap::new() }, None).unwrap_err();
  assert!(cross_err.to_string().contains("only_b"), "expected unknown host function for cross-namespace call, got: {cross_err}");

  // Unregister removes scoped helper, drops empty namespace map, and falls back to global.
  assert!(svc.unregister_scoped_host_fn("foo/./bar", "fmt"));
  assert!(!svc.has_scoped_host_fn("foo/bar", "fmt"));
  assert!(!svc.unregister_scoped_host_fn("foo/bar", "fmt"));
  let fb_ctx = ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("foo/bar".into()) });
  let fb_scoped = fb_ctx.get_service::<TemplateService>().unwrap();
  let fb_resp = TemplateService::call_with_cancel(&fb_scoped, TemplateRequest { path: "view.cordis".into(), props: HashMap::new() }, None).unwrap();
  assert_eq!(fb_resp.html, "<p>GLOBAL|G_ONLY</p>");

  ctx.fiber().dispose().await.unwrap();
}

#[test]
fn wave43a_cache_sequence_tagged_queues_reload_eviction_clock_and_compaction() {
  // 1. Reload-at-capacity eviction order: reloading `a` moves it behind `b`, so inserting `c` evicts `b`, not freshly reloaded `a`.
  let mut cache = TemplateCache::new();
  cache.set_max_artifacts(2);
  cache.compile_and_insert("a.cordis", "<p>a-v1</p>").unwrap();
  cache.compile_and_insert("b.cordis", "<p>b-v1</p>").unwrap();
  cache.reload_source("a.cordis", "<p>a-v2</p>").unwrap();
  cache.compile_and_insert("c.cordis", "<p>c-v1</p>").unwrap();
  assert!(cache.get_by_path("a.cordis").is_some(), "freshly reloaded `a` must not be evicted by stale queue entry");
  assert!(cache.get_by_path("c.cordis").is_some());
  assert!(cache.get_by_path("b.cordis").is_none(), "oldest untouched `b` should be evicted");

  // 2. CLOCK second-chance survival after repeated reloads.
  let mut clock_cache = TemplateCache::new();
  clock_cache.set_max_artifacts(2);
  clock_cache.compile_and_insert("hot.cordis", "<p>hot-0</p>").unwrap();
  clock_cache.compile_and_insert("cold.cordis", "<p>cold-0</p>").unwrap();
  for i in 1..=20 {
    clock_cache.reload_source("hot.cordis", &format!("<p>hot-{i}</p>")).unwrap();
  }
  // Touch `hot` to grant CLOCK second chance, then insert `new1` -> `cold` must be evicted, `hot` survives.
  assert!(clock_cache.get_by_path("hot.cordis").is_some());
  clock_cache.compile_and_insert("new1.cordis", "<p>new1</p>").unwrap();
  assert!(clock_cache.get_by_path("hot.cordis").is_some(), "hot template with CLOCK reference must survive");
  assert!(clock_cache.get_by_path("cold.cordis").is_none());

  // 3. unbound_order pruning after invalidate/re-bind cycles: newly unbound entries must not be pruned early by stale entries.
  let mut ucache = TemplateCache::new();
  ucache.set_max_artifacts(2); // unbound limit = 2 * 2 = 4
  let p_a = ucache.compile_and_insert("parent.cordis", "<p>p</p>").unwrap().id;
  let u1 = ucache.intern_path("u1.cordis");
  let u2 = ucache.intern_path("u2.cordis");
  let u3 = ucache.intern_path("u3.cordis");
  let u4 = ucache.intern_path("u4.cordis");
  ucache.add_dependency(p_a, u1);
  ucache.add_dependency(p_a, u2);
  ucache.add_dependency(p_a, u3);
  ucache.add_dependency(p_a, u4);
  // Re-bind u1, then invalidate u1 so u1 moves to the tail of unbound_order (after u2, u3, u4).
  for round in 0..10 {
    ucache.compile_and_insert("u1.cordis", &format!("<p>u1-{round}</p>")).unwrap();
    ucache.invalidate(u1);
  }
  // Interning u5 triggers pruning of the oldest unbound entry (`u2`), NOT `u1` which was recently re-unbound.
  let _u5 = ucache.intern_path("u5.cordis");
  assert!(ucache.entry_count() <= 6);
  // Re-binding u1 should reuse its existing TemplateId (it was not pruned).
  let rebound = ucache.compile_and_insert("u1.cordis", "<p>u1-final</p>").unwrap();
  assert_eq!(rebound.id, u1, "recently re-unbound u1 should not have been pruned by stale unbound_order entries");

  // 4. Thousands of hot reloads stay bounded and preserve accurate eviction order.
  let mut hot = TemplateCache::new();
  hot.set_max_artifacts(4);
  for i in 0..4 {
    hot.compile_and_insert(format!("t{i}.cordis"), &format!("<p>init-{i}</p>")).unwrap();
  }
  for rev in 0..2_000 {
    hot.reload_source("t0.cordis", &format!("<p>rev-{rev}</p>")).unwrap();
  }
  // t0 is the most recently reloaded; inserting t4 must evict t1 (oldest), not t0.
  hot.compile_and_insert("t4.cordis", "<p>t4</p>").unwrap();
  assert!(hot.get_by_path("t0.cordis").is_some());
  assert!(hot.get_by_path("t1.cordis").is_none());
  assert!(hot.get_by_path("t4.cordis").is_some());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn wave43a_vm_budget_enforced_on_postcard_host_and_slot_props() {
  use cordis_integrity::codec::encode_postcard;
  use cordis_template::{SlotFuture, TemplateSlotResolver, TemplateSlotResolverService, VmErrorKind, VmLimits};

  // 1. Tight VmLimits::max_allocations on slot fallback serialization returns AllocationLimitExceeded.
  struct OkResolver;
  impl TemplateSlotResolver for OkResolver {
    fn has_providers(&self) -> bool {
      true
    }
    fn has_provider_for(&self, slot_name: &str) -> bool {
      slot_name == "remote"
    }
    fn resolve_slot(&self, _slot_name: &str, _raw_props: &[u8]) -> SlotFuture {
      Box::pin(async { Ok(Some("<span>OK</span>".into())) })
    }
  }
  let resolver = TemplateSlotResolverService::new(Arc::new(OkResolver));
  let slot_tpl = compile(r#"<slot name="remote">fb</slot>"#);
  let mut tight_ctx = RenderContext::new().with_slot_resolver(resolver.clone());
  tight_ctx.limits = VmLimits { max_allocations: 64, ..VmLimits::default() };
  let big_props = props([("blob", TemplateValue::String("x".repeat(512)))]);
  let slot_err = render_to_string_async(&slot_tpl, &big_props, &tight_ctx).await.unwrap_err();
  assert!(matches!(slot_err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 64 }, .. }), "got {slot_err:?}");

  // Many small props should also trip budget while collecting before postcard serialization.
  let many_props: HashMap<String, TemplateValue> = (0..20).map(|i| (format!("k{i}"), TemplateValue::Int(i))).collect();
  let slot_err2 = render_to_string_async(&slot_tpl, &many_props, &tight_ctx).await.unwrap_err();
  assert!(matches!(slot_err2, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 64 }, .. }), "got {slot_err2:?}");

  // Small props within budget succeed (encoded on stack via with_encoded_postcard_bounded).
  let small_props = props([("a", TemplateValue::Int(1))]);
  let ok_ctx = RenderContext::new().with_slot_resolver(resolver);
  assert_eq!(render_to_string_async(&slot_tpl, &small_props, &ok_ctx).await.unwrap(), "<span>OK</span>");

  // 2. Postcard host calls: tight VmLimits::max_allocations returns AllocationLimitExceeded for both request and response,
  // while tighter max_payload_bytes preserves HostCallFailed.
  let svc = TemplateService::with_config(TemplateConfig { limits: VmLimits { max_allocations: 120, ..VmLimits::default() }, ..Default::default() });
  svc.register_template("req.cordis", "<p>{echo(v)}</p>").unwrap();
  svc.register_template("resp.cordis", "<p>{big_resp()}</p>").unwrap();
  svc.try_register_postcard_host_fn("echo", 4096, |req| Ok(req.to_vec())).unwrap();
  svc.try_register_postcard_host_fn("big_resp", 4096, |_| encode_postcard(&TemplateValue::String("r".repeat(512))).map_err(|e| e.to_string())).unwrap();

  // Request exceeds remaining alloc budget (drain_owned + encoded request > 120, while max_payload_bytes = 4096).
  let req_err = svc.render("req.cordis", &props([("v", TemplateValue::String("a".repeat(80)))])).unwrap_err();
  assert!(matches!(req_err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 120 }, .. }), "got {req_err:?}");

  // Response exceeds remaining alloc budget (512 > ~115, while max_payload_bytes = 4096).
  let resp_err = svc.render("resp.cordis", &HashMap::new()).unwrap_err();
  assert!(matches!(resp_err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 120 }, .. }), "got {resp_err:?}");

  // Helper with tighter max_payload_bytes (16 < 120) still returns HostCallFailed.
  svc.register_template("tight_helper.cordis", "<p>{small_resp()}</p>").unwrap();
  svc.try_register_postcard_host_fn("small_resp", 16, |_| encode_postcard(&TemplateValue::String("z".repeat(40))).map_err(|e| e.to_string())).unwrap();
  let helper_err = svc.render("tight_helper.cordis", &HashMap::new()).unwrap_err();
  assert!(matches!(helper_err, TemplateError::Vm { kind: VmErrorKind::HostCallFailed(_), .. }), "got {helper_err:?}");
}

#[test]
fn wave43b_csp_nonce_compile_ops_dollar_nonce_and_service_render() {
  use cordis_ssr::{NoncePolicy, RenderOptions};
  use cordis_template::{CompiledTemplate, render_to_string};

  let src = concat!(
    "---\nconst fm_n = $nonce\n---\n", "<style>.a{color:red}</style>", "<script>boot()</script>", "<script type=\"module\">mod()</script>", "<script nonce=\"custom\">keep()</script>",
    "<script NONCE=\"UPPER\">upper()</script>", "<style nonce=\"s1\">.b{}</style>", "<script nonce={$nonce}>expr()</script>",
    "<meta data-n={$nonce} data-fm={fm_n} data-has={$nonce ? \"yes\" : \"no\"}>", "{@html raw_html}"
  );
  let compiled = compile(src);
  // Postcard round-trip preserves CspNonceAttr and LoadCspNonce.
  let rt = CompiledTemplate::from_postcard(&compiled.to_postcard().unwrap()).unwrap();
  let p = props([("raw_html", TemplateValue::String("<script>untrusted()</script><style>.x{}</style>".into()))]);

  // 1. Valid nonce injects into script/style without explicit nonce, evaluates $nonce, never touches @html or explicit nonce.
  let ctx_nonce = RenderContext::new().with_options(RenderOptions::default().with_nonce("abc123XYZ_-"));
  let out = render_to_string(&rt, &p, &ctx_nonce).unwrap();
  assert!(out.contains(r#"<style nonce="abc123XYZ_-">.a{color:red}</style>"#), "missing style nonce: {out}");
  assert!(out.contains(r#"<script nonce="abc123XYZ_-">boot()</script>"#), "missing script nonce: {out}");
  assert!(out.contains(r#"<script type="module" nonce="abc123XYZ_-">mod()</script>"#), "missing module script nonce: {out}");
  assert!(out.contains(r#"<script nonce="custom">keep()</script>"#), "explicit nonce altered or duplicated: {out}");
  assert!(out.contains(r#"<script NONCE="UPPER">upper()</script>"#), "uppercase explicit nonce altered or duplicated: {out}");
  assert!(out.contains(r#"<style nonce="s1">.b{}</style>"#), "explicit style nonce altered or duplicated: {out}");
  assert!(out.contains(r#"<script nonce="abc123XYZ_-">expr()</script>"#), "dynamic explicit nonce duplicated: {out}");
  assert!(out.contains(r#"<meta data-n="abc123XYZ_-" data-fm="abc123XYZ_-" data-has="yes">"#), "$nonce binding failed: {out}");
  assert!(out.contains("<script>untrusted()</script><style>.x{}</style>"), "@html must never receive auto-nonce: {out}");

  // 2. Disabled without nonce emits no nonce attrs and evaluates $nonce to null;
  //    explicit valid nonce under Disabled is honored; missing/invalid nonces fail closed.
  let out_disabled = render_to_string(&rt, &p, &RenderContext::new().with_options(RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled))).unwrap();
  assert!(out_disabled.contains("<style>.a{color:red}</style><script>boot()</script>"), "unexpected nonce emitted: {out_disabled}");
  assert!(out_disabled.contains(r#"<meta data-n="" data-fm="" data-has="no">"#), "$nonce should be null: {out_disabled}");

  let out_explicit_disabled =
    render_to_string(&rt, &p, &RenderContext::new().with_options(RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled).with_nonce("explicit_valid_nonce"))).unwrap();
  assert!(
    out_explicit_disabled.contains(r#"<style nonce="explicit_valid_nonce">.a{color:red}</style><script nonce="explicit_valid_nonce">boot()</script>"#),
    "explicit nonce under Disabled must be honored: {out_explicit_disabled}"
  );
  assert!(
    out_explicit_disabled.contains(r#"<meta data-n="explicit_valid_nonce" data-fm="explicit_valid_nonce" data-has="yes">"#),
    "$nonce should evaluate explicit valid nonce: {out_explicit_disabled}"
  );

  for bad_opts in [
    RenderOptions::default(),
    RenderOptions::default().with_nonce("\" onclick=\"alert(1)"),
    RenderOptions::default().with_nonce(""),
    RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled).with_nonce("\" onclick=\"alert(1)"),
    RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled).with_nonce(""),
  ] {
    let nonce_err = render_to_string(&rt, &p, &RenderContext::new().with_options(bad_opts)).expect_err("missing or invalid CSP nonce must fail closed");
    assert!(matches!(&nonce_err, TemplateError::Render(m) if m.contains("nonce")), "expected nonce Render error, got {nonce_err:?}");
  }

  // 3. $nonce is read-only and cannot be bound in frontmatter or #each.
  assert_parse_err("---\nconst $nonce = \"x\"\n---\n<p>{$nonce}</p>", "expected `const name = expr`");
  assert_parse_err("{#each items as $nonce}<p>{$nonce}</p>{/each}", "invalid loop item variable `$nonce`");

  // 4. Plain TemplateService::render() without bootstrap mints a fresh per-request nonce on every call.
  let plain = TemplateService::new();
  plain.register_template("p.cordis", "<style>.s{}</style><script>x()</script><p data-n={$nonce}>{$nonce ? \"yes\" : \"no\"}</p>").unwrap();
  let r_plain_1 = plain.render("p.cordis", &HashMap::new()).unwrap();
  let r_plain_2 = plain.render("p.cordis", &HashMap::new()).unwrap();
  let n1 = r_plain_1.nonce.as_deref().expect("default buffered render must mint nonce");
  let n2 = r_plain_2.nonce.as_deref().expect("second buffered render must mint nonce");
  assert!(!n1.is_empty() && !n2.is_empty() && n1 != n2, "consecutive buffered renders must rotate nonces: {n1:?} vs {n2:?}");
  assert_eq!(r_plain_1.html, format!(r#"<style nonce="{n1}">.s{{}}</style><script nonce="{n1}">x()</script><p data-n="{n1}">yes</p>"#));
  assert_eq!(r_plain_2.html, format!(r#"<style nonce="{n2}">.s{{}}</style><script nonce="{n2}">x()</script><p data-n="{n2}">yes</p>"#));

  // 4b. Static with_nonce() under PerRequest is ignored and rotated per request.
  let static_per_req = TemplateService::with_config(TemplateConfig { render_options: RenderOptions::default().with_nonce("fixed_static_nonce"), ..Default::default() });
  static_per_req.register_template("p.cordis", "<script>x()</script><p>{$nonce}</p>").unwrap();
  let sr1 = static_per_req.render("p.cordis", &HashMap::new()).unwrap();
  let sr2 = static_per_req.render("p.cordis", &HashMap::new()).unwrap();
  let sn1 = sr1.nonce.as_deref().expect("per-request render must mint nonce");
  let sn2 = sr2.nonce.as_deref().expect("per-request render must mint second nonce");
  assert_ne!(sn1, "fixed_static_nonce");
  assert_ne!(sn2, "fixed_static_nonce");
  assert_ne!(sn1, sn2);
  assert!(sr1.html.contains(&format!(r#"<script nonce="{sn1}">x()</script><p>{sn1}</p>"#)));

  // 4c. Static with_nonce() under NoncePolicy::Disabled is cleared and emits no nonce.
  let disabled_svc =
    TemplateService::with_config(TemplateConfig { render_options: RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled).with_nonce("leaked_static_nonce"), ..Default::default() });
  disabled_svc.register_template("p.cordis", "<script>x()</script><p>{$nonce ? \"yes\" : \"no\"}</p>").unwrap();
  let r_dis = disabled_svc.render("p.cordis", &HashMap::new()).unwrap();
  assert_eq!(r_dis.nonce, None);
  assert_eq!(r_dis.html, "<script>x()</script><p>no</p>");

  // 4d. Failing or invalid custom nonce_generator fails closed with TemplateError::Render.
  for bad_gen in [
    TemplateService::with_config(TemplateConfig { render_options: RenderOptions::default().with_nonce_generator(|| Err(cordis_ssr::SsrError::from("csprng unavailable"))), ..Default::default() }),
    TemplateService::with_config(TemplateConfig { render_options: RenderOptions::default().with_nonce_generator(|| Ok("bad\"nonce".into())), ..Default::default() }),
    TemplateService::with_config(TemplateConfig { render_options: RenderOptions::default().with_nonce_generator(|| Ok(String::new())), ..Default::default() }),
  ] {
    bad_gen.register_template("p.cordis", "<script>x()</script>").unwrap();
    let err = bad_gen.render("p.cordis", &HashMap::new()).expect_err("failing/invalid nonce generator must fail closed");
    assert!(matches!(err, TemplateError::Render(_)), "expected TemplateError::Render, got {err:?}");
  }

  // 5. TemplateService::render() with bootstrap propagates one nonce to template scripts, $nonce, and bootstrap.
  let boot = TemplateService::with_config(TemplateConfig { render_options: RenderOptions::default().with_bootstrap_scripts(["/app.js"]), ..Default::default() });
  boot.register_template("b.cordis", "<html><body><script>inline()</script><span data-n={$nonce}></span></body></html>").unwrap();
  let r_boot = boot.render("b.cordis", &HashMap::new()).unwrap();
  let bnonce = r_boot.nonce.as_deref().expect("bootstrap render must return nonce");
  assert!(r_boot.html.contains(&format!(r#"<script nonce="{bnonce}">inline()</script>"#)), "template script missing nonce: {}", r_boot.html);
  assert!(r_boot.html.contains(&format!(r#"<span data-n="{bnonce}"></span>"#)), "$nonce mismatch: {}", r_boot.html);
  assert!(r_boot.html.contains(&format!(r#"<script nonce="{bnonce}" src="/app.js" async></script>"#)), "bootstrap script missing nonce: {}", r_boot.html);
}

#[cfg(feature = "server")]
#[tokio::test]
async fn wave43b_csp_nonce_http_buffered_inline_and_streaming_routes() {
  use crate::{extract_csp_nonce, inject_bytes, inject_stream, start_server_with_templates};
  use cordis_ssr::{NoncePolicy, RenderHead, RenderOptions, h};
  use cordis_template::{mount_template_route, mount_template_stream_route};

  let (ctx, server, svc) = start_server_with_templates(None).await;
  svc
    .register_template(
      "inline.cordis",
      concat!(
        "<style>.i{color:blue}</style>", "<script>inlineRun()</script>", "<script nonce=\"fixed\">keep()</script>", "<script nonce={$nonce}>dyn()</script>", "<div data-n={$nonce}></div>",
        "{@html raw_html}"
      ),
    )
    .unwrap();
  svc.register_template("Card.cordis", "<section><style>.c{}</style><script>card()</script><span data-cn={$nonce}></span><slot /><slot name=\"foot\" /></section>").unwrap();
  svc
    .register_template(
      "page.cordis",
      concat!(
        "---\nimport Card from \"./Card.cordis\"\n---\n", "<!doctype html><html><head><style>.p{}</style><script>root()</script></head>", "<body><Card>", "<script>defSlot()</script>",
        "<div slot=\"foot\"><style>.f{}</style><script>namedSlot()</script></div>", "</Card>", "<script nonce=\"keep\">explicit()</script>", "<p data-n={$nonce}></p>{@html raw_html}</body></html>"
      ),
    )
    .unwrap();

  // Warm cache so inline.cordis takes the try_render_inline fast path.
  let raw_props = || props([("raw_html", TemplateValue::String("<script>xss()</script>".into()))]);
  let _ = svc.render("inline.cordis", &raw_props()).unwrap();

  mount_template_route(&ctx, "/inline", "inline.cordis", move |_| raw_props()).unwrap();
  mount_template_route(&ctx, "/page-buf", "page.cordis", move |_| raw_props()).unwrap();
  mount_template_stream_route(&ctx, "/page-stream", "page.cordis", move |_| raw_props()).unwrap();

  // 1. Inline fast path: two requests get distinct nonces matching their CSP headers while sharing compiled IR.
  let tpl_before = svc.get_by_path("inline.cordis").unwrap();
  let (st1, h1, b1) = inject_bytes(&server, "/inline").await;
  let (st2, h2, b2) = inject_bytes(&server, "/inline").await;
  assert_eq!((st1, st2), (200, 200));
  let n1 = extract_csp_nonce(h1.get("content-security-policy").unwrap());
  let n2 = extract_csp_nonce(h2.get("content-security-policy").unwrap());
  assert_ne!(n1, n2, "per-request nonces must be unique");
  assert!(Arc::ptr_eq(&tpl_before, &svc.get_by_path("inline.cordis").unwrap()), "compiled template must stay cached");
  for (n, body) in [(&n1, &b1), (&n2, &b2)] {
    assert!(body.contains(&format!(r#"<style nonce="{n}">.i{{color:blue}}</style>"#)), "inline style nonce missing: {body}");
    assert!(body.contains(&format!(r#"<script nonce="{n}">inlineRun()</script>"#)), "inline script nonce missing: {body}");
    assert!(body.contains(r#"<script nonce="fixed">keep()</script>"#), "explicit nonce broken: {body}");
    assert!(body.contains(&format!(r#"<script nonce="{n}">dyn()</script>"#)), "explicit $nonce duplicated: {body}");
    assert!(body.contains(&format!(r#"<div data-n="{n}"></div>"#)), "$nonce binding missing: {body}");
    assert!(body.contains("<script>xss()</script>"), "@html script must not be nonced: {body}");
  }

  // 2. Buffered + streaming routes with child components, default/named slots, and RenderHead hooks.
  let mut head = RenderHead::new();
  head.register_fn(|_| vec![h("script").text("headHook()")]);
  let _hp = ctx.provide_named("std:ssr", Arc::new(head)).unwrap();
  for (path, is_stream) in [("/page-buf", false), ("/page-stream", true)] {
    let (st, hdrs, body) = if is_stream { inject_stream(&server, path).await } else { inject_bytes(&server, path).await };
    assert_eq!(st, 200, "route {path}");
    let n = extract_csp_nonce(hdrs.get("content-security-policy").unwrap());
    for expected in [
      format!(r#"<style nonce="{n}">.p{{}}</style>"#),
      format!(r#"<script nonce="{n}">root()</script>"#),
      format!(r#"<script nonce="{n}">headHook()</script>"#),
      format!(r#"<style nonce="{n}">.c{{}}</style>"#),
      format!(r#"<script nonce="{n}">card()</script>"#),
      format!(r#"<span data-cn="{n}"></span>"#),
      format!(r#"<script nonce="{n}">defSlot()</script>"#),
      format!(r#"<style nonce="{n}">.f{{}}</style>"#),
      format!(r#"<script nonce="{n}">namedSlot()</script>"#),
      r#"<script nonce="keep">explicit()</script>"#.to_owned(),
      format!(r#"<p data-n="{n}"></p>"#),
      "<script>xss()</script>".to_owned(),
    ] {
      assert!(body.contains(&expected), "route {path} missing `{expected}` in {body}");
    }
  }
  ctx.fiber().dispose().await.unwrap();

  // 3. NoncePolicy::Disabled route emits no nonce attributes and $nonce evaluates to null.
  let disabled_cfg = TemplateConfig { render_options: RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled), ..Default::default() };
  let (dctx, dserver, dsvc) = start_server_with_templates(Some(disabled_cfg)).await;
  dsvc.register_template("d.cordis", "<script>ok()</script><p>{$nonce ? \"yes\" : \"no\"}</p>").unwrap();
  mount_template_route(&dctx, "/disabled-buf", "d.cordis", |_| HashMap::new()).unwrap();
  mount_template_stream_route(&dctx, "/disabled-stream", "d.cordis", |_| HashMap::new()).unwrap();
  for (path, is_stream) in [("/disabled-buf", false), ("/disabled-stream", true)] {
    let (st, _, body) = if is_stream { inject_stream(&dserver, path).await } else { inject_bytes(&dserver, path).await };
    assert_eq!(st, 200);
    assert_eq!(body, "<script>ok()</script><p>no</p>", "route {path}");
  }
  dctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn unified_csp_nonce_cancellation_and_typed_template_chunks() {
  use cordis_ssr::{NoncePolicy, RenderOptions, StreamingMode};
  use futures_util::StreamExt;
  use std::sync::atomic::AtomicBool;

  // 1. Fail-closed missing & invalid nonces across render_to_string, render_to_string_async, render_stream, and TemplateService.
  let script_tpl = compile(r#"<script>a()</script><p>{$nonce}</p>"#);
  let missing_ctx = RenderContext::new().with_options(RenderOptions::new()); // PerRequest, nonce: None
  assert!(matches!(cordis_template::render_to_string(&script_tpl, &HashMap::new(), &missing_ctx), Err(TemplateError::Render(m)) if m.contains("nonce")));
  assert!(matches!(render_to_string_async(&script_tpl, &HashMap::new(), &missing_ctx).await, Err(TemplateError::Render(m)) if m.contains("nonce")));
  assert!(matches!(render_stream(&script_tpl, &HashMap::new(), &missing_ctx), Err(TemplateError::Render(m)) if m.contains("nonce")));

  let invalid_per_req = RenderContext::new().with_options(RenderOptions::new().with_nonce("bad nonce!"));
  let invalid_disabled = RenderContext::new().with_options(RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_nonce("bad nonce!"));
  for ctx in [&invalid_per_req, &invalid_disabled] {
    assert!(matches!(cordis_template::render_to_string(&script_tpl, &HashMap::new(), ctx), Err(TemplateError::Render(m)) if m.contains("nonce")));
    assert!(matches!(render_to_string_async(&script_tpl, &HashMap::new(), ctx).await, Err(TemplateError::Render(m)) if m.contains("nonce")));
    assert!(matches!(render_stream(&script_tpl, &HashMap::new(), ctx), Err(TemplateError::Render(m)) if m.contains("nonce")));
  }

  // Explicit valid nonce under NoncePolicy::Disabled is honored consistently.
  let explicit_disabled = RenderContext::new().with_options(RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_nonce("exp-123"));
  let exp_sync = cordis_template::render_to_string(&script_tpl, &HashMap::new(), &explicit_disabled).unwrap();
  assert_eq!(exp_sync, r#"<script nonce="exp-123">a()</script><p>exp-123</p>"#);
  let mut exp_stream = render_stream(&script_tpl, &HashMap::new(), &explicit_disabled).unwrap();
  let mut exp_stream_out = String::new();
  while let Some(c) = exp_stream.next().await {
    exp_stream_out.push_str(&c.unwrap());
  }
  assert_eq!(exp_stream_out, exp_sync);

  // TemplateService::render rejects invalid generated nonce in both bootstrap and non-bootstrap paths.
  for with_boot in [false, true] {
    let mut ro = RenderOptions::new().with_nonce_generator(|| Ok("bad nonce!".into()));
    if with_boot {
      ro = ro.with_bootstrap_modules(["/boot.js"]);
    }
    let svc = TemplateService::with_config(TemplateConfig { render_options: ro, ..Default::default() });
    svc.register_template("p.cordis", "<script>x()</script>").unwrap();
    let nonce_err = svc.render("p.cordis", &HashMap::new()).expect_err("must fail closed on invalid nonce");
    assert!(matches!(&nonce_err, TemplateError::Render(m) if m.contains("nonce")), "bootstrap={with_boot} expected nonce error, got {nonce_err:?}");
  }

  // 2. Conditional nonce attribute in scan_html_attrs produces no duplicate nonce; rawtext/noscript suppress nonce while <svg><script> and <template><script> receive nonce.
  let cond_tpl =
    compile(r#"<script {#if props.c}nonce="custom"{/if}>go()</script><textarea><script>ta()</script></textarea><noscript><script>ns()</script></noscript><svg><script>svg()</script></svg>"#);
  let valid_ctx = RenderContext::new().with_options(RenderOptions::new().with_nonce("req-n"));
  let mut props_true = HashMap::new();
  props_true.insert("c".into(), TemplateValue::Bool(true));
  let out_true = cordis_template::render_to_string(&cond_tpl, &props_true, &valid_ctx).unwrap();
  assert_eq!(out_true, r#"<script nonce="custom">go()</script><textarea><script>ta()</script></textarea><noscript><script>ns()</script></noscript><svg><script nonce="req-n">svg()</script></svg>"#);
  assert_eq!(out_true.matches("nonce=").count(), 2, "no duplicate nonce: {out_true}");

  // 3. Pre-cancelled flag fails immediately in render_to_string and render_stream with VmErrorKind::Cancelled.
  let cancelled = Arc::new(AtomicBool::new(true));
  let cancel_ctx = RenderContext::new().with_cancel_flag(Arc::clone(&cancelled));
  let simple_tpl = compile("<div>hello</div>");
  assert!(matches!(cordis_template::render_to_string(&simple_tpl, &HashMap::new(), &cancel_ctx), Err(TemplateError::Vm { kind: cordis_template::VmErrorKind::Cancelled, .. })));
  assert!(matches!(render_stream(&simple_tpl, &HashMap::new(), &cancel_ctx), Err(TemplateError::Vm { kind: cordis_template::VmErrorKind::Cancelled, .. })));

  // 4. Typed template chunks: clean template renders identically across sync/bootstrap/OOO/InOrder; dirty {@html} with </template> is escaped in streaming suspense.
  let clean_tpl = compile(r#"<main><div {#if props.on}class="on"{/if}><h1>{props.title}</h1><slot name="feed"><em>loading</em></slot></div></main>"#);
  let mut props = HashMap::new();
  props.insert("on".into(), TemplateValue::Bool(true));
  props.insert("title".into(), TemplateValue::String("Hello <World>".into()));
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let rc =
      RenderContext::new().with_options(RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_streaming_mode(mode)).with_async_slot("feed", || async { Ok("<p>async-ok</p>".into()) });
    let mut s = render_stream(&clean_tpl, &props, &rc).unwrap();
    let mut out = String::new();
    while let Some(c) = s.next().await {
      out.push_str(&c.unwrap());
    }
    assert!(out.contains(r#"<div class="on"><h1>Hello &lt;World&gt;</h1>"#), "{mode:?}: {out}");
    assert!(out.contains("<p>async-ok</p>"), "{mode:?}: {out}");
  }

  // Dirty template with {@html} containing </template> inside a slot fallback is safely escaped in OOO streaming.
  let dirty_tpl = compile(r#"<section><slot name="s">{@html props.raw}</slot></section>"#);
  let mut dirty_props = HashMap::new();
  dirty_props.insert("raw".into(), TemplateValue::String("<span>ok</template><script>bad()</script></span>".into()));
  let dirty_rc = RenderContext::new().with_options(RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled)).with_async_slot("s", || async { Ok("<b>resolved</template></b>".into()) });
  let mut ds = render_stream(&dirty_tpl, &dirty_props, &dirty_rc).unwrap();
  let mut dout = String::new();
  while let Some(c) = ds.next().await {
    dout.push_str(&c.unwrap());
  }
  let (_, after_c0) = dout.split_once(r#"<template id="cordis-c-0" data-cordis-c="0">"#).expect("c0 open");
  let (c0_body, _) = after_c0.split_once("</template>").expect("c0 close");
  assert!(!c0_body.contains("</template>"), "resolved slot broke out of template: {c0_body}");
}

#[tokio::test]
async fn conditional_csp_nonce_injection_and_clean_chunk_template_escaping() {
  use cordis_ssr::NoncePolicy;
  use futures_util::StreamExt;
  let ctx = RenderContext::new().with_options(RenderOptions::new().with_nonce("req-n"));

  // 1. False {#if} branch injects fallback nonce; true branch keeps explicit nonce without duplicates.
  let if_tpl = compile(r#"<script {#if props.c}nonce="custom"{/if}>go()</script>"#);
  let mut p_false = HashMap::new();
  p_false.insert("c".into(), TemplateValue::Bool(false));
  let out_false = cordis_template::render_to_string(&if_tpl, &p_false, &ctx).unwrap();
  assert!(out_false.contains(r#"nonce="req-n""#), "false branch missing nonce: {out_false}");
  assert_eq!(out_false.matches("nonce=").count(), 1, "expected 1 nonce: {out_false}");

  let mut p_true = HashMap::new();
  p_true.insert("c".into(), TemplateValue::Bool(true));
  let out_true = cordis_template::render_to_string(&if_tpl, &p_true, &ctx).unwrap();
  assert_eq!(out_true, r#"<script nonce="custom">go()</script>"#);

  // 2. {:else if} and {:else} combinations (partial and complete coverage).
  let chain_tpl = compile(r#"<script {#if props.m == 1}nonce="n1"{:else if props.m == 2}defer{:else}async{/if}>x()</script>"#);
  for (m, expected_nonce) in [(1, r#"nonce="n1""#), (2, r#"nonce="req-n""#), (3, r#"nonce="req-n""#)] {
    let mut props = HashMap::new();
    props.insert("m".into(), TemplateValue::Int(m));
    let out = cordis_template::render_to_string(&chain_tpl, &props, &ctx).unwrap();
    assert!(out.contains(expected_nonce), "m={m}: {out}");
    assert_eq!(out.matches("nonce=").count(), 1, "m={m} duplicate nonce: {out}");
  }

  let all_nonce_tpl = compile(r#"<script {#if props.c}nonce="a"{:else}nonce="b"{/if}>x()</script>"#);
  assert_eq!(cordis_template::render_to_string(&all_nonce_tpl, &p_true, &ctx).unwrap(), r#"<script nonce="a">x()</script>"#);
  assert_eq!(cordis_template::render_to_string(&all_nonce_tpl, &p_false, &ctx).unwrap(), r#"<script nonce="b">x()</script>"#);

  // 3. Nested conditionals and <style> tags.
  let nested_tpl = compile(r#"<style {#if props.a}{#if props.b}nonce="ab"{/if}{/if}>body{}</style>"#);
  for (a, b, want) in [(true, true, r#"nonce="ab""#), (true, false, r#"nonce="req-n""#), (false, true, r#"nonce="req-n""#), (false, false, r#"nonce="req-n""#)] {
    let mut props = HashMap::new();
    props.insert("a".into(), TemplateValue::Bool(a));
    props.insert("b".into(), TemplateValue::Bool(b));
    let out = cordis_template::render_to_string(&nested_tpl, &props, &ctx).unwrap();
    assert!(out.contains(want), "a={a}, b={b}: {out}");
    assert_eq!(out.matches("nonce=").count(), 1, "a={a}, b={b} duplicate nonce: {out}");
  }

  // 4. {#each} empty and non-empty loops (with and without {:else}).
  let each_tpl = compile(r#"<script {#each props.xs as x}nonce="{x}"{/each}>x()</script>"#);
  let mut p_empty = HashMap::new();
  p_empty.insert("xs".into(), TemplateValue::List(vec![]));
  let out_empty = cordis_template::render_to_string(&each_tpl, &p_empty, &ctx).unwrap();
  assert!(out_empty.contains(r#"nonce="req-n""#), "empty each missing nonce: {out_empty}");
  assert_eq!(out_empty.matches("nonce=").count(), 1, "empty each duplicate nonce: {out_empty}");

  let mut p_one = HashMap::new();
  p_one.insert("xs".into(), TemplateValue::List(vec![TemplateValue::String("loop-n".into())]));
  let out_one = cordis_template::render_to_string(&each_tpl, &p_one, &ctx).unwrap();
  assert!(out_one.contains(r#"nonce="loop-n""#), "non-empty each missing nonce: {out_one}");
  assert_eq!(out_one.matches("nonce=").count(), 1, "non-empty each duplicate nonce: {out_one}");

  // 5. Multiple independent conditional nonce blocks fall back to emitting nonce at tag close.
  let multi_tpl = compile(r#"<script {#if props.a}nonce="a"{/if} {#if props.b}nonce="b"{/if}>x()</script>"#);
  let mut p_none = HashMap::new();
  p_none.insert("a".into(), TemplateValue::Bool(false));
  p_none.insert("b".into(), TemplateValue::Bool(false));
  let out_multi = cordis_template::render_to_string(&multi_tpl, &p_none, &ctx).unwrap();
  assert!(out_multi.contains(r#"nonce="req-n""#), "multi-if false missing nonce: {out_multi}");

  // 6. Malformed end tag and unquoted-attr-with-quote templates containing </template> must not be certified CLEAN and must be escaped in OOO streaming.
  for bad_src in [r#"<div>ok</div "></template><script>xss()</script>""#, r#"<div a=b"></template><script>xss()</script>"</div>"#] {
    let bad_tpl = compile(bad_src);
    let bad_html = cordis_template::render_to_string(&bad_tpl, &HashMap::new(), &RenderContext::new().with_options(RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled))).unwrap();
    let outer_tpl = compile(r#"<main><slot name="s">loading</slot></main>"#);
    let outer_rc = RenderContext::new().with_options(RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled)).with_async_slot("s", move || {
      let h = bad_html.clone();
      async move { Ok(h) }
    });
    let mut ooo_stream = render_stream(&outer_tpl, &HashMap::new(), &outer_rc).unwrap();
    let mut oout = String::new();
    while let Some(c) = ooo_stream.next().await {
      oout.push_str(&c.unwrap());
    }
    let (_, after_c0) = oout.split_once(r#"<template id="cordis-c-0" data-cordis-c="0">"#).expect("c0 open");
    let (c0_body, _) = after_c0.split_once("</template>").expect("c0 close");
    assert!(!c0_body.contains("</template>"), "malformed chunk broke out of OOO template for {bad_src}: {c0_body}");
  }

  // Bare quote in start-tag attribute position is rejected at template compile time.
  let attr_err = cordis_template::TemplateCompiler::new().compile(r#"<div "></template><script>xss()</script>"</div>"#).expect_err("bare quote in start-tag must fail compile");
  assert!(matches!(attr_err, TemplateError::Parse { .. }), "expected Parse error for bare quote in start-tag, got {attr_err:?}");

  // Unquoted dynamic attribute write must not leave scanner in BeforeAttrValue across chunks.
  let unq_tpl = compile(r#"<div data-a={props.v}>ok</div>"#);
  let mut vp = HashMap::new();
  vp.insert("v".into(), TemplateValue::String("x".into()));
  let unq_out = cordis_template::render_to_string(&unq_tpl, &vp, &RenderContext::new().with_options(RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled))).unwrap();
  assert_eq!(unq_out, r#"<div data-a="x">ok</div>"#);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn buffered_entrypoints_honor_ssr_hooks_abort_and_incremental_slot_byte_cap() {
  use cordis_ssr::{AbortController, NoncePolicy};
  use futures_util::StreamExt as _;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

  let tpl = compile("<p>hello</p>");
  let empty = HashMap::new();

  // 1. render_stream invokes on_shell_ready and on_all_ready without bootstrap scripts.
  let shell_fired = Arc::new(AtomicBool::new(false));
  let all_fired = Arc::new(AtomicBool::new(false));
  let (sf, af) = (Arc::clone(&shell_fired), Arc::clone(&all_fired));
  let stream_opts =
    RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_on_shell_ready(move || sf.store(true, Ordering::SeqCst)).with_on_all_ready(move || af.store(true, Ordering::SeqCst));
  let mut stream = render_stream(&tpl, &empty, &RenderContext::new().with_options(stream_opts)).unwrap();
  let mut streamed = String::new();
  while let Some(c) = stream.next().await {
    streamed.push_str(&c.unwrap());
  }
  assert_eq!(streamed, "<p>hello</p>");
  assert!(shell_fired.load(Ordering::SeqCst) && all_fired.load(Ordering::SeqCst), "render_stream dropped lifecycle hooks");

  // 2. Pre-aborted abort_signal fails consistently and notifies on_error across render_to_string, render_to_string_async, and TemplateService::render.
  let ac = AbortController::new();
  ac.abort();
  let err_hits = Arc::new(AtomicUsize::new(0));
  let eh = Arc::clone(&err_hits);
  let abort_opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_abort_signal(ac.signal()).with_on_error(move |_| {
    eh.fetch_add(1, Ordering::SeqCst);
  });
  let abort_ctx = RenderContext::new().with_options(abort_opts.clone());
  assert!(matches!(cordis_template::render_to_string(&tpl, &empty, &abort_ctx), Err(TemplateError::Render(m)) if m.contains("abort")));
  assert!(matches!(render_to_string_async(&tpl, &empty, &abort_ctx).await, Err(TemplateError::Render(m)) if m.contains("abort")));
  let acfg = TemplateConfig { render_options: abort_opts, ..TemplateConfig::default() };
  let asvc = TemplateService::with_config(acfg);
  asvc.register_template("pages/a.cordis", "<p>hello</p>").unwrap();
  assert!(matches!(asvc.render("pages/a.cordis", &empty), Err(TemplateError::Render(m)) if m.contains("abort")));
  assert!(err_hits.load(Ordering::SeqCst) >= 3, "on_error must fire across all aborted buffered entrypoints");

  // 3. Multi-slot buffered async render rejects max_output_bytes overflow as soon as one slot overflows and drops remaining pending futures.
  struct DropCounter(Arc<AtomicUsize>);
  impl Drop for DropCounter {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }
  let dropped = Arc::new(AtomicUsize::new(0));
  let d1 = Arc::clone(&dropped);
  let multi_tpl = compile(r#"<div><slot name="slow" /><slot name="fast" /></div>"#);
  let multi_ctx = RenderContext::new()
    .with_options(RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_max_output_bytes(Some(32)))
    .with_async_slot("fast", || async { Ok("x".repeat(64)) })
    .with_async_slot("slow", move || {
      let guard = DropCounter(Arc::clone(&d1));
      async move {
        let _keep = guard;
        std::future::pending::<Result<String, TemplateError>>().await
      }
    });
  let err = render_to_string_async(&multi_tpl, &empty, &multi_ctx).await.unwrap_err();
  assert!(matches!(err, TemplateError::Render(ref m) if m.contains("max_output_bytes")), "expected overflow error, got {err:?}");
  assert_eq!(dropped.load(Ordering::SeqCst), 1, "pending sibling slot future must be dropped immediately on overflow");
}

#[test]
fn foreign_namespace_breakout_and_integration_points_enforce_nonce_and_raw_text() {
  let ctx = RenderContext::new().with_options(RenderOptions::new().with_nonce("req-nonce-123"));
  let empty = HashMap::new();

  // 1. Breakout tag <p> inside <svg><style> pops foreign namespace and prunes foreign_raw so <script> receives CSP nonce.
  let breakout_tpl = compile("<svg><style><p><script>alert(1)</script></style></svg>");
  let breakout_out = cordis_template::render_to_string(&breakout_tpl, &empty, &ctx).unwrap();
  assert!(breakout_out.contains(r#"<style nonce="req-nonce-123">"#), "missing style nonce: {breakout_out}");
  assert!(breakout_out.contains(r#"<script nonce="req-nonce-123">alert(1)</script>"#), "missing script nonce after <p> breakout: {breakout_out}");

  // 2. <svg><foreignObject><script> scans in HTML raw-text mode (no JS interpolation, preserves raw text, injects CSP nonce).
  let fo_interp_tpl = compile(r#"<svg><foreignObject><script>const s = "{v}";</script></foreignObject></svg>"#);
  let fo_interp_out = cordis_template::render_to_string(&fo_interp_tpl, &props([("v", r#""+alert(1)+""#.into())]), &ctx).unwrap();
  assert!(fo_interp_out.contains(r#"<script nonce="req-nonce-123">const s = "{v}";</script>"#), "foreignObject script must stay raw-text and nonced: {fo_interp_out}");
  assert!(!fo_interp_out.contains("alert(1)"), "quote-breakout prop must not interpolate into foreignObject script: {fo_interp_out}");

  // 3. Valid JS braces compile inside <svg><foreignObject><script> and after <svg><p><script>.
  for src in ["<svg><foreignObject><script>function f() { return 1; }</script></foreignObject></svg>", "<svg><p><script>function f() { return 1; }</script></svg>"] {
    let tpl = compile(src);
    let out = cordis_template::render_to_string(&tpl, &empty, &ctx).unwrap();
    assert!(out.contains(r#"<script nonce="req-nonce-123">function f() { return 1; }</script>"#), "failed for {src}: {out}");
  }

  // 4. <font color|face|size> breaks out of SVG; <font id="x"> stays in foreign namespace.
  for attr in [r#"color="red""#, r#"face="serif""#, r#"size="3""#] {
    let src = format!("<svg><font {attr}><script>function f() {{ return 1; }}</script></svg>");
    let out = cordis_template::render_to_string(&compile(&src), &empty, &ctx).unwrap();
    assert!(out.contains(r#"<script nonce="req-nonce-123">function f() { return 1; }</script>"#), "font breakout failed for {attr}: {out}");
  }
  let font_id_out = cordis_template::render_to_string(&compile(r#"<svg><style><font id="x"><script>alert(1)</script></style></svg>"#), &empty, &ctx).unwrap();
  assert_eq!(font_id_out.matches(r#"nonce="req-nonce-123""#).count(), 1, "font id=\"x\" must remain inside foreign <style>: {font_id_out}");
  let font_color_out = cordis_template::render_to_string(&compile(r#"<svg><style><font color="red"><script>alert(1)</script></style></svg>"#), &empty, &ctx).unwrap();
  assert!(font_color_out.contains(r#"<script nonce="req-nonce-123">alert(1)</script>"#), "font color must break out of foreign <style>: {font_color_out}");

  // 5. <math><annotation-xml encoding="text/html|application/xhtml+xml"> enters HTML integration point.
  for enc in ["text/html", "application/xhtml+xml"] {
    let src = format!(r#"<math><annotation-xml encoding="{enc}"><script>function f() {{ return 1; }}</script></annotation-xml></math>"#);
    let out = cordis_template::render_to_string(&compile(&src), &empty, &ctx).unwrap();
    assert!(out.contains(r#"<script nonce="req-nonce-123">function f() { return 1; }</script>"#), "annotation-xml encoding={enc} failed: {out}");
  }

  // 6. Breakout close tags </p> and </br> pop foreign namespace and prune foreign_raw.
  for close in ["</p>", "</br>"] {
    let src = format!("<svg><style>{close}<script>alert(1)</script></style></svg>");
    let out = cordis_template::render_to_string(&compile(&src), &empty, &ctx).unwrap();
    assert!(out.contains(r#"<script nonce="req-nonce-123">alert(1)</script>"#), "close-tag breakout {close} failed: {out}");
  }
}

#[test]
fn malformed_foreign_close_tags_preserve_raw_content_and_suppress_nonce() {
  let ctx = RenderContext::new().with_options(RenderOptions::new().with_nonce("req-nonce-123"));
  let secret = props([("v", "INJECTED_PAYLOAD".into())]);

  // 1. Incomplete close tags with no `>` inside <svg><script>, <svg><style>, and <math><script>
  // must NOT pop foreign_raw or interpolate `{v}`.
  let unclosed_cases = [
    r#"<svg><script>const s = "</script {v}""#, r#"<svg><script>const s = "</script"; const y = "{v}""#, r#"<svg><style>.a { content: "</style {v}"; }"#, r#"<math><script>const s = "</script {v}";"#,
  ];
  for src in unclosed_cases {
    let out = cordis_template::render_to_string(&compile(src), &secret, &ctx).unwrap();
    assert!(out.contains("{v}"), "literal braces were lost for `{src}`: {out}");
    assert!(!out.contains("INJECTED_PAYLOAD"), "template interpolation leaked for `{src}`: {out}");
    assert_eq!(out.matches(r#"nonce="req-nonce-123""#).count(), 1, "unexpected extra CSP nonce for `{src}`: {out}");
  }

  // 2. Quoted or malformed close-tag fragments before a real closing tag must advance past `>`
  // without prematurely exiting foreign_raw and interpolating `{v}` or noncing inner tags.
  let quoted_cases = [
    r#"<svg><script>const s = "</script "; const y = "{v}";</script></svg>"#, r#"<svg><script>const s = "</script/"; const y = "{v}";</script></svg>"#,
    r#"<svg><script>const s = "</script"; const y = "{v}"; <style>a{color:red}</style></script></svg>"#,
    r#"<svg><script>const s = "</script x='>"; const y = "{v}"; <style>a{color:red}</style></script></svg>"#, r#"<svg><script>const s = "</script x='>'"; const y = "{v}";</script></svg>"#,
    r#"<svg><script>const s = "</script "; const y = "{v}"; <style>a</style></script></svg>"#, r#"<svg><style>.a { content: "</style "; } .b { content: "{v}"; }</style></svg>"#,
    r#"<svg><style>.a { content: "</style {v}"; } <script>alert(1)</script></style></svg>"#, r#"<math><script>const s = "</script "; const y = "{v}";</script></math>"#,
    r#"<math><script>const s = "</script x='>"; const y = "{v}"; <style>a{color:red}</style></script></math>"#, r#"<math><script>const s = "</script {v}"; <style>a</style></script></math>"#,
  ];
  for src in quoted_cases {
    let out = cordis_template::render_to_string(&compile(src), &secret, &ctx).unwrap();
    assert!(out.contains("{v}") || !src.contains("{v}"), "literal braces were lost for `{src}`: {out}");
    assert!(!out.contains("INJECTED_PAYLOAD"), "template interpolation leaked for `{src}`: {out}");
    assert_eq!(out.matches(r#"nonce="req-nonce-123""#).count(), 1, "unexpected extra CSP nonce for `{src}`: {out}");
  }

  // 3. Valid closing tag after a quoted/unclosed fragment still exits foreign_raw so subsequent
  // SVG/MathML content interpolates normally and subsequent <script> tags receive CSP nonces.
  let after_svg = cordis_template::render_to_string(&compile(r#"<svg><script>const s = "</script"; const y = "{v}";</script><text>{v}</text><script>ok()</script></svg>"#), &secret, &ctx).unwrap();
  assert!(after_svg.contains(r#"const y = "{v}";</script>"#), "inner script braces must stay literal: {after_svg}");
  assert!(after_svg.contains("<text>INJECTED_PAYLOAD</text>"), "interpolation after valid </script> failed: {after_svg}");
  assert_eq!(after_svg.matches(r#"nonce="req-nonce-123""#).count(), 2, "second <script> after valid </script> must receive nonce: {after_svg}");

  let after_math = cordis_template::render_to_string(&compile(r#"<math><script>const s = "</script "; const y = "{v}";</script><mtext>{v}</mtext></math>"#), &secret, &ctx).unwrap();
  assert!(after_math.contains(r#"const y = "{v}";</script>"#), "inner math script braces must stay literal: {after_math}");
  assert!(after_math.contains("<mtext>INJECTED_PAYLOAD</mtext>"), "interpolation after valid </script> in <math> failed: {after_math}");
}

#[test]
fn cdata_outside_foreign_namespaces_closes_as_bogus_comment_and_sanitizes_html() {
  let ctx = RenderContext::new().with_options(RenderOptions::new().with_nonce("req-nonce-123"));
  let empty = HashMap::new();

  // 1. mXSS CDATA payload in normal HTML closes at first `>` so subsequent <img> and <script> are sanitized and nonced.
  let mxss = r#"<![CDATA[><img src="javascript:alert(1)" onerror="alert(1)" style="background:url(https://evil.test/x)" id="document"><script>alert(1)</script>]]>"#;
  let mxss_out = cordis_template::render_to_string(&compile(mxss), &empty, &ctx).unwrap();
  assert!(!mxss_out.contains("javascript:alert(1)"), "javascript: URL bypassed sanitization: {mxss_out}");
  assert!(!mxss_out.contains("onerror="), "event handler bypassed sanitization: {mxss_out}");
  assert!(!mxss_out.contains("evil.test"), "CSS URL bypassed sanitization: {mxss_out}");
  assert!(!mxss_out.contains(r#"id="document""#), "DOM-clobbering id bypassed sanitization: {mxss_out}");
  assert!(mxss_out.contains(r#"<script nonce="req-nonce-123">alert(1)</script>"#), "CSP nonce bypassed after HTML CDATA bogus comment: {mxss_out}");

  // 2. Lowercase <![cdata[ in normal HTML also closes at first `>`.
  let lower_out = cordis_template::render_to_string(&compile("<![cdata[><script>alert(1)</script>]]>"), &empty, &ctx).unwrap();
  assert!(lower_out.contains(r#"<script nonce="req-nonce-123">alert(1)</script>"#), "lowercase cdata bypassed CSP nonce: {lower_out}");

  // 3. Valid CDATA inside foreign <svg> remains inert StaticHtml.
  let svg_cdata = "<svg><![CDATA[<script>not-html</script>]]></svg>";
  let svg_out = cordis_template::render_to_string(&compile(svg_cdata), &empty, &ctx).unwrap();
  assert_eq!(svg_out, svg_cdata);

  // 4. Unclosed CDATA errors inside foreign namespace, but falls through as bogus comment EOF in normal HTML.
  assert_parse_err("<svg><![CDATA[unclosed", "unclosed CDATA");
  assert_eq!(cordis_template::render_to_string(&compile("<![CDATA[unclosed"), &empty, &ctx).unwrap(), "<![CDATA[unclosed");

  // 5. Agreement with cordis_ssr::find_head_close and scan_markup_decl_in.
  assert_eq!(cordis_ssr::__internal::find_head_close("<head><![CDATA[></head>]]>"), Some(16));
  assert_eq!(cordis_ssr::__internal::scan_markup_decl_in("<![CDATA[></head>]]>", false), Some(10));
  assert_eq!(cordis_ssr::__internal::scan_markup_decl_in("<![CDATA[></head>]]>", true), Some(20));
  let head_out = cordis_template::render_to_string(&compile("<head><![CDATA[><script>alert(1)</script></head>]]>"), &empty, &ctx).unwrap();
  assert!(head_out.contains(r#"<script nonce="req-nonce-123">alert(1)</script>"#), "head CDATA diverged from find_head_close: {head_out}");
}

#[cfg(feature = "server")]
#[tokio::test]
async fn render_timeout_ms_zero_disables_mounted_route_timeout_while_default_preserves_5s() {
  use crate::get_req;
  use cordis_server::{Server, ServerConfig};
  use cordis_template::{TemplateConfig, TemplateService, mount_template_route, mount_template_stream_route};
  use futures_util::StreamExt as _;
  use std::time::Duration;

  struct ResumeTimeOnDrop;
  impl Drop for ResumeTimeOnDrop {
    fn drop(&mut self) {
      tokio::time::resume();
    }
  }

  let disabled_cfg: TemplateConfig = serde_json::from_str(r#"{"render_options":{"render_timeout_ms":0,"boundary_timeout_ms":0,"error_mode":"strict"}}"#).unwrap();
  assert_eq!(disabled_cfg.render_options.render_timeout, None);
  assert_eq!(TemplateService::with_config(disabled_cfg.clone()).render_timeout(), None);

  let default_cfg: TemplateConfig = serde_json::from_str(r#"{"render_options":{"boundary_timeout_ms":0,"error_mode":"strict"}}"#).unwrap();
  assert_eq!(default_cfg.render_options.render_timeout, Some(cordis_ssr::DEFAULT_RENDER_TIMEOUT));

  tokio::time::pause();
  let _resume = ResumeTimeOnDrop;

  // 1. With render_timeout_ms = 0, both buffered and streaming mounted routes survive past the old 5s fallback (10s virtual time).
  for stream in [false, true] {
    let ctx = cordis_core::Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    let svc = Arc::new(TemplateService::with_config(disabled_cfg.clone()));
    svc.register_template("slow.cordis", "<div><slot name=\"s\">FB</slot></div>").unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let (e_cb, r_cb) = (Arc::clone(&entered), Arc::clone(&release));
    svc.register_async_slot("s", move || {
      let (e, r) = (Arc::clone(&e_cb), Arc::clone(&r_cb));
      async move {
        e.notify_one();
        r.notified().await;
        Ok("<span>READY_AFTER_10S</span>".to_owned())
      }
    });
    let _tp = ctx.provide(Arc::clone(&svc)).unwrap();
    if stream {
      mount_template_stream_route(&ctx, "/slow", "slow.cordis", |_| HashMap::new()).unwrap();
    } else {
      mount_template_route(&ctx, "/slow", "slow.cordis", |_| HashMap::new()).unwrap();
    }
    let req_fut = async {
      let resp = server.inject(get_req("/slow")).await;
      let status = resp.status;
      let body = match resp.body {
        cordis_server::FinalizedBody::Bytes(b) => crate::decode_body_str(resp.headers.get("content-type"), b.to_vec()),
        cordis_server::FinalizedBody::NativeStream { mut stream, .. } => {
          let mut out = Vec::new();
          while let Some(chunk) = stream.next().await {
            out.extend_from_slice(&chunk.unwrap());
          }
          String::from_utf8(out).unwrap()
        }
        _ => panic!("unexpected FinalizedBody variant for stream={stream}"),
      };
      (status, body)
    };
    let ((status, body), ()) = tokio::join!(req_fut, async {
      entered.notified().await;
      tokio::time::advance(Duration::from_secs(10)).await;
      tokio::task::yield_now().await;
      release.notify_one();
    });
    assert_eq!(status, 200, "render_timeout_ms=0 must not time out at 5s (stream={stream})");
    assert!(body.contains("READY_AFTER_10S"), "expected resolved slot after 10s (stream={stream}): {body}");
    ctx.fiber().dispose().await.unwrap();
  }

  // 2. With render_timeout_ms set (or omitted -> DEFAULT_RENDER_TIMEOUT), timeout is enforced on mounted routes.
  let timed_cfg: TemplateConfig = serde_json::from_str(r#"{"render_options":{"render_timeout_ms":5000,"boundary_timeout_ms":0,"error_mode":"strict"}}"#).unwrap();
  assert_eq!(timed_cfg.render_options.render_timeout, Some(Duration::from_secs(5)));
  let ctx = cordis_core::Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
  let svc = Arc::new(TemplateService::with_config(timed_cfg));
  svc.register_template("slow.cordis", "<div><slot name=\"s\">FB</slot></div>").unwrap();
  let entered = Arc::new(tokio::sync::Notify::new());
  let e_cb = Arc::clone(&entered);
  svc.register_async_slot("s", move || {
    let e = Arc::clone(&e_cb);
    async move {
      e.notify_one();
      futures_util::future::pending::<Result<String, TemplateError>>().await
    }
  });
  let _tp = ctx.provide(Arc::clone(&svc)).unwrap();
  mount_template_route(&ctx, "/slow", "slow.cordis", |_| HashMap::new()).unwrap();
  let (resp, ()) = tokio::join!(server.inject(get_req("/slow")), async {
    entered.notified().await;
    tokio::time::advance(Duration::from_secs(6)).await;
  });
  assert_eq!(resp.status, 500, "configured render_timeout_ms must still enforce timeout");
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn slot_resolver_distinguishes_unregistered_none_from_provider_error() {
  use cordis_ssr::{ErrorMode, NoncePolicy, RenderOptions};
  use cordis_template::{SlotFuture, TemplateSlotResolver, TemplateSlotResolverService, render_stream, render_to_string_async};
  use futures_util::StreamExt as _;
  use std::sync::atomic::{AtomicUsize, Ordering};

  struct TestResolver;
  impl TemplateSlotResolver for TestResolver {
    fn has_providers(&self) -> bool {
      true
    }
    fn resolve_slot(&self, slot_name: &str, _props: &[u8]) -> SlotFuture {
      match slot_name {
        "ok" => Box::pin(async { Ok(Some("<b>OK</b>".to_owned())) }),
        "missing" => Box::pin(async { Ok(None) }),
        "boom" => Box::pin(async { Err(TemplateError::Render("wasm slot crashed".to_owned())) }),
        other => panic!("unexpected slot `{other}`"),
      }
    }
  }

  let resolver = TemplateSlotResolverService::new(Arc::new(TestResolver));
  let empty = HashMap::new();
  let tpl_missing_fb = compile(r#"<div><slot name="missing">DEFAULT_FB</slot></div>"#);
  let tpl_missing_empty = compile(r#"<div><slot name="missing" /></div>"#);
  let tpl_boom_fb = compile(r#"<div><slot name="boom">ERR_FB</slot></div>"#);
  let tpl_boom_empty = compile(r#"<div><slot name="boom" /></div>"#);

  let make_ctx = |mode: ErrorMode, errs: &Arc<AtomicUsize>, force_ssr: bool| {
    let ec = Arc::clone(errs);
    let mut opts = RenderOptions::new()
      .with_nonce_policy(NoncePolicy::Disabled)
      .with_error_mode(mode)
      .with_on_error(move |_| _ = ec.fetch_add(1, Ordering::SeqCst))
      .with_error_fallback(|_| "CUSTOM_ERR".to_owned());
    if force_ssr {
      opts = opts.with_on_all_ready(|| {});
    }
    RenderContext::new().with_options(opts).with_slot_resolver(resolver.clone())
  };

  for force_ssr in [false, true] {
    // 1. Unregistered slot Ok(None) renders fallback silently in Strict mode without calling on_error.
    let errs = Arc::new(AtomicUsize::new(0));
    let ctx = make_ctx(ErrorMode::Strict, &errs, force_ssr);
    assert_eq!(render_to_string_async(&tpl_missing_fb, &empty, &ctx).await.unwrap(), "<div>DEFAULT_FB</div>");
    assert_eq!(render_to_string_async(&tpl_missing_empty, &empty, &ctx).await.unwrap(), "<div></div>");
    assert_eq!(errs.load(Ordering::SeqCst), 0, "Ok(None) must not trigger on_error (force_ssr={force_ssr})");

    // 2. Provider failure Err(...) fails Strict mode and triggers on_error.
    let errs = Arc::new(AtomicUsize::new(0));
    let ctx = make_ctx(ErrorMode::Strict, &errs, force_ssr);
    let err = render_to_string_async(&tpl_boom_fb, &empty, &ctx).await.unwrap_err();
    assert!(err.to_string().contains("wasm slot crashed"), "unexpected strict error: {err:?}");
    assert_eq!(errs.load(Ordering::SeqCst), 1, "Err(...) must trigger on_error in Strict mode (force_ssr={force_ssr})");

    // 3. Provider failure Err(...) in Fallback mode triggers on_error and renders slot fallback or error_fallback.
    let errs = Arc::new(AtomicUsize::new(0));
    let ctx = make_ctx(ErrorMode::Fallback, &errs, force_ssr);
    assert_eq!(render_to_string_async(&tpl_boom_fb, &empty, &ctx).await.unwrap(), "<div>ERR_FB</div>");
    assert_eq!(render_to_string_async(&tpl_boom_empty, &empty, &ctx).await.unwrap(), "<div>CUSTOM_ERR</div>");
    assert_eq!(errs.load(Ordering::SeqCst), 2, "Err(...) must trigger on_error in Fallback mode (force_ssr={force_ssr})");
  }

  // 4. Streaming path preserves Ok(None) vs Err(...) distinction in Strict and Fallback modes.
  let errs = Arc::new(AtomicUsize::new(0));
  let strict_ctx = make_ctx(ErrorMode::Strict, &errs, false);
  let mut ok_stream = render_stream(&tpl_missing_fb, &empty, &strict_ctx).unwrap();
  let mut out = String::new();
  while let Some(chunk) = ok_stream.next().await {
    out.push_str(&chunk.unwrap());
  }
  assert!(out.contains("DEFAULT_FB"), "stream Ok(None) missing fallback: {out}");
  assert_eq!(errs.load(Ordering::SeqCst), 0);

  let errs = Arc::new(AtomicUsize::new(0));
  let strict_ctx = make_ctx(ErrorMode::Strict, &errs, false);
  let mut boom_stream = render_stream(&tpl_boom_fb, &empty, &strict_ctx).unwrap();
  let mut saw_err = None;
  while let Some(chunk) = boom_stream.next().await {
    if let Err(e) = chunk {
      saw_err = Some(e);
      break;
    }
  }
  assert!(saw_err.as_ref().is_some_and(|e| e.to_string().contains("wasm slot crashed")), "expected stream strict error, got {saw_err:?}");
  assert_eq!(errs.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "server")]
#[tokio::test]
async fn concurrent_slot_and_head_invoke_ready_lifecycle_hooks_once() {
  use crate::{inject_bytes, start_server_with_templates};
  use cordis_ssr::{RenderHead, RenderOptions, h};
  use cordis_template::{TemplateConfig, mount_template_route};
  use std::sync::atomic::{AtomicUsize, Ordering};

  let (shell_calls, all_calls) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (sh, al) = (Arc::clone(&shell_calls), Arc::clone(&all_calls));
  let cfg = TemplateConfig {
    render_options: RenderOptions::default().with_on_shell_ready(move || _ = sh.fetch_add(1, Ordering::SeqCst)).with_on_all_ready(move || _ = al.fetch_add(1, Ordering::SeqCst)),
    ..Default::default()
  };
  let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
  let barrier = Arc::new(tokio::sync::Barrier::new(2));
  let (b_slot, b_head) = (Arc::clone(&barrier), Arc::clone(&barrier));
  svc.register_async_slot("slot", move || {
    let b = Arc::clone(&b_slot);
    async move {
      b.wait().await;
      Ok("<main>ok</main>".into())
    }
  });
  let mut head = RenderHead::new();
  head.register_async_fn(move |_| {
    let b = Arc::clone(&b_head);
    async move {
      b.wait().await;
      vec![h("meta").attr("name", "lifecycle").attr("content", "once")]
    }
  });
  let _hp = ctx.provide_named("std:ssr", Arc::new(head)).unwrap();
  svc.register_template("lifecycle.cordis", r#"<!doctype html><html><head></head><body><slot name="slot">fb</slot></body></html>"#).unwrap();
  mount_template_route(&ctx, "/lifecycle", "lifecycle.cordis", |_| HashMap::new()).unwrap();

  let (st, _, body) = tokio::time::timeout(Duration::from_secs(5), inject_bytes(&server, "/lifecycle")).await.expect("concurrent slot and head must not deadlock");
  assert_eq!(st, 200);
  assert!(body.contains("<main>ok</main>") && body.contains(r#"<meta name="lifecycle" content="once">"#), "unexpected body: {body}");
  assert_eq!((shell_calls.load(Ordering::SeqCst), all_calls.load(Ordering::SeqCst)), (1, 1), "on_shell_ready and on_all_ready must fire exactly once");
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn wave1_template_foreign_breakout_close_tag_cancellation_and_deadline() {
  use cordis_ssr::{ErrorMode, RenderOptions};
  use std::sync::atomic::{AtomicUsize, Ordering};

  let empty = HashMap::new();
  let ctx = RenderContext::new().with_options(RenderOptions::new().with_nonce("req-nonce-w1"));

  // 1. 4722fa15: Foreign breakout tags inside <svg><style> must still sanitize event handlers AND pop foreign_ns for subsequent <script>.
  let breakout_xss = compile(r#"<svg><style><p onclick="alert(1)" data-ok="1"><script>ok()</script></style></svg>"#);
  let out = cordis_template::render_to_string(&breakout_xss, &empty, &ctx).unwrap();
  assert!(!out.contains("onclick"), "breakout <p> event handler must be stripped: {out}");
  assert!(out.contains(r#"data-ok="1""#), "safe attr on breakout <p> must be preserved: {out}");
  assert!(out.contains(r#"<script nonce="req-nonce-w1">ok()</script>"#), "script after breakout <p> must get CSP nonce: {out}");

  let font_breakout = compile(r#"<svg><style><font color="red" onmouseover="evil()"><script>ok()</script></style></svg>"#);
  let font_out = cordis_template::render_to_string(&font_breakout, &empty, &ctx).unwrap();
  assert!(!font_out.contains("onmouseover"), "breakout <font color> event handler must be stripped: {font_out}");
  assert!(font_out.contains(r#"<script nonce="req-nonce-w1">ok()</script>"#), "script after breakout <font color> must get CSP nonce: {font_out}");

  // 2. 80f845ee: Malformed close tag with unclosed quote followed by real close tag must not poison eof_no_gt.
  let malformed_close = compile(r#"<svg><style></svg a="unclosed</style></svg><script>after()</script>"#);
  let malformed_out = cordis_template::render_to_string(&malformed_close, &empty, &ctx).unwrap();
  assert!(malformed_out.contains(r#"<script nonce="req-nonce-w1">after()</script>"#), "real close tags after malformed unclosed-quote close tag must restore HTML mode: {malformed_out}");

  // 3. a1000946: Concurrent slot cancellation drops pending sibling under Strict error mode and emits fallback under Fallback mode.
  let tpl = compile(r#"<slot name="slow">fb-slow</slot><slot name="fail">fb-fail</slot>"#);
  let dropped = Arc::new(AtomicUsize::new(0));
  struct DropGuard(Arc<AtomicUsize>);
  impl Drop for DropGuard {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }
  let d_clone = Arc::clone(&dropped);
  let strict_ctx = RenderContext::new()
    .with_options(RenderOptions::default().with_error_mode(ErrorMode::Strict))
    .with_async_slot("fail", || async { Err(TemplateError::Render("boom".into())) })
    .with_async_slot("slow", move || {
      let g = DropGuard(Arc::clone(&d_clone));
      async move {
        let _keep = g;
        std::future::pending::<Result<String, TemplateError>>().await
      }
    });
  let err = render_to_string_async(&tpl, &empty, &strict_ctx).await.unwrap_err();
  assert!(err.to_string().contains("boom"), "expected strict error, got {err:?}");
  assert_eq!(dropped.load(Ordering::SeqCst), 1, "pending sibling slot must be dropped immediately on strict error");

  let fb_ctx = RenderContext::new()
    .with_options(RenderOptions::default().with_error_mode(ErrorMode::Fallback).with_render_timeout(Some(Duration::from_millis(25))))
    .with_async_slot("fail", || async { Err(TemplateError::Render("boom".into())) })
    .with_async_slot("slow", std::future::pending::<Result<String, TemplateError>>);
  let fb_out = render_to_string_async(&tpl, &empty, &fb_ctx).await.unwrap();
  assert_eq!(fb_out, "fb-slowfb-fail", "fallback mode must render both slot fallbacks on error/timeout");

  // 4. 83828b78: TemplateService shared render_timeout deadline across async slot + head phases.
  let dl_cfg = TemplateConfig { render_options: RenderOptions::default().with_error_mode(ErrorMode::Fallback).with_render_timeout(Some(Duration::from_millis(30))), ..Default::default() };
  let dl_ctx = cordis_core::Context::new();
  let svc = Arc::new(TemplateService::with_config(dl_cfg));
  svc.register_template("deadline.cordis", r#"<!doctype html><html><head></head><body><slot name="s">fb</slot></body></html>"#).unwrap();
  svc.register_async_slot("s", std::future::pending::<Result<String, TemplateError>>);
  let _tp = dl_ctx.provide(Arc::clone(&svc)).unwrap();
  let scoped = dl_ctx.get_service::<TemplateService>().unwrap();
  let started = std::time::Instant::now();
  let permit = scoped.acquire_render_permit().await.unwrap();
  let req = TemplateRequest { path: "deadline.cordis".into(), props: empty.clone() };
  let dl_out = TemplateService::render_scoped_with_permit_and_cancel_with_scope(&scoped, Some(&dl_ctx), req, permit, Arc::new(AtomicBool::new(false)), || ()).await.unwrap().html;
  assert!(dl_out.contains("fb"), "deadline timeout must produce fallback HTML: {dl_out}");
  assert!(started.elapsed() < Duration::from_secs(2), "shared render_timeout deadline must settle promptly");
  dl_ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "server")]
#[tokio::test]
async fn wave1_server_route_mid_flight_abort_signal_cancels_render() {
  use crate::{inject_bytes, start_server_with_templates};
  use cordis_ssr::{AbortController, RenderOptions};
  use cordis_template::{TemplateConfig, mount_template_route};

  let ac = AbortController::new();
  let entered = Arc::new(tokio::sync::Notify::new());
  let entered_slot = Arc::clone(&entered);
  let cfg = TemplateConfig { render_options: RenderOptions::default().with_abort_signal(ac.signal()), ..Default::default() };
  let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
  svc.register_async_slot("hang", move || {
    let n = Arc::clone(&entered_slot);
    async move {
      n.notify_one();
      std::future::pending::<Result<String, TemplateError>>().await
    }
  });
  svc.register_template("abort.cordis", r#"<!doctype html><html><head></head><body><slot name="hang">fb</slot></body></html>"#).unwrap();
  mount_template_route(&ctx, "/abort-mid", "abort.cordis", |_| HashMap::new()).unwrap();

  let req_fut = inject_bytes(&server, "/abort-mid");
  let trigger_fut = async {
    entered.notified().await;
    ac.abort();
  };
  let ((st, _, _), ()) = tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(req_fut, trigger_fut) }).await.expect("mid-flight AbortSignal must cancel mounted template route promptly");
  assert_ne!(st, 200, "aborted mounted route must not return 200 OK");
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn template_watcher_watch_async_helpers_work_on_tokio_and_sync_errors() {
  use crate::TempDir;
  use cordis_fs::{Fs, LocalFs};
  use cordis_template::{TemplateCache, TemplateWatchOptions, TemplateWatcher};
  use std::sync::{Arc, RwLock};

  let dir = TempDir::new("tpl-watch-async");
  let fs = Fs::new();
  let _mount = fs.mount("file://", Arc::new(LocalFs::new())).unwrap();
  let watch_url = url::Url::from_directory_path(dir.path()).unwrap();
  let cache = Arc::new(RwLock::new(TemplateCache::new()));

  // Sync TemplateWatcher::watch on a Tokio runtime thread must return an explicit error instead of panicking.
  let sync_err = TemplateWatcher::watch(&fs, watch_url.clone(), Arc::clone(&cache), Some(10), None).err().expect("sync watch must error on Tokio runtime thread");
  assert!(sync_err.to_string().contains("watch_async") || sync_err.to_string().contains("Tokio") || sync_err.to_string().contains("runtime"), "unexpected sync error: {sync_err}");

  // watch_async, watch_async_with_root, and watch_async_with_options must succeed on a Tokio runtime thread.
  let w1 = TemplateWatcher::watch_async(&fs, watch_url.clone(), Arc::clone(&cache), Some(10), None).await.expect("watch_async");
  drop(w1);

  let w2 = TemplateWatcher::watch_async_with_root(&fs, watch_url.clone(), Some(dir.path().to_path_buf()), Arc::clone(&cache), Some(10), None).await.expect("watch_async_with_root");
  drop(w2);

  let w3 =
    TemplateWatcher::watch_async_with_options(&fs, watch_url, Arc::clone(&cache), TemplateWatchOptions { root_dir: Some(dir.path().to_path_buf()), debounce_ms: Some(10), ..Default::default() }, None)
      .await
      .expect("watch_async_with_options");
  drop(w3);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn resolved_cache_concurrent_multi_shard_lookups_and_invalidations() {
  let svc = Arc::new(TemplateService::with_config(TemplateConfig { max_artifacts: 512, ..Default::default() }));
  svc.register_template("shared/badge.cordis", "<em>{props.label}</em>").unwrap();

  // Select 8 templates guaranteed to map to distinct ResolvedCache shards (4 read-only, 4 churned).
  let mut chosen: Vec<(usize, String)> = Vec::with_capacity(8);
  let mut seen_shards = HashSet::new();
  let mut idx = 0usize;
  while chosen.len() < 8 {
    let path = format!("shards/page_{idx}.cordis");
    idx += 1;
    let shard = fnv_shard(&path);
    if seen_shards.insert(shard) {
      let src = format!("---\nimport Badge from '../shared/badge.cordis';\n---\n<section data-s=\"{shard}\"><Badge label=\"v0\" /></section>");
      svc.register_template(&path, &src).unwrap();
      chosen.push((shard, path));
    }
  }

  let stable_paths: Vec<(usize, String)> = chosen[..4].to_vec();
  let churn_paths: Vec<(usize, String)> = chosen[4..].to_vec();

  // Prime stable shards so their Arc<ComponentLibrary> pointers are cached.
  let baseline_ptrs: Vec<_> = stable_paths.iter().map(|(_, p)| svc.render_context_for(p).unwrap().components).collect();

  let barrier = Arc::new(std::sync::Barrier::new(8));
  let mut handles = Vec::with_capacity(8);

  // 4 reader threads pounding distinct stable shards concurrently with invalidations on other shards.
  for (slot, (shard, path)) in stable_paths.into_iter().enumerate() {
    let (svc, bar, base_ptr) = (Arc::clone(&svc), Arc::clone(&barrier), Arc::clone(&baseline_ptrs[slot]));
    let expected = format!("<section data-s=\"{shard}\"><em>v0</em></section>");
    handles.push(std::thread::spawn(move || {
      bar.wait();
      for _ in 0..400 {
        let ctx = svc.render_context_for(&path).unwrap();
        assert!(Arc::ptr_eq(&ctx.components, &base_ptr), "unrelated shard invalidation must not evict shard {shard}");
        assert_eq!(svc.render(&path, &HashMap::new()).unwrap().html, expected);
      }
    }));
  }

  // 4 writer+reader threads concurrently invalidating and re-resolving their own distinct shards.
  for (shard, path) in churn_paths.clone() {
    let (svc, bar) = (Arc::clone(&svc), Arc::clone(&barrier));
    handles.push(std::thread::spawn(move || {
      bar.wait();
      for rev in 1..=60 {
        let src = format!("---\nimport Badge from '../shared/badge.cordis';\n---\n<section data-s=\"{shard}\"><Badge label=\"v{rev}\" /></section>");
        svc.register_template(&path, &src).unwrap();
        let html = svc.render(&path, &HashMap::new()).unwrap().html;
        assert_eq!(html, format!("<section data-s=\"{shard}\"><em>v{rev}</em></section>"));
      }
    }));
  }

  for h in handles {
    h.join().expect("shard worker thread panicked");
  }

  for (shard, path) in churn_paths {
    assert_eq!(svc.render(&path, &HashMap::new()).unwrap().html, format!("<section data-s=\"{shard}\"><em>v60</em></section>"));
  }
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn mounted_inline_small_loop_and_sync_fallback_parity() {
  use cordis_core::Context;
  use cordis_server::{BodyLimit, FinalizedBody, Headers, Request, Server, ServerConfig};
  use cordis_ssr::{AbortController, RenderOptions};
  use cordis_template::{TemplateConfig, VmLimits, mount_template_route};
  use std::task::{Context as TaskContext, Poll, Waker};
  use std::time::Duration;

  let cfg = TemplateConfig {
    render_options: RenderOptions::default().with_render_timeout(Some(Duration::from_millis(20))),
    limits: VmLimits { max_fuel: 2_000_000, max_depth: 64, max_loop_iterations: 200_000, max_allocations: 8 * 1024 * 1024 },
    ..Default::default()
  };
  let ctx = Context::new();
  let svc = Arc::new(TemplateService::with_config(cfg));
  svc.register_template("small_loop.cordis", "<ul>{#each items as x}<li>{x}</li>{/each}</ul>").unwrap();
  svc.register_template("alloc_loop.cordis", "<div>{#each items as x}<p>{x}</p>{/each}</div>").unwrap();
  svc.register_template("slow_loop.cordis", "{#each outer as a}{#each inner as b}<i>{a}:{b}</i>{/each}{/each}").unwrap();

  let small_items = props([("items", TemplateValue::List(vec!["<b>a</b>".into(), "b&c".into(), "c".into()]))]);
  let fuel_items = props([("items", TemplateValue::List((0..500).map(TemplateValue::Int).collect()))]);
  let big_chunk = "x".repeat(12 * 1024);
  let alloc_items = props([("items", TemplateValue::List(vec![big_chunk.clone().into(), big_chunk.clone().into(), big_chunk.clone().into(), big_chunk.into()]))]);
  let slow_items = props([("outer", TemplateValue::List((0..400).map(TemplateValue::Int).collect())), ("inner", TemplateValue::List((0..400).map(TemplateValue::Int).collect()))]);

  // Warm resolved cache so inline path is eligible.
  assert_eq!(svc.render("small_loop.cordis", &small_items).unwrap().html, "<ul><li>&lt;b&gt;a&lt;/b&gt;</li><li>b&amp;c</li><li>c</li></ul>");
  let _ = svc.render("alloc_loop.cordis", &props([("items", TemplateValue::List(vec![]))])).unwrap();
  let _ = svc.render("slow_loop.cordis", &props([("outer", TemplateValue::List(vec![])), ("inner", TemplateValue::List(vec![]))])).unwrap();

  let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
  ctx.provide(Arc::clone(&svc)).unwrap();
  mount_template_route(&ctx, "/small-loop", "small_loop.cordis", move |_| small_items.clone()).unwrap();
  mount_template_route(&ctx, "/fuel-loop", "small_loop.cordis", move |_| fuel_items.clone()).unwrap();
  mount_template_route(&ctx, "/alloc-loop", "alloc_loop.cordis", move |_| alloc_items.clone()).unwrap();
  mount_template_route(&ctx, "/slow-loop", "slow_loop.cordis", move |_| slow_items.clone()).unwrap();

  let get = |p: &str| Request::new("GET", p, Headers::new(), None, BodyLimit::default());
  let mut tcx = TaskContext::from_waker(Waker::noop());

  // 1. Small loop renders synchronously inline (Poll::Ready on first poll) with HTML escaping & unique CSP nonces.
  let mut f1 = Box::pin(server.inject(get("/small-loop")));
  let Poll::Ready(r1) = f1.as_mut().poll(&mut tcx) else { panic!("expected small loop to render inline") };
  let FinalizedBody::Bytes(b1) = r1.body else { panic!("expected bytes") };
  assert_eq!((r1.status, std::str::from_utf8(&b1).unwrap()), (200, "<ul><li>&lt;b&gt;a&lt;/b&gt;</li><li>b&amp;c</li><li>c</li></ul>"));
  let csp1 = r1.headers.get("content-security-policy").unwrap().to_owned();
  assert!(csp1.contains("'nonce-"));
  assert_eq!(r1.headers.get("x-content-type-options"), Some("nosniff"));
  assert_eq!(r1.headers.get("cache-control"), Some("no-store"));

  let mut f2 = Box::pin(server.inject(get("/small-loop")));
  let Poll::Ready(r2) = f2.as_mut().poll(&mut tcx) else { panic!("expected second small loop inline") };
  assert_ne!(csp1, r2.headers.get("content-security-policy").unwrap());

  // 2. Fuel-exhausted loop (>1024 fuel) falls back transparently to blocking render_buffered.
  let r_fuel = server.inject(get("/fuel-loop")).await;
  let FinalizedBody::Bytes(b_fuel) = r_fuel.body else { panic!("expected bytes") };
  let fuel_html = std::str::from_utf8(&b_fuel).unwrap();
  assert_eq!(r_fuel.status, 200);
  assert!(fuel_html.starts_with("<ul><li>0</li>") && fuel_html.ends_with("<li>499</li></ul>"));

  // 3. Allocation-exhausted loop (>32 KiB) falls back transparently to blocking render_buffered.
  let r_alloc = server.inject(get("/alloc-loop")).await;
  let FinalizedBody::Bytes(b_alloc) = r_alloc.body else { panic!("expected bytes") };
  assert_eq!(r_alloc.status, 200);
  assert!(b_alloc.len() > 48 * 1024);

  // 4. Slow loop hits render_timeout and cancels VM execution cleanly.
  assert_eq!(server.inject(get("/slow-loop")).await.status, 500);
  ctx.fiber().dispose().await.unwrap();

  // 5. Caller AbortController abort cancels sync fallback cleanly.
  let ac = AbortController::new();
  ac.abort();
  let abort_cfg = TemplateConfig { render_options: RenderOptions::default().with_abort_signal(ac.signal()), ..Default::default() };
  let ctx2 = Context::new();
  let svc2 = Arc::new(TemplateService::with_config(abort_cfg));
  svc2.register_template("ok.cordis", "<p>hi</p>").unwrap();
  let server2 = Server::new_in_memory(&ctx2, ServerConfig::default()).unwrap();
  ctx2.provide(svc2).unwrap();
  mount_template_route(&ctx2, "/aborted", "ok.cordis", |_| HashMap::new()).unwrap();
  assert_eq!(server2.inject(get("/aborted")).await.status, 500);
  ctx2.fiber().dispose().await.unwrap();
}

#[cfg(feature = "server")]
#[tokio::test]
async fn csp_nonce_enforcement_blocks_ssr_bypass_in_buffered_async_slots_and_mounted_routes() {
  use crate::{extract_csp_nonce, inject_bytes, start_server_with_templates};
  use cordis_ssr::{ErrorMode, NoncePolicy, RenderOptions};
  use cordis_template::{RenderContext, TemplateConfig, mount_template_route, render_stream, render_to_string_async};
  use futures_util::StreamExt;

  let tpl = compile(r#"<div><script>tpl()</script><style>.t{color:blue}</style><slot name="dyn"><script>fb()</script></slot></div>"#);
  let empty = HashMap::new();

  // 1. NoncePolicy::PerRequest with configured nonce injects exact nonce into template scripts/styles without duplicates;
  //    raw async slot HTML is passed through cordis-ssr verbatim (never noncing untrusted raw HTML).
  let nonce = "slot-nonce-abc123";
  let ctx_with_nonce = RenderContext::new()
    .with_options(RenderOptions::new().with_nonce_policy(NoncePolicy::PerRequest).with_nonce(nonce))
    .with_async_slot("dyn", || async { Ok("<p>slot-ok</p><script>raw()</script>".to_owned()) });
  let html = render_to_string_async(&tpl, &empty, &ctx_with_nonce).await.unwrap();
  assert!(html.contains(&format!(r#"<script nonce="{nonce}">tpl()</script>"#)), "template script missing nonce: {html}");
  assert!(html.contains(&format!(r#"<style nonce="{nonce}">.t{{color:blue}}</style>"#)), "template style missing nonce: {html}");
  assert!(html.contains("<p>slot-ok</p><script>raw()</script>"), "raw slot HTML should match cordis-ssr raw semantics: {html}");
  assert!(!html.contains(&format!(r#"nonce="{nonce}" nonce="{nonce}""#)), "duplicate nonce injected: {html}");

  // 2. Fallback HTML also receives exact nonce under ErrorMode::Fallback without duplicates.
  let ctx_fb = RenderContext::new()
    .with_options(RenderOptions::new().with_nonce_policy(NoncePolicy::PerRequest).with_nonce(nonce).with_error_mode(ErrorMode::Fallback))
    .with_async_slot("dyn", || async { Err(TemplateError::Render("boom".into())) });
  let fb_html = render_to_string_async(&tpl, &empty, &ctx_fb).await.unwrap();
  assert!(fb_html.contains(&format!(r#"<script nonce="{nonce}">fb()</script>"#)), "fallback script missing nonce: {fb_html}");
  assert!(!fb_html.contains(&format!(r#"nonce="{nonce}" nonce="{nonce}""#)), "duplicate nonce in fallback: {fb_html}");

  // 3. NoncePolicy::PerRequest with no nonce fails closed in both buffered async and streaming SSR.
  let ctx_missing = RenderContext::new().with_options(RenderOptions::new().with_nonce_policy(NoncePolicy::PerRequest)).with_async_slot("dyn", || async { Ok("<p>ok</p>".to_owned()) });
  let buf_err = render_to_string_async(&tpl, &empty, &ctx_missing).await.unwrap_err();
  let stream_res = render_stream(&tpl, &empty, &ctx_missing);
  let stream_err = match stream_res {
    Err(e) => Some(e),
    Ok(mut s) => {
      let mut err = None;
      while let Some(item) = s.next().await {
        if let Err(e) = item {
          err = Some(e);
          break;
        }
      }
      err
    }
  };
  assert!(buf_err.to_string().contains("nonce"), "buffered async must fail closed without nonce: {buf_err}");
  assert!(stream_err.expect("streaming must fail closed without nonce").to_string().contains("nonce"));

  // 4. Invalid explicit nonce is rejected even on a scriptless template because can_bypass_ssr is false.
  let plain_tpl = compile(r#"<div><slot name="dyn"></slot></div>"#);
  let ctx_bad_nonce =
    RenderContext::new().with_options(RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_nonce("bad nonce!")).with_async_slot("dyn", || async { Ok("<p>ok</p>".to_owned()) });
  let bad_err = render_to_string_async(&plain_tpl, &empty, &ctx_bad_nonce).await.unwrap_err();
  assert!(bad_err.to_string().contains("nonce"), "invalid nonce must fail closed: {bad_err}");

  // 5. NoncePolicy::Disabled with nonce: None preserves fast path without injecting nonces.
  let ctx_disabled = RenderContext::new().with_options(RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled)).with_async_slot("dyn", || async { Ok("<p>plain</p>".to_owned()) });
  let plain = render_to_string_async(&tpl, &empty, &ctx_disabled).await.unwrap();
  assert_eq!(plain, r#"<div><script>tpl()</script><style>.t{color:blue}</style><p>plain</p></div>"#);

  // 6. Mounted route with async slot under default PerRequest CSP header nonces template <script> and <style>.
  let (ctx, server, svc) = start_server_with_templates(Some(TemplateConfig::default())).await;
  svc.register_async_slot("widget", || async { Ok("<section>w</section>".to_owned()) });
  svc.register_template("csp_slot.cordis", r#"<!doctype html><html><head><style>.w{display:block}</style></head><body><script>w()</script><slot name="widget">fb</slot></body></html>"#).unwrap();
  mount_template_route(&ctx, "/csp-slot", "csp_slot.cordis", |_| HashMap::new()).unwrap();
  let (st, hdrs, body) = inject_bytes(&server, "/csp-slot").await;
  assert_eq!(st, 200);
  let header_nonce = extract_csp_nonce(hdrs.get("content-security-policy").expect("CSP nonce header must be emitted"));
  assert!(body.contains(&format!(r#"<script nonce="{header_nonce}">w()</script>"#)), "mounted script missing CSP nonce: {body}");
  assert!(body.contains(&format!(r#"<style nonce="{header_nonce}">.w{{display:block}}</style>"#)), "mounted style missing CSP nonce: {body}");
  assert!(body.contains("<section>w</section>"), "async slot content missing: {body}");
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "server")]
#[tokio::test]
async fn mounted_route_inline_ssr_bootstrap_links_abort_and_cached_hook_lifecycle() {
  use crate::{extract_csp_nonce, inject_bytes, start_server_with_templates};
  use cordis_server::{BodyLimit, FinalizedBody, Headers, Request};
  use cordis_ssr::{AbortController, RenderHead, RenderOptions, h};
  use cordis_template::{SERVICE_TEMPLATE_SLOT_RESOLVER, SlotFuture, TemplateConfig, TemplateSlotResolver, TemplateSlotResolverService, mount_template_route, mount_template_stream_route};
  use futures_util::StreamExt;

  // 1. Inline SSR on warm cache with bootstrap scripts and Link preload headers.
  let boot_cfg =
    TemplateConfig { render_options: RenderOptions::default().with_bootstrap_scripts(["/app.js"]).with_bootstrap_modules(["/mod.mjs"]).with_emit_link_headers(true), ..Default::default() };
  let (ctx, server, svc) = start_server_with_templates(Some(boot_cfg)).await;
  svc.register_template("boot.cordis", "<!doctype html><html><head></head><body><p>{msg}</p></body></html>").unwrap();
  let _ = svc.render("boot.cordis", &HashMap::from([("msg".into(), TemplateValue::String("warm".into()))])).unwrap();
  mount_template_route(&ctx, "/boot", "boot.cordis", |_| HashMap::from([("msg".into(), TemplateValue::String("ok".into()))])).unwrap();
  let (st, hdrs, body) = inject_bytes(&server, "/boot").await;
  assert_eq!(st, 200);
  let nonce = extract_csp_nonce(hdrs.get("content-security-policy").expect("CSP nonce header"));
  assert!(body.contains(r#"src="/app.js""#) && body.contains(&format!(r#"nonce="{nonce}""#)), "bootstrap script missing: {body}");
  assert!(body.contains(r#"src="/mod.mjs""#), "bootstrap module missing: {body}");
  let links = hdrs.get_all("link");
  assert!(links.iter().any(|l| l.contains("/app.js")), "expected Link preload header for /app.js: {links:?}");
  ctx.fiber().dispose().await.unwrap();

  // 2. Pre-aborted and mid-stream AbortSignal cancellation on streaming route without spawned bridge tasks.
  let ac_pre = AbortController::new();
  ac_pre.abort();
  let (ctx_pre, server_pre, svc_pre) = start_server_with_templates(Some(TemplateConfig { render_options: RenderOptions::default().with_abort_signal(ac_pre.signal()), ..Default::default() })).await;
  svc_pre.register_template("s.cordis", "<p>hi</p>").unwrap();
  mount_template_stream_route(&ctx_pre, "/pre-abort", "s.cordis", |_| HashMap::new()).unwrap();
  let pre_resp = server_pre.inject(Request::new("GET", "/pre-abort", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(pre_resp.status, 500, "pre-aborted streaming route must return 500");
  ctx_pre.fiber().dispose().await.unwrap();

  let ac_mid = AbortController::new();
  let entered = Arc::new(tokio::sync::Notify::new());
  let entered_slot = Arc::clone(&entered);
  let (ctx_mid, server_mid, svc_mid) = start_server_with_templates(Some(TemplateConfig { render_options: RenderOptions::default().with_abort_signal(ac_mid.signal()), ..Default::default() })).await;
  svc_mid.register_async_slot("slow", move || {
    let n = Arc::clone(&entered_slot);
    async move {
      n.notify_one();
      std::future::pending::<Result<String, TemplateError>>().await
    }
  });
  svc_mid.register_template("mid.cordis", r#"<!doctype html><html><head></head><body><slot name="slow">fb</slot></body></html>"#).unwrap();
  mount_template_stream_route(&ctx_mid, "/mid-stream", "mid.cordis", |_| HashMap::new()).unwrap();
  let resp = server_mid.inject(Request::new("GET", "/mid-stream", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(resp.status, 200);
  let FinalizedBody::NativeStream { mut stream, .. } = resp.body else { panic!("expected native stream") };
  let drain = async {
    let mut saw_err = false;
    while let Some(item) = stream.next().await {
      if item.is_err() {
        saw_err = true;
        break;
      }
    }
    saw_err
  };
  let trigger = async {
    entered.notified().await;
    ac_mid.abort();
  };
  let (saw_err, ()) = tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(drain, trigger) }).await.expect("mid-stream AbortSignal must cancel stream promptly");
  assert!(saw_err, "mid-stream abort must yield a stream error");
  ctx_mid.fiber().dispose().await.unwrap();

  // 3. Cached mounted hooks refresh on late registration, disposal, and preserve context-over-bound precedence.
  struct TagResolver(&'static str);
  impl TemplateSlotResolver for TagResolver {
    fn has_providers(&self) -> bool {
      true
    }
    fn resolve_slot(&self, slot_name: &str, _props: &[u8]) -> SlotFuture {
      let tag = self.0;
      let hit = slot_name == "box";
      Box::pin(async move { Ok(hit.then(|| format!("<span>{tag}</span>"))) })
    }
  }
  let (ctx_h, server_h, svc_h) = start_server_with_templates(None).await;
  svc_h.register_template("hooks.cordis", r#"<!doctype html><html><head><title>H</title></head><body><slot name="box">fb</slot></body></html>"#).unwrap();
  mount_template_route(&ctx_h, "/hooks", "hooks.cordis", |_| HashMap::new()).unwrap();

  // Bound resolver takes effect when no context resolver is registered.
  svc_h.set_slot_resolver(Some(TemplateSlotResolverService::new(Arc::new(TagResolver("BOUND")))));
  let (_, _, b_bound) = inject_bytes(&server_h, "/hooks").await;
  assert!(b_bound.contains("<span>BOUND</span>"), "bound resolver expected: {b_bound}");

  // Late context registration overrides bound resolver and activates RenderHead.
  let mut head = RenderHead::new();
  head.register_fn(|_| vec![h("meta").attr("name", "cached").attr("content", "1")]);
  let hp = ctx_h.provide_named("std:ssr", Arc::new(head)).unwrap();
  let rp = ctx_h.provide_named(SERVICE_TEMPLATE_SLOT_RESOLVER, Arc::new(TemplateSlotResolverService::new(Arc::new(TagResolver("CTX"))))).unwrap();
  let (_, _, b_ctx) = inject_bytes(&server_h, "/hooks").await;
  assert!(b_ctx.contains(r#"<meta name="cached" content="1"></head>"#) && b_ctx.contains("<span>CTX</span>"), "context hooks expected: {b_ctx}");

  // Disposing context services refreshes the ArcSwap cache back to bound resolver / no head.
  hp.dispose().await.unwrap();
  rp.dispose().await.unwrap();
  let (_, _, b_after) = inject_bytes(&server_h, "/hooks").await;
  assert!(!b_after.contains(r#"name="cached""#) && b_after.contains("<span>BOUND</span>"), "disposed context hooks must refresh cache: {b_after}");
  ctx_h.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn unified_template_ssr_headers_parity_and_sanitization_across_all_four_paths() {
  use crate::{extract_csp_nonce, inject_bytes, inject_stream, start_server_with_templates};
  use cordis_ssr::{NoncePolicy, h};
  use cordis_template::{TemplateConfig, VmLimits, mount_template_route, mount_template_stream_route};

  // 1. Parity across all 4 paths: inline fast path, sync-buffered (exceeds inline fuel), async-buffered (RenderHead), and streaming.
  let cfg = TemplateConfig {
    limits: VmLimits { max_fuel: 200_000, ..VmLimits::default() },
    render_options: RenderOptions::default().with_emit_link_headers(true).with_bootstrap_scripts(["/app.js"]).with_bootstrap_modules(["/mod.mjs"]),
    ..Default::default()
  };
  let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
  svc.register_template("inline.cordis", "<!doctype html><html><head></head><body><script>inline()</script><p>ok</p></body></html>").unwrap();
  svc.register_template("sync_buf.cordis", "<!doctype html><html><head></head><body><script>sync()</script>{#each items as x}<span>{x}</span>{/each}</body></html>").unwrap();
  // Warm cache so inline.cordis takes the inline fast path, while sync_buf.cordis exceeds the 1024 inline fuel cap and runs sync-buffered.
  let _ = svc.render("inline.cordis", &HashMap::new()).unwrap();
  let big_items = props([("items", TemplateValue::List((0..300).map(TemplateValue::Int).collect()))]);
  let _ = svc.render("sync_buf.cordis", &big_items).unwrap();

  mount_template_route(&ctx, "/p-inline", "inline.cordis", |_| HashMap::new()).unwrap();
  mount_template_route(&ctx, "/p-sync", "sync_buf.cordis", move |_| big_items.clone()).unwrap();
  mount_template_stream_route(&ctx, "/p-stream", "inline.cordis", |_| HashMap::new()).unwrap();

  let assert_parity = |label: &str, status: u16, hdrs: &cordis_server::Headers, body: &str| {
    assert_eq!(status, 200, "{label} status");
    assert_eq!(hdrs.get("content-type"), Some("text/html; charset=utf-8"), "{label} content-type");
    assert_eq!(hdrs.get("x-content-type-options"), Some("nosniff"), "{label} x-content-type-options");
    assert_eq!(hdrs.get("cache-control"), Some("no-store"), "{label} cache-control");
    let csp = hdrs.get("content-security-policy").expect("CSP header");
    let nonce = extract_csp_nonce(csp);
    assert_eq!(csp, format!("script-src 'nonce-{nonce}' 'strict-dynamic'; style-src 'nonce-{nonce}' 'self'; object-src 'none'; base-uri 'none'"), "{label} canonical CSP");
    assert!(body.contains(&format!(r#"<script nonce="{nonce}" src="/app.js" async></script>"#)), "{label} nonce script in body");
    let links: Vec<&str> = hdrs.get_all("link").into_iter().collect();
    assert_eq!(links, vec!["</app.js>; rel=preload; as=script", "</mod.mjs>; rel=modulepreload"], "{label} link headers");
  };

  let (st_i, h_i, b_i) = inject_bytes(&server, "/p-inline").await;
  assert_parity("inline", st_i, &h_i, &b_i);
  let (st_b, h_b, b_b) = inject_bytes(&server, "/p-sync").await;
  assert_parity("sync-buffered", st_b, &h_b, &b_b);
  let resp_s = server.inject(crate::get_req("/p-stream")).await;
  let b_s = crate::drain_finalized_body(resp_s.body, "/p-stream").await;
  assert_eq!(resp_s.status, 200, "streaming status");
  assert_eq!(resp_s.headers.get("content-type"), Some("text/html; charset=utf-8"));
  assert_eq!(resp_s.headers.get("x-content-type-options"), Some("nosniff"));
  assert_eq!(resp_s.headers.get("cache-control"), Some("no-store"));
  let csp_s = resp_s.headers.get("content-security-policy").expect("CSP header");
  let nonce_s = extract_csp_nonce(csp_s);
  assert_eq!(csp_s, format!("script-src 'nonce-{nonce_s}' 'strict-dynamic'; style-src 'nonce-{nonce_s}' 'self'; object-src 'none'; base-uri 'none'"));
  assert!(b_s.contains(&format!(r#"<script nonce="{nonce_s}" src="/app.js" async></script>"#)));
  let eh_links_s: Vec<&str> = resp_s.early_hints.iter().flat_map(|h| h.get_all("link")).collect();
  assert_eq!(eh_links_s, vec!["</app.js>; rel=preload; as=script", "</mod.mjs>; rel=modulepreload"], "streaming 103 Early Hints link headers");
  assert!(resp_s.headers.get_all("link").is_empty(), "streaming must not duplicate Link headers in final response");

  // Activate RenderHead to exercise the async-buffered path (res.set_html_with_options).
  let mut head = RenderHead::new();
  head.register_fn(|_| vec![h("meta").attr("name", "async-path").attr("content", "1")]);
  let _hp = ctx.provide_named("std:ssr", Arc::new(head)).unwrap();
  let (st_a, h_a, b_a) = inject_bytes(&server, "/p-inline").await;
  assert_parity("async-buffered", st_a, &h_a, &b_a);
  assert!(b_a.contains(r#"<meta name="async-path" content="1">"#));
  ctx.fiber().dispose().await.unwrap();

  // 2. Pre-existing middleware headers and status preservation + CR/LF header injection sanitization.
  let (mctx, mserver, msvc) = start_server_with_templates(None).await;
  msvc.register_template("m.cordis", "<p>mw</p>").unwrap();
  let _ = msvc.render("m.cordis", &HashMap::new()).unwrap();
  mserver
    .wrap(&mctx, |_, res, next| async move {
      res.status(201).set_header("content-security-policy", "default-src 'self'").set_header("cache-control", "private, max-age=10").set_header("x-custom", "ok\r\nX-Injected: bad");
      next.run().await
    })
    .unwrap();
  mount_template_route(&mctx, "/mw-buf", "m.cordis", |_| HashMap::new()).unwrap();
  mount_template_stream_route(&mctx, "/mw-stream", "m.cordis", |_| HashMap::new()).unwrap();
  for (path, is_stream) in [("/mw-buf", false), ("/mw-stream", true)] {
    let (st, hdrs, body) = if is_stream { inject_stream(&mserver, path).await } else { inject_bytes(&mserver, path).await };
    assert_eq!((st, body.as_str()), (201, "<p>mw</p>"), "{path}");
    assert_eq!(hdrs.get("content-security-policy"), Some("default-src 'self'"), "{path} preserve CSP");
    assert_eq!(hdrs.get("cache-control"), Some("private, max-age=10"), "{path} preserve cache-control");
    assert_eq!(hdrs.get("x-content-type-options"), Some("nosniff"), "{path} nosniff");
    assert_eq!(hdrs.get("x-injected"), None, "{path} must not inject header via CR/LF");
    assert!(hdrs.get("x-custom").is_some_and(|v| !v.contains('\r') && !v.contains('\n')), "{path} sanitized x-custom");
  }
  // Direct Response::set_html_with_nonce_and_links sanitizes CR/LF in link headers and rejects invalid nonces cleanly.
  let direct = cordis_server::Response::new();
  direct.set_html_with_nonce_and_links("<p>direct</p>", Some("bad\r\nnonce"), NoncePolicy::PerRequest, &["</ok.js>; rel=preload\r\nX-Smuggled: 1".to_owned()]);
  let data = direct.finalize();
  assert_eq!(data.headers.get("content-security-policy"), Some("script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none'"));
  assert_eq!(data.headers.get("x-smuggled"), None);
  assert!(data.headers.get("link").is_some_and(|v| !v.contains('\r') && !v.contains('\n')));
  mctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn clean_chunk_ssr_bypass_under_per_request_nonce_policy() {
  use cordis_ssr::{NoncePolicy, is_valid_csp_nonce};
  use cordis_template::render_to_string;

  // 1. Default PerRequest policy: clean template bypasses SSR while returning a valid nonce;
  //    non-clean {@html} script/style reuses the exact same nonce (generator called once per render).
  let gen_calls = Arc::new(AtomicUsize::new(0));
  let gen_calls_cb = Arc::clone(&gen_calls);
  let cfg = TemplateConfig {
    render_options: RenderOptions::default().with_nonce_generator(move || {
      let n = gen_calls_cb.fetch_add(1, Ordering::Relaxed) + 1;
      Ok(format!("nonce-req-{n}"))
    }),
    ..Default::default()
  };
  let svc = TemplateService::with_config(cfg);
  svc.register_template("clean.cordis", "<section><h1>{title}</h1><p>{count}</p></section>").unwrap();
  svc.register_template("script.cordis", "<div><script>ok()</script><style>a{color:red}</style>{@html extra}</div>").unwrap();

  let clean_resp = svc.render("clean.cordis", &props([("title", "Hi".into()), ("count", TemplateValue::Int(42))])).unwrap();
  assert_eq!(clean_resp.html, "<section><h1>Hi</h1><p>42</p></section>");
  assert_eq!(clean_resp.nonce.as_deref(), Some("nonce-req-1"));
  assert!(is_valid_csp_nonce(clean_resp.nonce.as_deref().unwrap()));
  assert_eq!(gen_calls.load(Ordering::Relaxed), 1);

  let script_resp = svc.render("script.cordis", &props([("extra", "<span>raw</span>".into())])).unwrap();
  assert_eq!(script_resp.nonce.as_deref(), Some("nonce-req-2"));
  assert_eq!(gen_calls.load(Ordering::Relaxed), 2, "non-clean fallback must reuse the already-resolved nonce");
  assert!(script_resp.html.contains(r#"<script nonce="nonce-req-2">ok()</script>"#), "script nonce: {}", script_resp.html);
  assert!(script_resp.html.contains(r#"<style nonce="nonce-req-2">a{color:red}</style>"#), "style nonce: {}", script_resp.html);
  assert!(script_resp.html.contains("<span>raw</span>"), "raw html: {}", script_resp.html);

  // 2. max_output_bytes still enforced on clean bypass path.
  let lim_svc = TemplateService::with_config(TemplateConfig { render_options: RenderOptions::default().with_max_output_bytes(Some(10)), ..Default::default() });
  lim_svc.register_template("big.cordis", "<p>0123456789abcdef</p>").unwrap();
  assert!(lim_svc.render("big.cordis", &HashMap::new()).is_err());

  // 3. Direct render_to_string & render_stream: invalid explicit nonce fails, valid explicit nonce works.
  let clean_tpl = compile("<p>{x}</p>");
  let script_tpl = compile("<div><script>ok()</script>{@html raw}</div>");
  let bad_ctx = RenderContext::new().with_options(RenderOptions::default().with_nonce_policy(NoncePolicy::PerRequest).with_nonce("bad nonce!"));
  assert!(render_to_string(&clean_tpl, &props([("x", "ok".into())]), &bad_ctx).is_err());
  assert!(render_stream(&clean_tpl, &props([("x", "ok".into())]), &bad_ctx).is_err());

  let ok_ctx = RenderContext::new().with_options(RenderOptions::default().with_nonce_policy(NoncePolicy::PerRequest).with_nonce("validNonce123"));
  assert_eq!(render_to_string(&clean_tpl, &props([("x", "ok".into())]), &ok_ctx).unwrap(), "<p>ok</p>");
  assert_eq!(collect_stream(render_stream(&clean_tpl, &props([("x", "ok".into())]), &ok_ctx).unwrap()).await, "<p>ok</p>");
  let script_out = render_to_string(&script_tpl, &props([("raw", "<b>ok</b>".into())]), &ok_ctx).unwrap();
  assert!(script_out.contains(r#"<script nonce="validNonce123">ok()</script>"#), "script_out={script_out}");
  assert!(script_out.contains("<b>ok</b>"), "script_out={script_out}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn buffered_async_render_single_ssr_pass_and_callbacks() {
  use cordis_ssr::h;

  // 1. on_shell_ready and on_all_ready fire exactly once under PerRequest + async slots + RenderHead,
  //    and nonces are injected into template body scripts while async slots and head nodes resolve cleanly.
  let shell_hits = Arc::new(AtomicUsize::new(0));
  let all_hits = Arc::new(AtomicUsize::new(0));
  let (sh_cb, al_cb) = (Arc::clone(&shell_hits), Arc::clone(&all_hits));
  let cfg = TemplateConfig {
    render_options: RenderOptions::default()
      .with_on_shell_ready(move || {
        sh_cb.fetch_add(1, Ordering::Relaxed);
      })
      .with_on_all_ready(move || {
        al_cb.fetch_add(1, Ordering::Relaxed);
      }),
    ..Default::default()
  };
  let (ctx, svc) = start_template_service_with_config(cfg).await;
  svc.register_template("page.cordis", r#"<!doctype html><html><head></head><body><script>body()</script><slot name="feed">loading</slot></body></html>"#).unwrap();
  svc.register_async_slot("feed", || async { Ok("<p>done</p>".to_owned()) });

  let mut head = RenderHead::new();
  head.register_fn(|_| vec![h("meta").attr("name", "single-pass").attr("content", "yes")]);
  let _hp = ctx.provide_named("std:ssr", Arc::new(head)).unwrap();

  let scoped = ctx.get_service::<TemplateService>().unwrap();
  let permit = scoped.acquire_render_permit().await.unwrap();
  let cancel = Arc::new(AtomicBool::new(false));
  let resp =
    TemplateService::render_scoped_with_permit_and_cancel_with_scope(&scoped, Some(&ctx), TemplateRequest { path: "page.cordis".into(), props: HashMap::new() }, permit, cancel, || ()).await.unwrap();
  let nonce = resp.nonce.as_deref().expect("PerRequest nonce");
  assert_eq!(shell_hits.load(Ordering::Relaxed), 1, "on_shell_ready must fire exactly once");
  assert_eq!(all_hits.load(Ordering::Relaxed), 1, "on_all_ready must fire exactly once");
  assert!(resp.html.contains(r#"<meta name="single-pass" content="yes">"#), "head missing: {}", resp.html);
  assert!(resp.html.contains(&format!(r#"<script nonce="{nonce}">body()</script>"#)), "body script nonce missing: {}", resp.html);
  assert!(resp.html.contains("<p>done</p>"), "async slot missing: {}", resp.html);

  // 2. Nested-suspense fallback path (slot inside slot fallback) still resolves with single SSR pass and nonce injection.
  let (ctx2, svc2) = start_template_service().await;
  svc2.register_template("nested.cordis", r#"<div><script>nested()</script><slot name="outer"><slot name="inner">inner-fb</slot></slot></div>"#).unwrap();
  svc2.register_async_slot("outer", || async { Ok("<p>outer</p>".to_owned()) });
  svc2.register_async_slot("inner", || async { Ok("<p>inner</p>".to_owned()) });
  let scoped2 = ctx2.get_service::<TemplateService>().unwrap();
  let permit2 = scoped2.acquire_render_permit().await.unwrap();
  let resp2 = TemplateService::render_scoped_with_permit_and_cancel_with_scope(
    &scoped2,
    Some(&ctx2),
    TemplateRequest { path: "nested.cordis".into(), props: HashMap::new() },
    permit2,
    Arc::new(AtomicBool::new(false)),
    || (),
  )
  .await
  .unwrap();
  let nonce2 = resp2.nonce.as_deref().expect("PerRequest nonce");
  assert!(resp2.html.contains(&format!(r#"<script nonce="{nonce2}">nested()</script>"#)), "nested suspense nonce: {}", resp2.html);
  assert!(resp2.html.contains("<p>outer</p>"), "nested suspense slot: {}", resp2.html);

  // 3. max_output_bytes enforced on buffered async render.
  let (ctx3, svc3) = start_template_service_with_config(TemplateConfig { render_options: RenderOptions::default().with_max_output_bytes(Some(12)), ..Default::default() }).await;
  svc3.register_template("lim.cordis", r#"<div><slot name="s">fb</slot></div>"#).unwrap();
  svc3.register_async_slot("s", || async { Ok("<p>0123456789abcdef</p>".to_owned()) });
  let scoped3 = ctx3.get_service::<TemplateService>().unwrap();
  let permit3 = scoped3.acquire_render_permit().await.unwrap();
  let err3 = TemplateService::render_scoped_with_permit_and_cancel_with_scope(
    &scoped3,
    Some(&ctx3),
    TemplateRequest { path: "lim.cordis".into(), props: HashMap::new() },
    permit3,
    Arc::new(AtomicBool::new(false)),
    || (),
  )
  .await;
  assert!(err3.is_err(), "max_output_bytes must fail buffered async render");

  ctx.fiber().dispose().await.unwrap();
  ctx2.fiber().dispose().await.unwrap();
  ctx3.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn mounted_template_route_disposes_service_listener_and_cleans_up_on_error() {
  use crate::{inject_bytes, start_server_with_templates};
  use cordis_core::ServiceEvent;
  use cordis_template::{SERVICE_TEMPLATE_SLOT_RESOLVER, SlotFuture, TemplateSlotResolver, TemplateSlotResolverService, mount_template_route, mount_template_stream_route};

  struct TrackedResolver(Arc<()>);
  impl TemplateSlotResolver for TrackedResolver {
    fn has_providers(&self) -> bool {
      Arc::strong_count(&self.0) > 0
    }
    fn resolve_slot(&self, slot_name: &str, _props: &[u8]) -> SlotFuture {
      let hit = slot_name == "s";
      Box::pin(async move { Ok(hit.then(|| "<b>resolved</b>".to_owned())) })
    }
  }

  let (ctx, server, svc) = start_server_with_templates(None).await;
  svc.register_template("r.cordis", r#"<div><slot name="s">fb</slot></div>"#).unwrap();

  let base_listeners = ctx.listener_count_of::<ServiceEvent>();

  // 1. mount_template_route and mount_template_stream_route detach their ServiceEvent listener on dispose.
  let r1 = mount_template_route(&ctx, "/r1", "r.cordis", |_| HashMap::new()).unwrap();
  assert_eq!(ctx.listener_count_of::<ServiceEvent>(), base_listeners + 1);
  let r2 = mount_template_stream_route(&ctx, "/r2", "r.cordis", |_| HashMap::new()).unwrap();
  assert_eq!(ctx.listener_count_of::<ServiceEvent>(), base_listeners + 2);

  // Registering a resolver after mount updates hooks_cache cleanly.
  let token = Arc::new(());
  let weak_token = Arc::downgrade(&token);
  let rp = ctx.provide_named(SERVICE_TEMPLATE_SLOT_RESOLVER, Arc::new(TemplateSlotResolverService::new(Arc::new(TrackedResolver(token))))).unwrap();
  let (st, _, body) = inject_bytes(&server, "/r1").await;
  assert_eq!(st, 200);
  assert!(body.contains("<b>resolved</b>"), "post-mount service registration must refresh cache: {body}");

  // Disposing routes detaches listeners and drops retained MountedHooks handles.
  r1.dispose();
  assert_eq!(ctx.listener_count_of::<ServiceEvent>(), base_listeners + 1);
  r2.dispose();
  assert_eq!(ctx.listener_count_of::<ServiceEvent>(), base_listeners);

  rp.dispose().await.unwrap();
  assert!(weak_token.upgrade().is_none(), "disposed mounted routes must not retain MountedHooks handles");

  // 2. Repeated mount-and-dispose cycles keep listener count flat.
  for i in 0..8 {
    let route = mount_template_route(&ctx, format!("/cycle-{i}"), "r.cordis", |_| HashMap::new()).unwrap();
    assert_eq!(ctx.listener_count_of::<ServiceEvent>(), base_listeners + 1);
    route.dispose();
    assert_eq!(ctx.listener_count_of::<ServiceEvent>(), base_listeners);
  }

  // 3. Failed mount on a disposed fiber cleans up cleanly without leaking ServiceEvent listeners.
  ctx.fiber().dispose().await.unwrap();
  assert!(mount_template_route(&ctx, "/dead", "r.cordis", |_| HashMap::new()).is_err(), "disposed fiber mount must fail");
  assert_eq!(ctx.listener_count_of::<ServiceEvent>(), 0, "failed mount must not leak listener");
}

#[tokio::test]
async fn ssr_bypass_gates_identifier_prefix_and_notifies_nonce_generator_errors() {
  use cordis_ssr::{NoncePolicy, SsrError};
  use cordis_template::render_to_string;

  // 1. Invalid identifier_prefix must be rejected even on a clean template across all render modes.
  let bad_opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_identifier_prefix("bad\"prefix");
  let tpl = compile("<p>hello</p>");
  let rc = RenderContext::new().with_options(bad_opts.clone());
  assert!(render_to_string(&tpl, &HashMap::new(), &rc).is_err(), "render_to_string must reject invalid identifier_prefix on clean template");
  assert!(render_to_string_async(&tpl, &HashMap::new(), &rc).await.is_err(), "render_to_string_async must reject invalid identifier_prefix on clean template");
  let stream_res = render_stream(&tpl, &HashMap::new(), &rc);
  let stream_err = match stream_res {
    Err(_) => true,
    Ok(mut s) => {
      let mut saw_err = false;
      while let Some(item) = futures_util::StreamExt::next(&mut s).await {
        if item.is_err() {
          saw_err = true;
          break;
        }
      }
      saw_err
    }
  };
  assert!(stream_err, "render_stream must reject invalid identifier_prefix on clean template");

  let svc_bad = TemplateService::with_config(TemplateConfig { render_options: bad_opts, ..TemplateConfig::default() });
  svc_bad.register_template("clean.cordis", "<p>hello</p>").unwrap();
  assert!(svc_bad.render("clean.cordis", &HashMap::new()).is_err(), "TemplateService::render must reject invalid identifier_prefix on clean template");

  // 2. Failing nonce_generator must invoke on_error once across render (bypass & non-bypass), render_context, render_context_for, and render_stream.
  let make_failing_svc = |with_boot: bool| {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_cl = Arc::clone(&calls);
    let mut opts = RenderOptions::new().with_nonce_policy(NoncePolicy::PerRequest).with_nonce_generator(|| Err(SsrError::from("rng boom"))).with_on_error(move |_| {
      calls_cl.fetch_add(1, Ordering::SeqCst);
    });
    if with_boot {
      opts = opts.with_bootstrap_scripts(["/boot.js"]);
    }
    let svc = TemplateService::with_config(TemplateConfig { render_options: opts, ..TemplateConfig::default() });
    svc.register_template("clean.cordis", "<p>hello</p>").unwrap();
    (svc, calls)
  };

  // Bypass path (clean template, no bootstrap)
  let (svc, calls) = make_failing_svc(false);
  assert!(svc.render("clean.cordis", &HashMap::new()).is_err());
  assert_eq!(calls.load(Ordering::SeqCst), 1, "TemplateService::render bypass path must notify on_error once");

  // Non-bypass path (with bootstrap scripts)
  let (svc, calls) = make_failing_svc(true);
  assert!(svc.render("clean.cordis", &HashMap::new()).is_err());
  assert_eq!(calls.load(Ordering::SeqCst), 1, "TemplateService::render non-bypass path must notify on_error once");

  // render_context & render_context_for
  let (svc, calls) = make_failing_svc(false);
  assert!(svc.render_context().is_err());
  assert_eq!(calls.load(Ordering::SeqCst), 1, "TemplateService::render_context must notify on_error once");
  assert!(svc.render_context_for("clean.cordis").is_err());
  assert_eq!(calls.load(Ordering::SeqCst), 2, "TemplateService::render_context_for must notify on_error once");

  // render_stream
  let (svc, calls) = make_failing_svc(false);
  assert!(svc.render_stream("clean.cordis", &HashMap::new()).is_err());
  assert_eq!(calls.load(Ordering::SeqCst), 1, "TemplateService::render_stream must notify on_error once");
}

#[tokio::test]
async fn async_slot_fallback_preserves_dirty_parent_chunk_flags_in_ooo_streaming() {
  use cordis_ssr::{ErrorMode, NoncePolicy, RenderOptions, StreamingMode};
  use cordis_template::render_stream;
  use futures_util::StreamExt;

  // Clean child components (no <script>/<style>/<template> of their own):
  // 1) single-use slot outlet inside an async slot fallback
  // 2) multi-use (buffered) slot outlet used both outside and inside an async slot fallback
  let single_child_src = r#"<div class="child"><slot name="async_slot"><slot /></slot></div>"#;
  let multi_child_src = r#"<div class="child"><section><slot /></section><slot name="async_slot"><slot /></slot></div>"#;

  // Dirty parent passes `</template><script>xss()</script>` into the clean child's default slot.
  let parent_single = compile(r#"<Child><span>ok</template><script>xss()</script></span></Child>"#);
  let parent_multi = compile(r#"<MultiChild><span>ok</template><script>xss()</script></span></MultiChild>"#);

  for (label, parent_tpl, child_name, child_src) in [("single_use", &parent_single, "Child", single_child_src), ("buffered_multi_use", &parent_multi, "MultiChild", multi_child_src)] {
    let nonce = "n-slot-dirty-123";
    let opts = RenderOptions::new().with_streaming_mode(StreamingMode::OutOfOrder).with_error_mode(ErrorMode::Fallback).with_nonce_policy(NoncePolicy::PerRequest).with_nonce(nonce);
    let ctx = crate::ctx_with_components([(child_name, child_src)]).with_options(opts).with_async_slot("async_slot", || async { Err(TemplateError::Render("slot failed".into())) });

    let mut stream = render_stream(parent_tpl, &HashMap::new(), &ctx).expect("stream init");
    let mut out = String::new();
    while let Some(chunk) = stream.next().await {
      out.push_str(&chunk.expect("stream chunk ok"));
    }

    // The OOO swap template for the failed async slot must NOT allow raw `</template>` breakout.
    let open = r#"<template id="cordis-c-0" data-cordis-c="0">"#;
    let (_, after_open) = out.split_once(open).unwrap_or_else(|| panic!("{label}: missing OOO template wrapper in:\n{out}"));
    let (tpl_body, after_close) = after_open.split_once("</template>").unwrap_or_else(|| panic!("{label}: missing OOO template close in:\n{out}"));
    assert!(!tpl_body.contains("</template>"), "{label}: dirty parent slot broke out of OOO <template>:\n{tpl_body}");
    assert!(!after_close.starts_with("<script>xss()</script>"), "{label}: raw <script>xss()</script> escaped OOO <template> boundary:\n{out}");
    // The swap runtime script injected by SSR must still carry the CSP nonce.
    assert!(out.contains(&format!(r#"<script nonce="{nonce}">"#)), "{label}: CSP nonce tracking lost in OOO stream:\n{out}");
  }
}

#[test]
fn flat_plan_enforces_max_output_bytes_across_static_raw_escaped_and_zero_limits() {
  let mk_svc = |max_output_bytes: Option<usize>| {
    let err_calls = Arc::new(AtomicUsize::new(0));
    let err_calls_cl = Arc::clone(&err_calls);
    let mut opts = no_nonce_opts().with_on_error(move |_| {
      err_calls_cl.fetch_add(1, Ordering::SeqCst);
    });
    opts.max_output_bytes = max_output_bytes;
    let svc = TemplateService::with_config(TemplateConfig { render_options: opts, ..TemplateConfig::default() });
    (svc, err_calls)
  };
  let assert_limit = |res: Result<cordis_template::TemplateResponse, TemplateError>, expected_max: usize| {
    let needle = format!("max_output_bytes ({expected_max})");
    assert!(matches!(res, Err(TemplateError::Render(ref m)) if m.contains(&needle)), "expected `{needle}`, got {res:?}");
  };

  // 1. Cached FlatPlan with static wrapper + child prop: normal rendering, exact boundary,
  // trailing static overflow, raw oversized prop, and entity-expanded prop.
  // Output shape: "<div><span>{msg}</span></div>" (24 static bytes: 11 prefix + 13 suffix).
  let max = 30;
  let (svc, err_calls) = mk_svc(Some(max));
  register_templates(&svc, &["child.cordis", "<span>{msg}</span>", "page.cordis", "---\nimport Child from './child.cordis';\n---\n<div><Child msg={msg} /></div>"]);
  // Warm twice so ResolvedEntry::resolved_plan builds FlatPlan and subsequent calls hit FlatPlan::try_render.
  for _ in 0..2 {
    assert_eq!(svc.render("page.cordis", &props([("msg", "hello".into())])).unwrap().html, "<div><span>hello</span></div>");
  }
  assert_eq!(svc.render("page.cordis", &props([("msg", "123456".into())])).unwrap().html, "<div><span>123456</span></div>");
  assert_eq!(err_calls.load(Ordering::SeqCst), 0);

  // Prefix + prop fits (11 + 7 = 18 <= 30), but trailing static pushes total length to 31 > 30.
  assert_limit(svc.render("page.cordis", &props([("msg", "1234567".into())])), max);
  assert_eq!(err_calls.load(Ordering::SeqCst), 1);

  // Raw oversized prop (multi-megabyte) rejected immediately before escaping/allocation.
  let huge = "a".repeat(2 * 1024 * 1024);
  assert_limit(svc.render("page.cordis", &props([("msg", huge.into())])), max);
  assert_eq!(err_calls.load(Ordering::SeqCst), 2);

  // Entity-expanded prop: raw length 4 ("&&&&") fits (11 + 4 = 15 <= 30), escaped length 20 ("&amp;&amp;&amp;&amp;") makes buf.len() = 31 > 30 immediately after write_escaped_text.
  assert_limit(svc.render("page.cordis", &props([("msg", "&&&&".into())])), max);
  assert_eq!(err_calls.load(Ordering::SeqCst), 3);

  // Normal render still succeeds after limit errors.
  assert_eq!(svc.render("page.cordis", &props([("msg", "ok".into())])).unwrap().html, "<div><span>ok</span></div>");

  // 2. Static overflow: self.static_bytes (24) > max (10).
  let (svc_static, static_errs) = mk_svc(Some(10));
  register_templates(&svc_static, &["child.cordis", "<span>{msg}</span>", "page.cordis", "---\nimport Child from './child.cordis';\n---\n<div><Child msg={msg} /></div>"]);
  // First call warms ResolvedEntry, second call hits FlatPlan::try_render static_bytes > max fast rejection.
  for expected_calls in 1..=2 {
    assert_limit(svc_static.render("page.cordis", &props([("msg", "".into())])), 10);
    assert_eq!(static_errs.load(Ordering::SeqCst), expected_calls);
  }

  // 3. max_output_bytes: Some(0) edge cases (empty static vs non-empty static, empty prop vs non-empty prop).
  let (svc_zero, zero_errs) = mk_svc(Some(0));
  register_templates(
    &svc_zero,
    &[
      "empty_child.cordis", "{msg}", "empty_page.cordis", "---\nimport EmptyChild from './empty_child.cordis';\n---\n<EmptyChild msg={msg} />", "nonempty_child.cordis", "<b>x</b>",
      "nonempty_page.cordis", "---\nimport NonEmptyChild from './nonempty_child.cordis';\n---\n<NonEmptyChild />",
    ],
  );
  // Warm empty_page twice so FlatPlan::try_render handles Some(0) with static_bytes == 0.
  for _ in 0..2 {
    assert_eq!(svc_zero.render("empty_page.cordis", &props([("msg", "".into())])).unwrap().html, "");
  }
  assert_eq!(zero_errs.load(Ordering::SeqCst), 0);
  // Non-empty prop with Some(0) fails immediately.
  assert_limit(svc_zero.render("empty_page.cordis", &props([("msg", "x".into())])), 0);
  assert_eq!(zero_errs.load(Ordering::SeqCst), 1);
  // Non-empty static template with Some(0) fails on both warmup and FlatPlan::try_render.
  for expected_calls in 2..=3 {
    assert_limit(svc_zero.render("nonempty_page.cordis", &HashMap::new()), 0);
    assert_eq!(zero_errs.load(Ordering::SeqCst), expected_calls);
  }
}

#[tokio::test]
async fn incremental_max_output_bytes_enforced_in_loops_components_stream_and_flat_plan() {
  use futures_util::StreamExt as _;

  // 1. {#each} loop with host counter aborts early instead of running all 300 iterations.
  let calls = Arc::new(AtomicUsize::new(0));
  let calls_cl = Arc::clone(&calls);
  let err_calls = Arc::new(AtomicUsize::new(0));
  let err_calls_cl = Arc::clone(&err_calls);
  let mut opts = no_nonce_opts().with_on_error(move |_| {
    err_calls_cl.fetch_add(1, Ordering::SeqCst);
  });
  opts.max_output_bytes = Some(64);
  let mut ctx = RenderContext::new().with_options(opts);
  ctx.hosts = Arc::new(cordis_template::HostRegistry::from([(
    "emit".into(),
    cordis_template::HostEntry::Slice(Arc::new(move |_| {
      calls_cl.fetch_add(1, Ordering::SeqCst);
      Ok(TemplateValue::String("x".repeat(100)))
    })),
  )]));
  let items: Vec<TemplateValue> = (0..300).map(TemplateValue::Int).collect();
  let loop_props = props([("items", TemplateValue::List(items))]);
  let host_loop_tpl = compile("<ul>{#each items as item}<li>{emit(item)}</li>{/each}</ul>");
  let err = cordis_template::render_to_string(&host_loop_tpl, &loop_props, &ctx).unwrap_err();
  assert!(matches!(err, TemplateError::Render(ref m) if m.contains("max_output_bytes (64)")), "got {err:?}");
  assert!(calls.load(Ordering::SeqCst) <= 2, "expected early abort, ran {} iterations", calls.load(Ordering::SeqCst));
  assert_eq!(err_calls.load(Ordering::SeqCst), 1);

  // 2. Straight-line batched {#each} loop enforces exact boundary and rejects overflow.
  let map_items: Vec<TemplateValue> = (0..6).map(|_| TemplateValue::Map([("name".to_owned(), TemplateValue::String("a".into()))].into_iter().collect())).collect();
  let batch_tpl = compile("{#each items as item}<li>{item.name}</li>{/each}");
  let batch_props = props([("items", TemplateValue::List(map_items))]);
  let exact_ctx = RenderContext::new().with_options(no_nonce_opts().with_max_output_bytes(Some(60)));
  assert_eq!(cordis_template::render_to_string(&batch_tpl, &batch_props, &exact_ctx).unwrap().len(), 60);
  let under_ctx = RenderContext::new().with_options(no_nonce_opts().with_max_output_bytes(Some(59)));
  let under_err = cordis_template::render_to_string(&batch_tpl, &batch_props, &under_ctx).unwrap_err();
  assert!(matches!(under_err, TemplateError::Render(ref m) if m.contains("max_output_bytes (59)")), "got {under_err:?}");

  // 3. Nested components in a loop abort early, multi-use slots charge on reuse, and eval_buffered attrs do not double-charge.
  let comp_calls = Arc::new(AtomicUsize::new(0));
  let comp_calls_cl = Arc::clone(&comp_calls);
  let mut comps = cordis_template::ComponentLibrary::new();
  comps.insert("Row".into(), Arc::new(compile("<p>{row()}</p>")));
  comps.insert("Twice".into(), Arc::new(compile("<slot /><slot />")));
  let mut comp_ctx = RenderContext::new().with_options(no_nonce_opts().with_max_output_bytes(Some(64)));
  comp_ctx.hosts = Arc::new(cordis_template::HostRegistry::from([(
    "row".into(),
    cordis_template::HostEntry::Slice(Arc::new(move |_| {
      comp_calls_cl.fetch_add(1, Ordering::SeqCst);
      Ok(TemplateValue::String("y".repeat(80)))
    })),
  )]));
  comp_ctx.components = Arc::new(comps);
  let nested_tpl = compile("{#each items as _}<Row />{/each}");
  let nested_err = cordis_template::render_to_string(&nested_tpl, &loop_props, &comp_ctx).unwrap_err();
  assert!(matches!(nested_err, TemplateError::Render(ref m) if m.contains("max_output_bytes (64)")), "got {nested_err:?}");
  assert!(comp_calls.load(Ordering::SeqCst) <= 2, "nested component loop ran {} times", comp_calls.load(Ordering::SeqCst));

  let twice_tpl = compile("<Twice><b>1234567890123</b></Twice>");
  let twice_exact = comp_ctx.clone().with_options(no_nonce_opts().with_max_output_bytes(Some(40)));
  assert_eq!(cordis_template::render_to_string(&twice_tpl, &HashMap::new(), &twice_exact).unwrap().len(), 40);
  let twice_under = comp_ctx.clone().with_options(no_nonce_opts().with_max_output_bytes(Some(39)));
  assert!(matches!(cordis_template::render_to_string(&twice_tpl, &HashMap::new(), &twice_under), Err(TemplateError::Render(ref m)) if m.contains("max_output_bytes (39)")));

  let attr_tpl = compile(r#"<a href="https://example.com/{path}">x</a>"#);
  let attr_props = props([("path", "docs/guide".into())]);
  let attr_out = cordis_template::render_to_string(&attr_tpl, &attr_props, &RenderContext::new().with_options(no_nonce_opts())).unwrap();
  let attr_exact = RenderContext::new().with_options(no_nonce_opts().with_max_output_bytes(Some(attr_out.len())));
  assert_eq!(cordis_template::render_to_string(&attr_tpl, &attr_props, &attr_exact).unwrap(), attr_out);
  let attr_under = RenderContext::new().with_options(no_nonce_opts().with_max_output_bytes(Some(attr_out.len() - 1)));
  assert!(matches!(cordis_template::render_to_string(&attr_tpl, &attr_props, &attr_under), Err(TemplateError::Render(ref m)) if m.contains("max_output_bytes")));

  // 4. render_stream aborts early without running excess iterations and fires shell/error hooks.
  calls.store(0, Ordering::SeqCst);
  let shell_errs = Arc::new(AtomicUsize::new(0));
  let stream_errs = Arc::new(AtomicUsize::new(0));
  let (shell_cl, stream_cl) = (Arc::clone(&shell_errs), Arc::clone(&stream_errs));
  let stream_opts = no_nonce_opts()
    .with_max_output_bytes(Some(64))
    .with_on_shell_error(move |_| {
      shell_cl.fetch_add(1, Ordering::SeqCst);
    })
    .with_on_error(move |_| {
      stream_cl.fetch_add(1, Ordering::SeqCst);
    });
  let stream_ctx = ctx.with_options(stream_opts);
  let mut stream = render_stream(&host_loop_tpl, &loop_props, &stream_ctx).unwrap();
  assert!(calls.load(Ordering::SeqCst) <= 2, "render_stream ran {} iterations", calls.load(Ordering::SeqCst));
  assert_eq!(shell_errs.load(Ordering::SeqCst), 1);
  let item = stream.next().await.expect("expected stream limit error");
  assert!(matches!(item, Err(TemplateError::Render(ref m)) if m.contains("max output bytes")), "got {item:?}");
  assert_eq!(stream_errs.load(Ordering::SeqCst), 1);

  // 5. FlatPlan::try_render bounds entity-heavy strings incrementally without over-expanding.
  let flat_errs = Arc::new(AtomicUsize::new(0));
  let flat_errs_cl = Arc::clone(&flat_errs);
  let flat_opts = no_nonce_opts().with_max_output_bytes(Some(44)).with_on_error(move |_| {
    flat_errs_cl.fetch_add(1, Ordering::SeqCst);
  });
  let svc = TemplateService::with_config(TemplateConfig { render_options: flat_opts, ..TemplateConfig::default() });
  register_templates(&svc, &["child.cordis", "<span>{msg}</span>", "page.cordis", "---\nimport Child from './child.cordis';\n---\n<div><Child msg={msg} /></div>"]);
  for _ in 0..2 {
    assert_eq!(svc.render("page.cordis", &props([("msg", "&&&&".into())])).unwrap().html, "<div><span>&amp;&amp;&amp;&amp;</span></div>");
  }
  assert_eq!(flat_errs.load(Ordering::SeqCst), 0);
  let over_ent = svc.render("page.cordis", &props([("msg", "<>&<>".into())])).unwrap_err();
  assert!(matches!(over_ent, TemplateError::Render(ref m) if m.contains("max_output_bytes (44)")), "got {over_ent:?}");
  assert_eq!(flat_errs.load(Ordering::SeqCst), 1);

  let svc_med = TemplateService::with_config(TemplateConfig { render_options: no_nonce_opts().with_max_output_bytes(Some(200)), ..TemplateConfig::default() });
  register_templates(&svc_med, &["child.cordis", "<span>{msg}</span>", "page.cordis", "---\nimport Child from './child.cordis';\n---\n<div><Child msg={msg} /></div>"]);
  for _ in 0..2 {
    assert_eq!(svc_med.render("page.cordis", &props([("msg", "ok".into())])).unwrap().html, "<div><span>ok</span></div>");
  }
  let raw_fits_escaped_overflows = svc_med.render("page.cordis", &props([("msg", "&".repeat(150).into())])).unwrap_err();
  assert!(matches!(raw_fits_escaped_overflows, TemplateError::Render(ref m) if m.contains("max_output_bytes (200)")), "got {raw_fits_escaped_overflows:?}");
}

#[test]
fn flat_plan_componentless_and_attribute_props_parity_and_budgets() {
  use crate::map;
  use cordis_template::TemplateCompiler;
  // 1. Component-less template with text, quoted attr, and unquoted attr props hits FlatPlan when warm.
  let svc = TemplateService::with_config(TemplateConfig { render_options: no_nonce_opts(), ..TemplateConfig::default() });
  let tpl_src = r#"<div class="card {cls}" data-k={key} data-empty={empty}>{title}</div>"#;
  svc.register_template("card.cordis", tpl_src).unwrap();
  let compiled = TemplateCompiler::new().compile(tpl_src).unwrap();
  let vm_ctx = RenderContext::new().with_options(no_nonce_opts());

  let cases = [
    props([("cls", "a\"b'c&d".into()), ("key", "x<y>&\"z".into()), ("empty", "".into()), ("title", "Hi <world> & \"all\"".into())]),
    props([("cls", "".into()), ("key", "".into()), ("empty", "nonempty".into()), ("title", "".into())]),
    // Missing/non-string props fall back cleanly to VM with identical output.
    props([("cls", TemplateValue::Int(42)), ("title", TemplateValue::Null)]),
    // Nested `props` key falls back cleanly to VM.
    props([
      ("cls", "top".into()),
      ("key", "k1".into()),
      ("empty", "".into()),
      ("title", "t1".into()),
      ("props", TemplateValue::Map(map([("cls", "nested".into()), ("key", "nk".into()), ("empty", "ne".into()), ("title", "nt".into())]))),
    ]),
  ];
  // Warm twice so ResolvedEntry::resolved_plan builds FlatPlan for this component-less template.
  for _ in 0..3 {
    for p in &cases {
      let expected = cordis_template::render_to_string(&compiled, p, &vm_ctx).unwrap();
      assert_eq!(svc.render("card.cordis", p).unwrap().html, expected);
    }
  }

  // 2. Child component with quoted/unquoted attribute props (Empty, SingleProp match/mismatch, SingleStatic match/mismatch).
  register_templates(
    &svc,
    &[
      "badge.cordis", r#"<span class="b {props.cls}" data-v={props.val}>{props.label}</span>"#, "wrap.cordis",
      "---\nimport Badge from './badge.cordis';\n---\n<div><Badge /><Badge cls={c} /><Badge val={v} /><Badge cls='a&b\"c' /><Badge val=\"x'y\" /><Badge val=\"\" /></div>",
    ],
  );
  let wp = props([("c", "hi\"there".into()), ("v", "1&2<3".into())]);
  let first = svc.render("wrap.cordis", &wp).unwrap().html;
  let warm1 = svc.render("wrap.cordis", &wp).unwrap().html;
  let warm2 = svc.render("wrap.cordis", &wp).unwrap().html;
  assert_eq!(first, warm1);
  assert_eq!(first, warm2);
  assert!(first.contains(r#"data-v="""#), "missing/empty unquoted attr must emit empty quoted attr: {first}");
  assert!(first.contains(r#"data-v="1&amp;2&lt;3""#), "forwarded unquoted attr must be escaped and quoted: {first}");
  assert!(first.contains(r#"data-v="x&#39;y""#), "static unquoted attr must be escaped and quoted: {first}");

  // 3. Exact max_output_bytes enforcement on component-less FlatPlan with unquoted/quoted attr expansion.
  let out_sample = svc.render("card.cordis", &cases[0]).unwrap().html;
  let svc_exact = TemplateService::with_config(TemplateConfig { render_options: no_nonce_opts().with_max_output_bytes(Some(out_sample.len())), ..TemplateConfig::default() });
  svc_exact.register_template("card.cordis", tpl_src).unwrap();
  for _ in 0..3 {
    assert_eq!(svc_exact.render("card.cordis", &cases[0]).unwrap().html, out_sample);
  }
  let svc_short = TemplateService::with_config(TemplateConfig { render_options: no_nonce_opts().with_max_output_bytes(Some(out_sample.len() - 1)), ..TemplateConfig::default() });
  svc_short.register_template("card.cordis", tpl_src).unwrap();
  // Warm with a shorter input first so FlatPlan is built, then test overflow on FlatPlan.
  let short_p = props([("cls", "a".into()), ("key", "b".into()), ("empty", "".into()), ("title", "c".into())]);
  for _ in 0..2 {
    assert!(svc_short.render("card.cordis", &short_p).is_ok());
  }
  let err = svc_short.render("card.cordis", &cases[0]).unwrap_err();
  assert!(matches!(err, TemplateError::Render(ref m) if m.contains("max_output_bytes")), "expected max_output_bytes error, got {err:?}");
}

#[tokio::test]
async fn cache_hash_delta_overflow_and_fifo_eviction() {
  // 1. Over 64 distinct template reloads invalidate resolved.all cleanly without stale hash-to-path entries.
  let svc = TemplateService::with_config(TemplateConfig { render_options: no_nonce_opts(), ..TemplateConfig::default() });
  for i in 0..80 {
    svc.register_template(format!("pages/p{i}.cordis"), &format!("<p>v0-{i}</p>")).unwrap();
  }
  let _ = svc.render_context().unwrap();
  for i in 0..80 {
    svc.register_template(format!("pages/p{i}.cordis"), &format!("<p>v1-{i}</p>")).unwrap();
  }
  let _ = svc.render_context().unwrap();
  for i in 0..80 {
    assert_eq!(svc.render(format!("pages/p{i}.cordis"), &HashMap::new()).unwrap().html, format!("<p>v1-{i}</p>"));
  }

  // 2. Scoped FifoMap eviction respects max_scoped_per_shard under churn and remains consistent.
  let (app, scoped_svc) = start_template_service_with_config(TemplateConfig { max_scoped_per_shard: 2, render_options: no_nonce_opts(), ..TemplateConfig::default() }).await;
  for i in 0..6 {
    scoped_svc.register_template(format!("ns{i}/page.cordis"), &format!("<span>ns-{i}</span>")).unwrap();
  }
  for i in 0..6 {
    let html = call_path(&scoped_service(&app, &format!("ns{i}")).1, "page.cordis").unwrap().html;
    assert_eq!(html, format!("<span>ns-{i}</span>"));
  }
  assert!(scoped_svc.cache().read().unwrap().scoped_resolved_max_shard_len() <= 2);
  app.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn mounted_stream_route_flushes_early_hints_before_async_render_and_inline_ignores_unreachable_host() {
  use crate::{start_server_with_templates, start_tcp_server_with_templates, tcp_open_raw};
  use cordis_server::FinalizedBody;
  use cordis_template::{mount_template_route, mount_template_stream_route};
  use std::task::{Context as TaskContext, Poll, Waker};
  use tokio::io::AsyncReadExt;

  // 1. TCP test: HTTP 103 Early Hints arrives BEFORE the Notify-gated async slot completes,
  //    and the final 200 OK response does not duplicate the Link headers.
  let gate = Arc::new(tokio::sync::Notify::new());
  let gate_slot = Arc::clone(&gate);
  let cfg = TemplateConfig { render_options: RenderOptions::default().with_emit_link_headers(true).with_bootstrap_scripts(["/app.js"]).with_bootstrap_modules(["/mod.mjs"]), ..Default::default() };
  let (tcp_ctx, tcp_srv, tcp_svc, addr) = start_tcp_server_with_templates(cfg).await;
  tcp_svc.register_template("eh.cordis", "<!doctype html><html><head></head><body><slot name=\"slow\">loading</slot></body></html>").unwrap();
  tcp_svc.register_async_slot("slow", move || {
    let g = Arc::clone(&gate_slot);
    async move {
      g.notified().await;
      Ok("<p>done</p>".into())
    }
  });
  mount_template_stream_route(&tcp_ctx, "/eh-stream", "eh.cordis", |_| HashMap::new()).unwrap();

  let mut stream = tcp_open_raw(&addr, "/eh-stream").await;
  let mut wire = Vec::new();
  let mut tmp = [0u8; 1024];
  let early_block = tokio::time::timeout(Duration::from_secs(2), async {
    loop {
      let n = stream.read(&mut tmp).await.unwrap();
      assert!(n > 0, "unexpected EOF before 103 Early Hints");
      wire.extend_from_slice(&tmp[..n]);
      let text = String::from_utf8_lossy(&wire);
      if let Some(pos) = text.find("\r\n\r\n") {
        break text[..pos + 4].to_owned();
      }
    }
  })
  .await
  .expect("timed out waiting for 103 Early Hints before async slot release");
  assert!(early_block.starts_with("HTTP/1.1 103 Early Hints\r\n"), "expected 103 Early Hints first, got: {early_block}");
  assert!(early_block.contains("</app.js>; rel=preload; as=script"), "missing script preload in 103: {early_block}");
  assert!(early_block.contains("</mod.mjs>; rel=modulepreload"), "missing modulepreload in 103: {early_block}");

  // Release the async slot and verify final 200 OK arrives without duplicate Link headers.
  gate.notify_one();
  tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut wire)).await.unwrap().unwrap();
  let full = String::from_utf8_lossy(&wire);
  let rest = &full[early_block.len()..];
  assert!(rest.starts_with("HTTP/1.1 200 OK\r\n"), "expected 200 OK after 103, got: {rest}");
  let (final_head, final_body) = rest.split_once("\r\n\r\n").expect("final response header/body split");
  assert!(!final_head.to_ascii_lowercase().contains("\r\nlink:"), "final 200 headers must not duplicate 103 Link headers: {final_head}");
  assert!(final_body.contains("<p>done</p>"), "expected rendered async slot in body: {final_body}");
  tokio::time::timeout(Duration::from_secs(5), tcp_srv.close()).await.unwrap();
  tcp_ctx.fiber().dispose().await.unwrap();

  // 2. is_inline_safe ignores unreachable components that invoke host functions.
  let (ctx, server, svc) = start_server_with_templates(None).await;
  svc.register_host_fn("secret_host", |_| Ok(TemplateValue::String("host".into())));
  register_templates(
    &svc,
    &[
      "unreachable_host.cordis", "<span>{secret_host()}</span>", "used_leaf.cordis", "<em>{props.v}</em>", "root.cordis",
      "---\nimport Used from './used_leaf.cordis';\nimport Unused from './unreachable_host.cordis';\n---\n<div><Used v={msg} /></div>",
    ],
  );
  let p = props([("msg", "fast".into())]);
  assert_eq!(svc.render("root.cordis", &p).unwrap().html, "<div><em>fast</em></div>");
  mount_template_route(&ctx, "/inline-ok", "root.cordis", move |_| p.clone()).unwrap();
  let mut tcx = TaskContext::from_waker(Waker::noop());
  let mut fut = Box::pin(server.inject(crate::get_req("/inline-ok")));
  let Poll::Ready(resp) = fut.as_mut().poll(&mut tcx) else { panic!("expected sync inline fast path when host-calling component is unreachable") };
  let FinalizedBody::Bytes(bytes) = resp.body else { panic!("expected bytes") };
  assert_eq!((resp.status, std::str::from_utf8(&bytes).unwrap()), (200, "<div><em>fast</em></div>"));
  ctx.fiber().dispose().await.unwrap();
}
