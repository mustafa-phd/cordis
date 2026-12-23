use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use cordis_template::{CacheUpdateOutcome, PropSchema, TemplateCache, TemplateService, TemplateValue};

const INVALID_TEMPLATE_SOURCE: &str = "---\nconst broken = ;\n---\n<div>{broken}</div>";

#[test]
fn reload_source_invalid_syntax_preserves_cache_and_service_render() {
  let service = TemplateService::new();
  let mut badge_schema = PropSchema::new();
  badge_schema.define_with_default("label", Some(TemplateValue::from("v1")));

  let badge_path = Path::new("components/Badge.cordis");
  let page_path = Path::new("pages/Home.cordis");

  let initial = service.register_component("Badge", badge_path, "<span>{label}</span>", badge_schema).expect("register Badge component");
  let v1_hash = initial.hash();
  let v1_template = Arc::clone(initial.template());

  service.register_template(page_path, "<main><Badge /></main>").expect("register Home page");

  let rendered_v1 = service.render(page_path, &HashMap::new()).expect("render Home v1");
  assert_eq!(rendered_v1.html, "<main><span>v1</span></main>");

  let (compiles_before, ledger_len_before) = {
    let cache = service.cache();
    let guard = cache.read().unwrap();
    (guard.compile_count(), guard.ledger().len())
  };

  // Reloading with invalid syntax must fail atomically with zero cache or registry mutations.
  {
    let cache = service.cache();
    let mut guard = cache.write().unwrap();
    let err = guard.reload_source(badge_path, INVALID_TEMPLATE_SOURCE).expect_err("invalid syntax must return Err");
    assert!(!err.to_string().is_empty());

    let cached_after = guard.get_by_path(badge_path).expect("prior CompiledTemplate must remain cached");
    assert!(Arc::ptr_eq(&cached_after, &v1_template));
    assert_eq!(cached_after.hash, v1_hash);
    assert_eq!(guard.compile_count(), compiles_before);
    assert_eq!(guard.ledger().len(), ledger_len_before);
  }

  // TemplateService::render must continue serving the prior component snapshot.
  let rendered_after_err = service.render(page_path, &HashMap::new()).expect("render Home after syntax error");
  assert_eq!(rendered_after_err.html, "<main><span>v1</span></main>");

  // Brand-new path with invalid syntax must not intern a path entry on error.
  let mut fresh_cache = TemplateCache::new();
  assert!(fresh_cache.reload_source("pages/NewBroken.cordis", INVALID_TEMPLATE_SOURCE).is_err());
  assert!(fresh_cache.id_for_path("pages/NewBroken.cordis").is_none());
  assert_eq!(fresh_cache.artifact_count(), 0);
}

#[test]
fn explicit_invalidate_and_invalidate_path_evict_components_and_reload_restores() {
  let service = TemplateService::new();
  let leaf_path = Path::new("components/Leaf.cordis");
  let card_path = Path::new("components/Card.cordis");
  let page_path = Path::new("pages/Dashboard.cordis");

  let leaf_id = service.register_component("Leaf", leaf_path, "<em>leaf-v1</em>", PropSchema::new()).expect("register Leaf").id();
  let card_id = service.register_component("Card", card_path, "<section><Leaf /></section>", PropSchema::new()).expect("register Card").id();
  service.register_template(page_path, "<main><Card /></main>").expect("register Dashboard");

  {
    let cache = service.cache();
    cache.write().unwrap().add_dependency(card_id, leaf_id);
  }

  let ctx_before = service.render_context();
  assert!(ctx_before.components.get("Leaf").is_some());
  assert!(ctx_before.components.get("Card").is_some());
  assert_eq!(service.render(page_path, &HashMap::new()).unwrap().html, "<main><section><em>leaf-v1</em></section></main>");

  // 1. Explicit `invalidate(leaf_id)` evicts both Leaf and transitive dependent Card from ComponentLibrary.
  let evicted = {
    let cache = service.cache();
    cache.write().unwrap().invalidate(leaf_id)
  };
  assert!(evicted.contains(&leaf_id));
  assert!(evicted.contains(&card_id));

  let ctx_after_invalidate = service.render_context();
  assert!(ctx_after_invalidate.components.get("Leaf").is_none(), "Leaf must be evicted from render_context after invalidate");
  assert!(ctx_after_invalidate.components.get("Card").is_none(), "transitive dependent Card must be evicted from render_context after invalidate");

  // Subsequent `reload_source` restores both components by name because id_to_names was preserved.
  {
    let cache = service.cache();
    let mut guard = cache.write().unwrap();
    let (leaf_out, _) = guard.reload_source(leaf_path, "<em>leaf-v2</em>").expect("reload Leaf");
    assert!(matches!(leaf_out, CacheUpdateOutcome::Compiled { .. }));
    let (card_out, _) = guard.reload_source(card_path, "<article><Leaf /></article>").expect("reload Card");
    assert!(matches!(card_out, CacheUpdateOutcome::Compiled { .. }));
    guard.add_dependency(card_id, leaf_id);
  }

  let ctx_restored = service.render_context();
  assert!(ctx_restored.components.get("Leaf").is_some());
  assert!(ctx_restored.components.get("Card").is_some());
  assert_eq!(service.render(page_path, &HashMap::new()).unwrap().html, "<main><article><em>leaf-v2</em></article></main>");

  // 2. Explicit `invalidate_path(leaf_path)` also evicts Leaf and Card, and reload_source restores them.
  {
    let cache = service.cache();
    let evicted_by_path = cache.write().unwrap().invalidate_path(leaf_path);
    assert!(evicted_by_path.contains(&leaf_id));
    assert!(evicted_by_path.contains(&card_id));
  }
  let ctx_after_path_inv = service.render_context();
  assert!(ctx_after_path_inv.components.get("Leaf").is_none());
  assert!(ctx_after_path_inv.components.get("Card").is_none());

  {
    let cache = service.cache();
    let mut guard = cache.write().unwrap();
    guard.reload_source(leaf_path, "<em>leaf-v3</em>").expect("reload Leaf v3");
    guard.reload_source(card_path, "<div><Leaf /></div>").expect("reload Card v3");
  }
  assert_eq!(service.render(page_path, &HashMap::new()).unwrap().html, "<main><div><em>leaf-v3</em></div></main>");

  // 3. `remove_path` removes both ComponentLibrary entries and id_to_names mappings permanently.
  {
    let cache = service.cache();
    let mut guard = cache.write().unwrap();
    guard.remove_path(leaf_path);
    guard.reload_source(leaf_path, "<em>leaf-v4</em>").expect("reload Leaf after remove_path");
  }
  assert!(service.render_context().components.get("Leaf").is_none(), "remove_path must clear id_to_names so reload_source does not re-register removed component");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn template_watcher_preserves_last_known_good_on_syntax_error_and_recovers() {
  use std::time::Duration;

  use cordis_fs::{Fs, MemoryFs, MkdirOptions, WatchEventKind, WriteOptions};
  use cordis_template::TemplateWatcher;

  let fs = Fs::new();
  let _mount = fs.mount("mem:///", Arc::new(MemoryFs::new())).expect("mount memory fs");
  fs.mkdir("mem:///components", MkdirOptions { recursive: true }).await.expect("mkdir components");

  let banner_url = "mem:///components/Banner.cordis";
  let banner_path = "/components/Banner.cordis";
  let v1_src = "<header class=\"v1\">{text}</header>";
  fs.file(banner_url).expect("banner file ref").write(v1_src, WriteOptions::default()).await.expect("write v1 Banner");

  let service = TemplateService::new();
  let mut schema = PropSchema::new();
  schema.define_with_default("text", Some(TemplateValue::from("Hello")));
  let reg = service.register_component("Banner", banner_path, v1_src, schema).expect("register Banner");
  let v1_hash = reg.hash();

  service.register_template("pages/index.cordis", "<main><Banner /></main>").expect("register index");
  assert_eq!(service.render("pages/index.cordis", &HashMap::new()).unwrap().html, "<main><header class=\"v1\">Hello</header></main>");

  let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
  let tw = TemplateWatcher::watch_service(
    &fs,
    "mem:///components",
    &service,
    Some(5),
    Some(Arc::new(move |ev| {
      let _ = tx.send(ev);
    })),
  )
  .expect("watch_service");

  // 1. Write invalid syntax -> watcher records error and preserves v1 template + component.
  fs.file(banner_url).expect("banner file ref").write(INVALID_TEMPLATE_SOURCE, WriteOptions::default()).await.expect("write invalid Banner");

  let err_ev = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.expect("timed out waiting for error watch event").expect("channel open");
  assert_eq!(err_ev.path, Path::new(banner_path));
  assert!(matches!(err_ev.kind, WatchEventKind::Modify | WatchEventKind::Any));
  assert!(err_ev.error.is_some(), "expected compile error to be recorded on TemplateWatchInvalidation");
  assert!(err_ev.invalidated.is_empty(), "syntax error must not invalidate cached entries");
  assert_eq!(service.get_by_path(banner_path).expect("v1 template must remain cached").hash, v1_hash);
  assert_eq!(service.render("pages/index.cordis", &HashMap::new()).unwrap().html, "<main><header class=\"v1\">Hello</header></main>");

  // 2. Write valid v2 source -> watcher refreshes cache and component snapshot cleanly.
  let v2_src = "<header class=\"v2\">{text}!</header>";
  fs.file(banner_url).expect("banner file ref").write(v2_src, WriteOptions::default()).await.expect("write v2 Banner");

  let ok_ev = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.expect("timed out waiting for valid reload event").expect("channel open");
  assert_eq!(ok_ev.path, Path::new(banner_path));
  assert!(ok_ev.error.is_none());
  assert!(!ok_ev.invalidated.is_empty());
  assert_ne!(service.get_by_path(banner_path).expect("v2 template cached").hash, v1_hash);
  assert_eq!(service.render("pages/index.cordis", &HashMap::new()).unwrap().html, "<main><header class=\"v2\">Hello!</header></main>");

  tw.dispose();
}

#[test]
fn reload_source_evicts_dependent_components_while_atomically_replacing_reloaded_component() {
  let service = TemplateService::new();
  let card_path = Path::new("components/card.astro");
  let wrapper_path = Path::new("components/wrapper.astro");
  let page_path = Path::new("pages/index.astro");

  let card_id = service.register_component("Card", card_path, "<div class=\"card\">v1</div>", PropSchema::new()).expect("register Card").id();
  let wrapper_id = service.register_component("Wrapper", wrapper_path, "<section><Card /></section>", PropSchema::new()).expect("register Wrapper").id();
  service.register_template(page_path, "<main><Card /></main>").expect("register page");

  {
    let cache = service.cache();
    cache.write().unwrap().add_dependency(wrapper_id, card_id);
  }

  let (outcome, invalidated) = {
    let cache = service.cache();
    cache.write().unwrap().reload_source(card_path, "<div class=\"card\">v2</div>").expect("reload Card")
  };

  assert!(matches!(outcome, CacheUpdateOutcome::Compiled { .. }));
  assert_eq!(invalidated.first(), Some(&card_id));
  assert!(invalidated.contains(&wrapper_id));

  let ctx = service.render_context();
  assert!(ctx.components.get("Card").is_some(), "reloaded Card component must remain registered");
  assert!(ctx.components.get("Wrapper").is_some(), "dependent Wrapper component must be atomically recompiled and retained");
  assert_eq!(service.render(page_path, &HashMap::new()).unwrap().html, "<main><div class=\"card\">v2</div></main>");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_reload_source_never_drops_registered_component() {
  use std::sync::Barrier;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::thread;

  let service = Arc::new(TemplateService::new());
  let card_path = Path::new("components/card.astro");
  let page_path = Path::new("pages/index.astro");

  service.register_component("Card", card_path, "<div class=\"card\">v0</div>", PropSchema::new()).expect("register Card");
  service.register_template(page_path, "<main><Card /></main>").expect("register page");

  let reader_count = 4;
  let reload_iterations = 200;
  let barrier = Arc::new(Barrier::new(reader_count + 1));
  let done = Arc::new(AtomicBool::new(false));
  let total_renders = Arc::new(AtomicUsize::new(0));
  let observed_updated = Arc::new(AtomicBool::new(false));

  let mut handles = Vec::with_capacity(reader_count);
  for _ in 0..reader_count {
    let svc = Arc::clone(&service);
    let bar = Arc::clone(&barrier);
    let done_flag = Arc::clone(&done);
    let renders = Arc::clone(&total_renders);
    let updated_flag = Arc::clone(&observed_updated);

    handles.push(thread::spawn(move || {
      let props = HashMap::new();
      bar.wait();
      while !done_flag.load(Ordering::Acquire) {
        let response = svc.render("pages/index.astro", &props).expect("concurrent render must never observe a missing Card component");
        assert!(response.html.starts_with("<main><div class=\"card\">v") && response.html.ends_with("</div></main>"), "unexpected rendered HTML: {}", response.html);
        if response.html != "<main><div class=\"card\">v0</div></main>" {
          updated_flag.store(true, Ordering::Release);
        }
        renders.fetch_add(1, Ordering::Relaxed);
      }
    }));
  }

  barrier.wait();
  for version in 1..=reload_iterations {
    let source = format!("<div class=\"card\">v{version}</div>");
    let cache = service.cache();
    let (outcome, invalidated) = cache.write().unwrap().reload_source(card_path, &source).expect("reload card.astro");
    assert!(matches!(outcome, CacheUpdateOutcome::Compiled { .. }));
    assert_eq!(invalidated.len(), 1);
  }

  done.store(true, Ordering::Release);
  for handle in handles {
    handle.join().expect("reader thread must not panic");
  }

  assert!(total_renders.load(Ordering::Relaxed) > 0, "reader threads must execute renders during reloads");
  assert!(observed_updated.load(Ordering::Acquire), "reader threads must observe updated Card output during concurrent reloads");

  let final_render = service.render(page_path, &HashMap::new()).expect("final render after reloads");
  assert_eq!(final_render.html, format!("<main><div class=\"card\">v{reload_iterations}</div></main>"));
}

#[test]
fn reload_source_atomically_recompiles_transitive_dependents_and_preserves_lkg_on_error() {
  let service = TemplateService::new();
  let leaf_path = Path::new("components/Leaf.cordis");
  let mid_path = Path::new("components/Mid.cordis");
  let page_path = Path::new("pages/Home.cordis");

  let leaf_id = service.register_component("Leaf", leaf_path, "<span>v1</span>", PropSchema::new()).expect("register Leaf").id();
  let mid_id = service.register_component("Mid", mid_path, "---\nimport Leaf from \"./Leaf.cordis\";\n---\n<div><Leaf /></div>", PropSchema::new()).expect("register Mid").id();
  let page_id = service.register_template(page_path, "---\nimport Mid from \"../components/Mid.cordis\";\n---\n<main><Mid /></main>").expect("register Home").id();

  assert_eq!(service.render(page_path, &HashMap::new()).unwrap().html, "<main><div><span>v1</span></div></main>");

  // 1. Valid edit to Leaf atomically recompiles Leaf, Mid, and Home without dropping any of them
  let (outcome, affected) = {
    let cache = service.cache();
    cache.write().unwrap().reload_source(leaf_path, "<span>v2</span>").expect("reload Leaf v2")
  };
  assert!(matches!(outcome, CacheUpdateOutcome::Compiled { .. }));
  assert!(affected.contains(&leaf_id));
  assert!(affected.contains(&mid_id));
  assert!(affected.contains(&page_id));

  {
    let cache = service.cache();
    let guard = cache.read().unwrap();
    assert!(guard.get_by_id(leaf_id).is_some());
    assert!(guard.get_by_id(mid_id).is_some());
    assert!(guard.get_by_id(page_id).is_some());
  }
  let ctx = service.render_context();
  assert!(ctx.components.get("Leaf").is_some());
  assert!(ctx.components.get("Mid").is_some());
  assert_eq!(service.render(page_path, &HashMap::new()).unwrap().html, "<main><div><span>v2</span></div></main>");

  // 2. Broken syntax edit to Leaf fails compilation and preserves last-known-good cache & registry
  let err = {
    let cache = service.cache();
    cache.write().unwrap().reload_source(leaf_path, "{#if unclosed}<span>broken</span>")
  };
  assert!(err.is_err(), "broken syntax must fail reload_source");
  {
    let cache = service.cache();
    let guard = cache.read().unwrap();
    assert!(guard.get_by_id(leaf_id).is_some());
    assert!(guard.get_by_id(mid_id).is_some());
    assert!(guard.get_by_id(page_id).is_some());
  }
  assert_eq!(service.render(page_path, &HashMap::new()).unwrap().html, "<main><div><span>v2</span></div></main>");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn watcher_preserves_last_known_good_cache_on_unreadable_and_invalid_utf8_files() {
  use cordis_fs::{Fs, MemoryFs, RemoveOptions, WatchEvent, WatchEventKind, WatchOptions, WriteOptions};
  use cordis_template::TemplateWatcher;

  let fs = Fs::new();
  let _mount = fs.mount("mem:///", Arc::new(MemoryFs::new())).expect("mount memory fs");
  fs.mkdir("mem:///templates", cordis_fs::MkdirOptions { recursive: true }).await.expect("mkdir templates");
  fs.write_file("mem:///templates/Badge.cordis", b"<em>ok-v1</em>".as_slice(), WriteOptions::default()).await.expect("write Badge");
  fs.write_file("mem:///templates/Page.cordis", b"---\nimport Badge from \"./Badge.cordis\";\n---\n<p><Badge /></p>".as_slice(), WriteOptions::default()).await.expect("write Page");

  let service = TemplateService::new();
  let badge_path = Path::new("/templates/Badge.cordis");
  let page_path = Path::new("/templates/Page.cordis");
  let badge_id = service.register_component("Badge", badge_path, "<em>ok-v1</em>", PropSchema::new()).expect("register Badge").id();
  let page_id = service.register_template(page_path, "---\nimport Badge from \"./Badge.cordis\";\n---\n<p><Badge /></p>").expect("register Page").id();

  let fs_watcher = fs.watch("mem:///templates", WatchOptions { filter: None, debounce_ms: None }).expect("fs watch");
  let badge_url = fs_watcher.url().join("/templates/Badge.cordis").unwrap();
  let (evt_tx, mut evt_rx) = tokio::sync::mpsc::unbounded_channel();
  let _tpl_watcher = TemplateWatcher::attach_with_fs(
    Arc::clone(&fs_watcher),
    fs.clone(),
    service.cache(),
    Some(Arc::new(move |evt| {
      let _ = evt_tx.send(evt);
    })),
  );

  // 1. Invalid UTF-8 bytes emit an error event with empty invalidated list and preserve LKG cache
  fs.write_file("mem:///templates/Badge.cordis", vec![0xffu8, 0xfe, 0xfd], WriteOptions::default()).await.expect("write invalid utf8");
  fs_watcher.emit_event(WatchEvent { url: badge_url.clone(), kind: WatchEventKind::Modify });
  let utf8_evt = tokio::time::timeout(std::time::Duration::from_secs(2), evt_rx.recv()).await.expect("utf8 event timeout").expect("utf8 event");
  assert!(utf8_evt.error.is_some(), "invalid UTF-8 must report error");
  assert!(utf8_evt.invalidated.is_empty(), "invalid UTF-8 must not evict cached templates");
  assert_eq!(service.render(page_path, &HashMap::new()).unwrap().html, "<p><em>ok-v1</em></p>");

  // 2. Transiently missing file emits an error event with empty invalidated list and preserves LKG
  fs.remove("mem:///templates/Badge.cordis", RemoveOptions::default()).await.expect("remove Badge");
  fs_watcher.emit_event(WatchEvent { url: badge_url.clone(), kind: WatchEventKind::Modify });
  let missing_evt = tokio::time::timeout(std::time::Duration::from_secs(2), evt_rx.recv()).await.expect("missing event timeout").expect("missing event");
  assert!(missing_evt.error.is_some(), "missing file must report error");
  assert!(missing_evt.invalidated.is_empty(), "transient read error must not evict cached templates");
  {
    let cache = service.cache();
    let guard = cache.read().unwrap();
    assert!(guard.get_by_id(badge_id).is_some());
    assert!(guard.get_by_id(page_id).is_some());
  }
  assert_eq!(service.render(page_path, &HashMap::new()).unwrap().html, "<p><em>ok-v1</em></p>");

  // 3. Writing valid content recovers cleanly and updates both Badge and Page atomically
  fs.write_file("mem:///templates/Badge.cordis", b"<em>ok-v2</em>".as_slice(), WriteOptions::default()).await.expect("write Badge v2");
  fs_watcher.emit_event(WatchEvent { url: badge_url, kind: WatchEventKind::Modify });
  let ok_evt = tokio::time::timeout(std::time::Duration::from_secs(2), evt_rx.recv()).await.expect("ok event timeout").expect("ok event");
  assert!(ok_evt.error.is_none(), "valid reload should succeed: {:?}", ok_evt.error);
  assert!(ok_evt.invalidated.contains(&badge_id));
  assert!(ok_evt.invalidated.contains(&page_id));
  assert_eq!(service.render(page_path, &HashMap::new()).unwrap().html, "<p><em>ok-v2</em></p>");
}

#[test]
fn remove_path_keeps_tombstone_for_dependents_and_prunes_when_last_dependent_drops() {
  let service = TemplateService::new();
  let dep_path = Path::new("components/Part.cordis");
  let page_path = Path::new("pages/Main.cordis");

  let dep_id = service.register_component("Part", dep_path, "<span>v1</span>", PropSchema::new()).expect("register Part").id();
  let page_id = service.register_template(page_path, "---\nimport Part from \"../components/Part.cordis\";\n---\n<main><Part /></main>").expect("register Main").id();

  // 1. Removing dep_path while Main depends on it keeps a cold tombstone with the same TemplateId
  {
    let cache = service.cache();
    let mut guard = cache.write().unwrap();
    let evicted = guard.remove_path(dep_path);
    assert!(evicted.contains(&dep_id));
    assert!(evicted.contains(&page_id));
    assert_eq!(guard.id_for_path(dep_path), Some(dep_id), "tombstone must preserve TemplateId while reverse_deps is non-empty");
    assert!(guard.get_by_path(dep_path).is_none(), "tombstone must be cold");
    assert_eq!(guard.warm_count(), 0);
  }
  assert!(service.render_context().components.get("Part").is_none(), "remove_path must evict component mapping permanently");

  // 2. Recreating dep_path via reload_source reuses dep_id and recompiles dependent Main
  {
    let cache = service.cache();
    let mut guard = cache.write().unwrap();
    let (out, affected) = guard.reload_source(dep_path, "<span>v2</span>").expect("recreate Part");
    assert_eq!(out.id(), dep_id);
    assert!(affected.contains(&dep_id));
    assert!(affected.contains(&page_id));
    assert!(guard.get_by_id(page_id).is_some(), "dependent Main must be recompiled on recreate");
  }

  // 3. Removing dep_path again and then dropping the import from Main prunes the tombstone completely
  {
    let cache = service.cache();
    let mut guard = cache.write().unwrap();
    guard.remove_path(dep_path);
    assert_eq!(guard.id_for_path(dep_path), Some(dep_id));

    guard.reload_source(page_path, "<main>no-dep</main>").expect("reload Main without import");
    assert_eq!(guard.id_for_path(dep_path), None, "tombstone must be pruned once last dependent drops");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_register_component_vs_reload_and_remove_keeps_cache_and_registry_consistent() {
  use std::sync::Barrier;
  use std::thread;

  let service = Arc::new(TemplateService::new());
  let comp_path = Path::new("components/Widget.cordis");
  let barrier = Arc::new(Barrier::new(3));

  let s1 = Arc::clone(&service);
  let b1 = Arc::clone(&barrier);
  let t1 = thread::spawn(move || {
    b1.wait();
    for i in 0..100 {
      let src = format!("<div>reg-{i}</div>");
      let _ = s1.register_component("Widget", comp_path, &src, PropSchema::new());
    }
  });

  let s2 = Arc::clone(&service);
  let b2 = Arc::clone(&barrier);
  let t2 = thread::spawn(move || {
    b2.wait();
    for i in 0..100 {
      let cache = s2.cache();
      let mut guard = cache.write().unwrap();
      if i % 3 == 0 {
        guard.remove_path(comp_path);
      } else {
        let _ = guard.reload_source(comp_path, &format!("<div>rel-{i}</div>"));
      }
    }
  });

  barrier.wait();
  t1.join().expect("register thread");
  t2.join().expect("reload/remove thread");

  // After quiescence, if Widget is registered in ComponentLibrary, its template hash must match TemplateCache.
  let cached = service.get_by_path(comp_path);
  let registered = service.render_context().components.get("Widget").cloned();
  match (cached, registered) {
    (Some(c), Some(r)) => assert_eq!(c.hash, r.hash, "ComponentRegistryLink must never hold a stale template relative to TemplateCache"),
    (None, Some(_)) => panic!("ComponentRegistryLink holds Widget after TemplateCache removed it"),
    _ => {}
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn watcher_handles_remove_dir_and_root_any_overflow_in_async_and_sync_modes() {
  use std::time::Duration;

  use cordis_fs::{Fs, MemoryFs, MkdirOptions, WatchEvent, WatchEventKind, WatchOptions};
  use cordis_template::TemplateWatcher;

  let fs = Fs::new();
  let _mount = fs.mount("mem:///", Arc::new(MemoryFs::new())).expect("mount memory fs");
  fs.mkdir("mem:///templates/sub", MkdirOptions { recursive: true }).await.expect("mkdir sub");

  // 1. Async mode (attach_with_fs): RemoveDir removes prefix only; non-template Any ignored; root Any overflows all
  let service = TemplateService::new();
  let sub_a = Path::new("/templates/sub/A.cordis");
  let sub_b = Path::new("/templates/sub/B.cordis");
  let keep = Path::new("/templates/Keep.cordis");
  let id_a = service.register_template(sub_a, "<p>a</p>").unwrap().id();
  let id_b = service.register_template(sub_b, "<p>b</p>").unwrap().id();
  let id_keep = service.register_template(keep, "<p>keep</p>").unwrap().id();

  let fs_watcher = fs.watch("mem:///templates", WatchOptions { filter: None, debounce_ms: None }).expect("fs watch");
  let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
  let tw = TemplateWatcher::attach_with_fs(
    Arc::clone(&fs_watcher),
    fs.clone(),
    service.cache(),
    Some(Arc::new(move |ev| {
      let _ = tx.send(ev);
    })),
  );

  // RemoveDir on /templates/sub invalidates and removes A and B while keeping Keep
  let sub_url = fs_watcher.url().join("/templates/sub").unwrap();
  fs_watcher.emit_event(WatchEvent { url: sub_url, kind: WatchEventKind::RemoveDir });
  let dir_ev = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.expect("remove dir timeout").expect("channel");
  assert_eq!(dir_ev.kind, WatchEventKind::RemoveDir);
  assert!(dir_ev.invalidated.contains(&id_a));
  assert!(dir_ev.invalidated.contains(&id_b));
  assert!(!dir_ev.invalidated.contains(&id_keep));
  assert!(service.get_by_path(sub_a).is_none());
  assert!(service.get_by_path(sub_b).is_none());
  assert!(service.get_by_path(keep).is_some());

  // Non-template Any event is ignored, then root Any triggers full cache invalidation
  let txt_url = fs_watcher.url().join("/templates/notes.txt").unwrap();
  fs_watcher.emit_event(WatchEvent { url: txt_url, kind: WatchEventKind::Any });
  fs_watcher.emit_event(WatchEvent { url: fs_watcher.url().clone(), kind: WatchEventKind::Any });
  let ov_ev = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.expect("overflow timeout").expect("channel");
  assert_eq!(ov_ev.kind, WatchEventKind::Any);
  assert!(ov_ev.invalidated.contains(&id_keep));
  assert!(service.get_by_path(keep).is_none());
  tw.dispose();

  // 2. Sync mode (attach): RemoveDir and root Any overflow invalidate immediately
  let sync_service = TemplateService::new();
  let sync_sub = Path::new("/templates/sub/C.cordis");
  let sync_keep = Path::new("/templates/Keep2.cordis");
  let id_c = sync_service.register_template(sync_sub, "<p>c</p>").unwrap().id();
  let id_k2 = sync_service.register_template(sync_keep, "<p>k2</p>").unwrap().id();

  let sync_watcher = fs.watch("mem:///templates", WatchOptions { filter: None, debounce_ms: None }).expect("sync fs watch");
  let events = Arc::new(std::sync::Mutex::new(Vec::new()));
  let ev_sink = Arc::clone(&events);
  let sync_tw = TemplateWatcher::attach(
    Arc::clone(&sync_watcher),
    sync_service.cache(),
    Some(Arc::new(move |ev| {
      ev_sink.lock().unwrap().push(ev);
    })),
  );

  sync_watcher.emit_event(WatchEvent { url: sync_watcher.url().join("/templates/sub").unwrap(), kind: WatchEventKind::RemoveDir });
  assert!(sync_service.get_by_path(sync_sub).is_none());
  assert!(sync_service.get_by_path(sync_keep).is_some());

  sync_watcher.emit_event(WatchEvent { url: sync_watcher.url().clone(), kind: WatchEventKind::Any });
  assert!(sync_service.get_by_path(sync_keep).is_none());

  let recorded = events.lock().unwrap();
  assert_eq!(recorded.len(), 2);
  assert!(recorded[0].invalidated.contains(&id_c));
  assert!(recorded[1].invalidated.contains(&id_k2));
  sync_tw.dispose();
}
