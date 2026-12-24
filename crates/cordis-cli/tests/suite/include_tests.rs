use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use cordis_cli::runtime::include::{ComponentMap, ConfigValue, Include, IncludeConfig, IncludeError, is_native_dynamic_library, parse_fs_intercept};
use cordis_core::{Component, Context, EffectOutput};
use cordis_fs::{Fs, FsProvider, LocalFs, MountGuard};
use url::Url;

fn obj(entries: impl IntoIterator<Item = (&'static str, ConfigValue)>) -> ConfigValue {
  ConfigValue::object(entries.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Vec<_>>())
}

struct TempWorkspace(crate::common::TempDir);

impl TempWorkspace {
  fn new(prefix: &str) -> Self {
    Self(crate::common::TempDir::new(&format!("include-{prefix}")))
  }

  fn write(&self, rel: &str, content: &str) {
    let p = self.0.path().join(rel);
    if let Some(parent) = p.parent() {
      std::fs::create_dir_all(parent).expect("create parent");
    }
    std::fs::write(p, content).expect("write file");
  }

  fn fs(&self) -> (Fs, MountGuard) {
    let url = Url::from_directory_path(self.0.path()).expect("dir url");
    let fs = Fs::with_base_url(url).expect("fs with base");
    let guard = fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).expect("mount local fs");
    (fs, guard)
  }
}

#[tokio::test]
async fn loads_yaml_overlays_env_and_refreshes() {
  let ws = TempWorkspace::new("yaml-ov");
  ws.write(
    "cordis.yml", r#"
- id: app
  name: echo
  config:
    msg: "hello-${WHO}"
    port: 8080
"#,
  );
  ws.write(
    "cordis.dev.yml", r#"
- id: app
  config:
    port: 9090
"#,
  );

  let ctx = Context::new();
  let seen = Arc::new(Mutex::new(Vec::<(String, i64)>::new()));
  let seen_c = Arc::clone(&seen);
  let comps = ComponentMap::new();
  comps.register(
    "echo",
    Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
      let record = |c: &ConfigValue, s: &Arc<Mutex<Vec<(String, i64)>>>| {
        let msg = c.get("msg").and_then(ConfigValue::as_str).unwrap_or("").to_owned();
        let port = match c.get("port") {
          Some(ConfigValue::Int(n)) => *n,
          _ => 0,
        };
        s.lock().unwrap().push((msg, port));
      };
      record(&cfg, &seen_c);
      let sc = Arc::clone(&seen_c);
      let _ = ctx.fiber().on_update(move |next, _| {
        let sc = Arc::clone(&sc);
        Box::pin(async move {
          if let Ok(c) = next.downcast::<ConfigValue>() {
            record(&c, &sc);
          }
          Ok(())
        })
      });
      Ok(EffectOutput::None)
    }),
  );

  let mut env1 = HashMap::new();
  env1.insert("WHO".into(), "world".into());
  let (fs, _mount) = ws.fs();
  let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.yml".into(), mode: Some("dev".into()), ..Default::default() }.with_env(Arc::new(env1)), comps).await.expect("start include");
  inc.settle().await.expect("settle");
  inc.verify_ledger().expect("ledger valid");
  assert_eq!(inc.watched_urls().len(), 4);
  assert_eq!(inc.children().len(), 1);
  assert_eq!(*seen.lock().unwrap(), vec![("hello-world".into(), 9090)]);

  let mut env2 = HashMap::new();
  env2.insert("WHO".into(), "cordis".into());
  inc.refresh_with_env(Arc::new(env2)).await.expect("refresh with new env");
  inc.settle().await.expect("settle after refresh");
  assert_eq!(*seen.lock().unwrap(), vec![("hello-world".into(), 9090), ("hello-cordis".into(), 9090),]);
  inc.dispose().await.expect("dispose");
}

#[tokio::test]
async fn loads_json_reloads_on_file_edit_and_supports_initial_fallback() {
  let ws = TempWorkspace::new("json-reload");
  let ctx = Context::new();
  let seen = Arc::new(Mutex::new(Vec::<i64>::new()));
  let seen_c = Arc::clone(&seen);
  let comps = ComponentMap::new();
  comps.register(
    "counter",
    Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
      let record = |c: &ConfigValue, s: &Arc<Mutex<Vec<i64>>>| {
        if let Some(ConfigValue::Int(n)) = c.get("count") {
          s.lock().unwrap().push(*n);
        }
      };
      record(&cfg, &seen_c);
      let sc = Arc::clone(&seen_c);
      let _ = ctx.fiber().on_update(move |next, _| {
        let sc = Arc::clone(&sc);
        Box::pin(async move {
          if let Ok(c) = next.downcast::<ConfigValue>() {
            record(&c, &sc);
          }
          Ok(())
        })
      });
      Ok(EffectOutput::None)
    }),
  );

  let initial = vec![obj([("id", ConfigValue::String("n1".into())), ("name", ConfigValue::String("counter".into())), ("config", obj([("count", ConfigValue::Int(1))]))])];

  let (fs, _mount) = ws.fs();
  let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.json".into(), initial: Some(initial), ..Default::default() }, comps).await.expect("start with initial json fallback");
  inc.settle().await.expect("settle");
  assert!(!ws.0.path().join("cordis.json").exists());
  assert_eq!(*seen.lock().unwrap(), vec![1]);

  ws.write("cordis.json", "[{\"id\":\"n1\",\"name\":\"counter\",\"config\":{\"count\":2}}]\n");
  inc.refresh().await.expect("refresh after json created");
  inc.settle().await.expect("settle after refresh");
  inc.verify_ledger().expect("ledger after read");
  assert_eq!(*seen.lock().unwrap(), vec![1, 2]);
  assert_eq!(inc.effective_tree().len(), 1);

  inc.dispose().await.expect("dispose");
}

#[tokio::test]
async fn errors_on_missing_file_and_rejects_native_dylib() {
  let ws = TempWorkspace::new("err-event");
  let ctx = Context::new();

  let (fs, _mount) = ws.fs();
  let err = Include::start(ctx, fs, IncludeConfig { path: "missing.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("missing file must error");
  assert!(matches!(err, IncludeError::NotFound(_)), "got: {err:?}");

  assert!(is_native_dynamic_library("plugin.so"));
  assert!(is_native_dynamic_library("plugin.dll"));
  assert!(is_native_dynamic_library("plugin.dylib"));
  assert!(!is_native_dynamic_library("plugin.wasm"));
}

#[tokio::test]
async fn supports_isolate_realms_and_fs_intercept_parsing() {
  let ws = TempWorkspace::new("isolate");
  ws.write(
    "cordis.yml", r#"
- id: iso1
  name: probe
  isolate:
    svc: true
- id: iso2
  name: probe
  isolate:
    svc: shared_realm
- id: iso3
  name: probe
  isolate:
    svc: shared_realm
"#,
  );

  let ctx = Context::new();
  let realms = Arc::new(Mutex::new(Vec::new()));
  let r_c = Arc::clone(&realms);
  let comps = ComponentMap::new();
  comps.register(
    "probe",
    Component::new(move |c| {
      r_c.lock().unwrap().push(c.realm_of("svc"));
      Ok(EffectOutput::None)
    }),
  );

  let (fs, _mount) = ws.fs();
  let inc = Include::start(ctx.clone(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps).await.expect("start isolate");
  inc.settle().await.expect("settle");

  let recorded = realms.lock().unwrap().clone();
  assert_eq!(recorded.len(), 3);
  let root_realm = ctx.root().realm_of("svc");
  assert_ne!(recorded[0], root_realm);
  assert_eq!(recorded[1], recorded[2]);
  assert_ne!(recorded[0], recorded[1]);

  // Verify std:fs intercept parsing
  let fs_cfg = parse_fs_intercept(&ConfigValue::String("file:///tmp/sub".into())).expect("valid fs intercept");
  assert!(fs_cfg.base_url().is_some());

  inc.dispose().await.expect("dispose");
}

#[tokio::test]
async fn children_order_stays_in_sync_across_reorders_and_mid_list_insertions() {
  let ws = TempWorkspace::new("children-order");
  ws.write(
    "cordis.yml", r#"
- id: a
  name: item
- id: b
  name: item
- id: c
  name: item
"#,
  );

  let ctx = Context::new();
  let comps = ComponentMap::new();
  comps.register("item", Component::new(|_| Ok(EffectOutput::None)));

  let (fs, _mount) = ws.fs();
  let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps).await.expect("start include");
  inc.settle().await.expect("settle");

  let initial = inc.children();
  let initial_ids: Vec<&str> = initial.iter().map(|(id, _)| id.as_str()).collect();
  assert_eq!(initial_ids, vec!["a", "b", "c"]);
  let fiber_ids: HashMap<String, _> = initial.iter().map(|(id, f)| (id.clone(), f.id())).collect();

  // 1. Pure sibling reorder (zero GroupActions) updates children() order without recreating fibers.
  ws.write(
    "cordis.yml", r#"
- id: c
  name: item
- id: a
  name: item
- id: b
  name: item
"#,
  );
  inc.refresh().await.expect("refresh reorder");
  inc.settle().await.expect("settle reorder");

  let reordered = inc.children();
  let reordered_ids: Vec<&str> = reordered.iter().map(|(id, _)| id.as_str()).collect();
  assert_eq!(reordered_ids, vec!["c", "a", "b"]);
  for (id, f) in &reordered {
    assert_eq!(fiber_ids.get(id), Some(&f.id()), "pure reorder must preserve existing fiber for {id}");
  }

  // 2. Mid-list insertion places the new sibling at its declared position instead of appending at the end.
  ws.write(
    "cordis.yml", r#"
- id: c
  name: item
- id: d
  name: item
- id: a
  name: item
- id: b
  name: item
"#,
  );
  inc.refresh().await.expect("refresh mid-list insert");
  inc.settle().await.expect("settle mid-list insert");

  let inserted = inc.children();
  let inserted_ids: Vec<&str> = inserted.iter().map(|(id, _)| id.as_str()).collect();
  assert_eq!(inserted_ids, vec!["c", "d", "a", "b"]);

  inc.dispose().await.expect("dispose");
}

#[tokio::test]
async fn include_watch_recovers_from_truncated_mid_write_yaml() {
  use std::time::Duration;

  let ws = TempWorkspace::new("watch-mid-write");
  ws.write("cordis.yml", "- id: app\n  name: counter\n  config:\n    count: 1\n");

  let ctx = Context::new();
  let latest = Arc::new(Mutex::new(0i64));
  let updated = Arc::new(tokio::sync::Notify::new());
  let updated_c = Arc::clone(&updated);
  let latest_c = Arc::clone(&latest);
  let comps = ComponentMap::new();
  comps.register(
    "counter",
    Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
      if let Some(ConfigValue::Int(n)) = cfg.get("count") {
        *latest_c.lock().unwrap() = *n;
      }
      let lc = Arc::clone(&latest_c);
      let notify = Arc::clone(&updated_c);
      let _ = ctx.fiber().on_update(move |next, _| {
        let lc = Arc::clone(&lc);
        let notify = Arc::clone(&notify);
        Box::pin(async move {
          if let Ok(c) = next.downcast::<ConfigValue>()
            && let Some(ConfigValue::Int(n)) = c.get("count")
          {
            *lc.lock().unwrap() = *n;
            notify.notify_waiters();
          }
          Ok(())
        })
      });
      Ok(EffectOutput::None)
    }),
  );

  let (fs, _mount) = ws.fs();
  let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.yml".into(), watch: true, ..Default::default() }, comps).await.expect("start watch include");
  inc.settle().await.expect("settle");
  assert_eq!(*latest.lock().unwrap(), 1);

  // Simulate a truncated mid-write followed by valid YAML without raw sleeps.
  let notified = updated.notified();
  ws.write("cordis.yml", "- id: app\n  name: [unterminated");
  tokio::task::yield_now().await;
  ws.write("cordis.yml", "- id: app\n  name: counter\n  config:\n    count: 2\n");

  tokio::time::timeout(Duration::from_secs(4), async {
    tokio::pin!(notified);
    let mut retry = tokio::time::interval(Duration::from_millis(80));
    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    retry.tick().await;
    loop {
      if *latest.lock().unwrap() == 2 {
        return;
      }
      tokio::select! {
        _ = notified.as_mut() => {
          notified.set(updated.notified());
        }
        _ = retry.tick() => {
          ws.write("cordis.yml", "- id: app\n  name: [unterminated");
          tokio::task::yield_now().await;
          ws.write("cordis.yml", "- id: app\n  name: counter\n  config:\n    count: 2\n");
        }
      }
    }
  })
  .await
  .expect("Include watcher must recover from transient mid-write truncated YAML");

  inc.dispose().await.expect("dispose");
}

#[tokio::test]
async fn include_watch_reconciles_atomic_temp_file_rename() {
  use std::time::Duration;

  let ws = TempWorkspace::new("watch-atomic-rename");
  ws.write("cordis.yml", "- id: app\n  name: counter\n  config:\n    count: 10\n");

  let ctx = Context::new();
  let latest = Arc::new(Mutex::new(0i64));
  let updated = Arc::new(tokio::sync::Notify::new());
  let updated_c = Arc::clone(&updated);
  let latest_c = Arc::clone(&latest);
  let comps = ComponentMap::new();
  comps.register(
    "counter",
    Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
      if let Some(ConfigValue::Int(n)) = cfg.get("count") {
        *latest_c.lock().unwrap() = *n;
      }
      let lc = Arc::clone(&latest_c);
      let notify = Arc::clone(&updated_c);
      let _ = ctx.fiber().on_update(move |next, _| {
        let lc = Arc::clone(&lc);
        let notify = Arc::clone(&notify);
        Box::pin(async move {
          if let Ok(c) = next.downcast::<ConfigValue>()
            && let Some(ConfigValue::Int(n)) = c.get("count")
          {
            *lc.lock().unwrap() = *n;
            notify.notify_waiters();
          }
          Ok(())
        })
      });
      Ok(EffectOutput::None)
    }),
  );

  let (fs, _mount) = ws.fs();
  let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.yml".into(), watch: true, ..Default::default() }, comps).await.expect("start watch include");
  inc.settle().await.expect("settle");
  assert_eq!(*latest.lock().unwrap(), 10);

  let notified = updated.notified();
  let tmp_path = ws.0.path().join("cordis.yml.tmp");
  let dst_path = ws.0.path().join("cordis.yml");
  std::fs::write(&tmp_path, "- id: app\n  name: counter\n  config:\n    count: 20\n").unwrap();
  std::fs::rename(&tmp_path, &dst_path).unwrap();

  tokio::time::timeout(Duration::from_secs(4), async {
    tokio::pin!(notified);
    let mut retry = tokio::time::interval(Duration::from_millis(80));
    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    retry.tick().await;
    loop {
      if *latest.lock().unwrap() == 20 {
        return;
      }
      tokio::select! {
        _ = notified.as_mut() => {
          notified.set(updated.notified());
        }
        _ = retry.tick() => {
          std::fs::write(&tmp_path, "- id: app\n  name: counter\n  config:\n    count: 20\n").unwrap();
          std::fs::rename(&tmp_path, &dst_path).unwrap();
        }
      }
    }
  })
  .await
  .expect("Include watcher must reconcile atomic temp-file rename replacement");

  inc.dispose().await.expect("dispose");
}

#[tokio::test]
async fn include_watch_dispose_during_confirmation_window_exits_promptly() {
  use std::time::Duration;

  let ws = TempWorkspace::new("watch-dispose-confirm");
  ws.write("cordis.yml", "- id: app\n  name: item\n");

  let ctx = Context::new();
  let comps = ComponentMap::new();
  comps.register("item", Component::new(|_| Ok(EffectOutput::None)));

  let (fs, _mount) = ws.fs();
  let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.yml".into(), watch: true, ..Default::default() }, comps).await.expect("start watch include");
  inc.settle().await.expect("settle");

  // Trigger a watch event that enters the retry/confirmation window, then immediately dispose.
  ws.write("cordis.yml", "- id: app\n  name: [broken");
  tokio::task::yield_now().await;

  tokio::time::timeout(Duration::from_millis(500), inc.dispose()).await.expect("dispose must exit promptly during active retry/confirmation window").expect("dispose ok");
}
