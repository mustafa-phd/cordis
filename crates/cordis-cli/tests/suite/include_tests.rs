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

#[tokio::test]
async fn optional_fs_inject_starts_when_absent_confines_when_present_and_fails_closed_on_malformed_spec() {
  use std::sync::Mutex;
  use std::sync::atomic::{AtomicUsize, Ordering};

  use cordis_fs::{Fs, FsProvider, LocalFs, PathInput};
  use url::Url;

  let ws = TempWorkspace::new("opt-fs-inject");
  let allowed_dir = ws.0.path().join("sandbox");
  let outside_dir = ws.0.path().join("outside");
  std::fs::create_dir_all(&allowed_dir).unwrap();
  std::fs::create_dir_all(&outside_dir).unwrap();
  std::fs::write(allowed_dir.join("ok.txt"), "inside-sandbox").unwrap();
  std::fs::write(outside_dir.join("secret.txt"), "outside-secret").unwrap();

  let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();
  let ok_file_url = Url::from_file_path(allowed_dir.join("ok.txt")).unwrap();
  let secret_file_url = Url::from_file_path(outside_dir.join("secret.txt")).unwrap();

  ws.write("cordis.yml", &format!("- id: reader\n  name: fs-probe\n  inject:\n    std:fs:\n      required: false\n      root: \"{}\"\n", allowed_url));

  // 1. When `std:fs` is NOT provided on the Context, component still starts cleanly and gets None.
  let observed_absent: Arc<Mutex<Option<bool>>> = Arc::new(Mutex::new(None));
  let obs_abs_c = Arc::clone(&observed_absent);
  let comps_absent = ComponentMap::new();
  comps_absent.register(
    "fs-probe",
    Component::new(move |c| {
      *obs_abs_c.lock().unwrap() = Some(c.get_service::<Fs>().is_some());
      Ok(EffectOutput::None)
    }),
  );

  let ctx_absent = Context::new();
  let (cfg_fs_absent, _m1) = ws.fs();
  let inc_absent = Include::start(ctx_absent.clone(), cfg_fs_absent, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps_absent).await.expect("start without std:fs");
  inc_absent.settle().await.expect("settle without std:fs");
  assert_eq!(*observed_absent.lock().unwrap(), Some(false), "optional std:fs component must start when std:fs is absent");
  inc_absent.dispose().await.expect("dispose absent");
  ctx_absent.fiber().dispose().await.unwrap();

  // 2. When `std:fs` IS provided, access is confined to the declared root.
  type FsProbeOutcomes = (Result<String, String>, Result<String, String>);
  let outcomes: Arc<Mutex<Option<FsProbeOutcomes>>> = Arc::new(Mutex::new(None));
  let out_c = Arc::clone(&outcomes);
  let ok_url_c = ok_file_url.to_string();
  let secret_url_c = secret_file_url.to_string();
  let comps_present = ComponentMap::new();
  comps_present.register(
    "fs-probe",
    Component::with_config_async::<ConfigValue, _>(move |c, _| {
      let out_c = Arc::clone(&out_c);
      let ok_url_c = ok_url_c.clone();
      let secret_url_c = secret_url_c.clone();
      Box::pin(async move {
        let scoped_fs = c.get_service::<Fs>().expect("std:fs should resolve when provided");
        let fs_svc = Fs::from_scoped(&scoped_fs).expect("apply resolved FsIntercept");
        let inside = fs_svc.read_text(PathInput::from(ok_url_c.as_str()), None).await.map_err(|e| e.to_string());
        let outside = fs_svc.read_text(PathInput::from(secret_url_c.as_str()), None).await.map_err(|e| e.to_string());
        *out_c.lock().unwrap() = Some((inside, outside));
        Ok(EffectOutput::None)
      })
    }),
  );

  let ctx_present = Context::new();
  let host_fs = Arc::new(Fs::new());
  let _host_mount = host_fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
  let _prov_fs = ctx_present.provide(Arc::clone(&host_fs)).unwrap();

  let (cfg_fs_present, _m2) = ws.fs();
  let inc_present = Include::start(ctx_present.clone(), cfg_fs_present, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps_present).await.expect("start with std:fs");
  inc_present.settle().await.expect("settle with std:fs");

  let (inside_res, outside_res) = outcomes.lock().unwrap().clone().expect("probe must have executed");
  assert_eq!(inside_res.expect("read inside optional std:fs root must succeed"), "inside-sandbox");
  assert!(outside_res.is_err(), "read outside optional std:fs root must be denied, got: {outside_res:?}");

  inc_present.dispose().await.expect("dispose present");
  ctx_present.fiber().dispose().await.unwrap();

  // 3. Malformed optional std:fs confinement specs must fail closed during configuration parsing.
  let ran = Arc::new(AtomicUsize::new(0));
  for (case, bad_yml) in [
    ("bad-opt-fs-perm", "- id: c1\n  name: probe\n  inject:\n    std:fs:\n      required: false\n      permissions: bogus_perm\n"),
    ("bad-opt-fs-empty-root", "- id: c1\n  name: probe\n  inject:\n    std:fs:\n      required: false\n      root: \"\"\n"),
    ("bad-opt-fs-root-type", "- id: c1\n  name: probe\n  inject:\n    std:fs:\n      required: false\n      root: 123\n"),
  ] {
    ran.store(0, Ordering::SeqCst);
    let ran_c = Arc::clone(&ran);
    let comps = ComponentMap::new();
    comps.register(
      "probe",
      Component::new(move |_| {
        ran_c.fetch_add(1, Ordering::SeqCst);
        Ok(EffectOutput::None)
      }),
    );
    let yml_name = format!("{case}.yml");
    ws.write(&yml_name, bad_yml);
    let (cfg_fs, _m) = ws.fs();
    let ctx = Context::new();
    let failed = match Include::start(ctx.clone(), cfg_fs, IncludeConfig { path: yml_name, ..Default::default() }, comps).await {
      Ok(inc) => {
        let res = inc.settle().await;
        let _ = inc.dispose().await;
        res.is_err()
      }
      Err(_) => true,
    };
    assert!(failed, "{case}: malformed optional std:fs confinement must fail closed");
    assert_eq!(ran.load(Ordering::SeqCst), 0, "{case}: component must not run when optional std:fs confinement is invalid");
    ctx.fiber().dispose().await.unwrap();
  }
}

#[tokio::test]
async fn bare_optional_inject_objects_remain_valid_via_optional_name() {
  use std::sync::Mutex;

  use cordis_fs::{Fs, FsProvider, LocalFs, PathInput};
  use url::Url;

  let ws = TempWorkspace::new("bare-opt-inject");
  let fpath = ws.0.path().join("hello.txt");
  std::fs::write(&fpath, "hello-bare").unwrap();
  let furl = Url::from_file_path(&fpath).unwrap();

  ws.write(
    "cordis.yml", r#"
- id: c1
  name: bare-probe
  inject:
    std:fs:
      required: false
    std:template:
      required: false
    custom:svc:
      required: false
"#,
  );

  // 1. Starts cleanly when all optional services are absent.
  let seen_absent: Arc<Mutex<Option<(bool, bool)>>> = Arc::new(Mutex::new(None));
  let sa_c = Arc::clone(&seen_absent);
  let comps1 = ComponentMap::new();
  comps1.register(
    "bare-probe",
    Component::new(move |c| {
      *sa_c.lock().unwrap() = Some((c.get_service::<Fs>().is_some(), c.get_named::<u32>("custom:svc").is_some()));
      Ok(EffectOutput::None)
    }),
  );
  let ctx1 = Context::new();
  let (cfg_fs1, _m1) = ws.fs();
  let inc1 = Include::start(ctx1.clone(), cfg_fs1, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps1).await.expect("start bare optional absent");
  inc1.settle().await.expect("settle bare optional absent");
  assert_eq!(*seen_absent.lock().unwrap(), Some((false, false)));
  inc1.dispose().await.expect("dispose absent");
  ctx1.fiber().dispose().await.unwrap();

  // 2. When services are present, bare `{ required: false }` resolves them without inventing empty confinement metadata.
  let seen_present: Arc<Mutex<Option<(String, u32)>>> = Arc::new(Mutex::new(None));
  let sp_c = Arc::clone(&seen_present);
  let furl_c = furl.to_string();
  let comps2 = ComponentMap::new();
  comps2.register(
    "bare-probe",
    Component::with_config_async::<ConfigValue, _>(move |c, _| {
      let sp_c = Arc::clone(&sp_c);
      let furl_c = furl_c.clone();
      Box::pin(async move {
        let scoped_fs = c.get_service::<Fs>().expect("std:fs present");
        assert!(scoped_fs.resolve_intercept().is_unrestricted(), "bare optional std:fs must not invent confinement metadata");
        let fs_svc = Fs::from_scoped(&scoped_fs).expect("apply unrestricted FsIntercept");
        let text = fs_svc.read_text(PathInput::from(furl_c.as_str()), None).await.expect("unconfined bare optional std:fs must read");
        let custom = *c.get_named::<u32>("custom:svc").expect("custom:svc present");
        *sp_c.lock().unwrap() = Some((text, custom));
        Ok(EffectOutput::None)
      })
    }),
  );
  let ctx2 = Context::new();
  let host_fs = Arc::new(Fs::new());
  let _hm = host_fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
  let _pfs = ctx2.provide(Arc::clone(&host_fs)).unwrap();
  let _pc = ctx2.provide_named("custom:svc", Arc::new(99u32)).unwrap();

  let (cfg_fs2, _m2) = ws.fs();
  let inc2 = Include::start(ctx2.clone(), cfg_fs2, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps2).await.expect("start bare optional present");
  inc2.settle().await.expect("settle bare optional present");
  assert_eq!(*seen_present.lock().unwrap(), Some(("hello-bare".into(), 99)));
  inc2.dispose().await.expect("dispose present");
  ctx2.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn declarative_loader_reconciles_postcard_plan_by_id() {
  use cordis_cli::runtime::include::{DeclarativeLoader, PlanEntry, decode_plan, encode_plan};

  let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let comps = ComponentMap::new();
  let l1 = Arc::clone(&log);
  comps.register(
    "say",
    Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
      let msg = cfg.as_str().unwrap_or("").to_owned();
      l1.lock().unwrap().push(format!("start:{msg}"));
      let l2 = Arc::clone(&l1);
      let _sub = ctx.fiber().on_update(move |next, _| {
        let l2 = Arc::clone(&l2);
        Box::pin(async move {
          let v = next.downcast::<ConfigValue>().unwrap();
          l2.lock().unwrap().push(format!("update:{}", v.as_str().unwrap_or("")));
          Ok(())
        })
      })?;
      Ok(EffectOutput::None)
    }),
  );

  let ctx = Context::new();
  let loader = DeclarativeLoader::new(ctx.clone(), comps);
  let plan = vec![
    PlanEntry::from_config("a", "say", &ConfigValue::String("one".into())).unwrap().in_realm("std:text", "r1"),
    PlanEntry::from_config("b", "say", &ConfigValue::String("two".into())).unwrap().in_realm("std:text", "r2"),
  ];
  let wire = encode_plan(&plan).expect("encode postcard plan");
  assert_eq!(decode_plan(&wire).expect("decode postcard plan"), plan);

  let r1 = loader.apply(plan).await;
  assert_eq!(r1.started, vec!["a", "b"]);
  assert!(r1.failed.is_empty());

  let mut missing = PlanEntry::from_config("d", "missing", &ConfigValue::Null).unwrap();
  missing.plugin = "no-such-plugin".into();
  let dup = PlanEntry::from_config("a", "say", &ConfigValue::String("dup".into())).unwrap();
  let r2 = loader
    .apply(vec![
      PlanEntry::from_config("a", "say", &ConfigValue::String("one".into())).unwrap().in_realm("std:text", "r1"),
      PlanEntry::from_config("b", "say", &ConfigValue::String("updated".into())).unwrap().in_realm("std:text", "r2"),
      dup,
      missing,
    ])
    .await;
  assert_eq!(r2.unchanged, vec!["a"]);
  assert_eq!(r2.updated, vec!["b"]);
  assert_eq!(r2.failed.len(), 2);
  assert!(loader.fiber("b").is_some());

  let r3 = loader.apply(Vec::new()).await;
  assert_eq!(r3.stopped.len(), 2);
  assert!(loader.fiber("a").is_none());
  assert!(loader.fiber("b").is_none());
  ctx.fiber().dispose().await.unwrap();
}
