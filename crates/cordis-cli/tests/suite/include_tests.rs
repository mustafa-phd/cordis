use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::common::{TempDir, obj};
use cordis_cli::runtime::include::{ComponentMap, ConfigValue, Include, IncludeConfig, IncludeError, parse_fs_intercept};
use cordis_core::{Component, Context, EffectOutput};
use cordis_package_wasm::wasm_policy::is_forbidden_native_extension;

#[tokio::test]
async fn loads_yaml_overlays_env_and_refreshes() {
  let ws = TempDir::new("yaml-ov");
  ws.write_file(
    "cordis.yml", r#"
- id: app
  name: echo
  config:
    msg: "hello-${WHO}"
    port: 8080
"#,
  );
  ws.write_file(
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
  let (fs, _mount) = ws.local_fs();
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
  let ws = TempDir::new("json-reload");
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

  let (fs, _mount) = ws.local_fs();
  let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.json".into(), initial: Some(initial), ..Default::default() }, comps).await.expect("start with initial json fallback");
  inc.settle().await.expect("settle");
  assert!(!ws.path().join("cordis.json").exists());
  assert_eq!(*seen.lock().unwrap(), vec![1]);

  ws.write_file("cordis.json", "[{\"id\":\"n1\",\"name\":\"counter\",\"config\":{\"count\":2}}]\n");
  inc.refresh().await.expect("refresh after json created");
  inc.settle().await.expect("settle after refresh");
  inc.verify_ledger().expect("ledger after read");
  assert_eq!(*seen.lock().unwrap(), vec![1, 2]);
  assert_eq!(inc.effective_tree().len(), 1);

  inc.dispose().await.expect("dispose");
}

#[tokio::test]
async fn errors_on_missing_file_and_rejects_native_dylib() {
  let ws = TempDir::new("err-event");
  let ctx = Context::new();

  let (fs, _mount) = ws.local_fs();
  let err = Include::start(ctx, fs, IncludeConfig { path: "missing.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("missing file must error");
  assert!(matches!(err, IncludeError::NotFound(_)), "got: {err:?}");

  assert!(is_forbidden_native_extension("plugin.so"));
  assert!(is_forbidden_native_extension("plugin.dll"));
  assert!(is_forbidden_native_extension("plugin.dylib"));
  assert!(!is_forbidden_native_extension("plugin.wasm"));
}

#[tokio::test]
async fn supports_isolate_realms_and_fs_intercept_parsing() {
  let ws = TempDir::new("isolate");
  ws.write_file(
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

  let (fs, _mount) = ws.local_fs();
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
  let ws = TempDir::new("children-order");
  ws.write_file(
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

  let (fs, _mount) = ws.local_fs();
  let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps).await.expect("start include");
  inc.settle().await.expect("settle");

  let initial = inc.children();
  let initial_ids: Vec<&str> = initial.iter().map(|(id, _)| id.as_str()).collect();
  assert_eq!(initial_ids, vec!["a", "b", "c"]);
  let fiber_ids: HashMap<String, _> = initial.iter().map(|(id, f)| (id.clone(), f.id())).collect();

  // 1. Pure sibling reorder (zero GroupActions) updates children() order without recreating fibers.
  ws.write_file(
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
  ws.write_file(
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
async fn include_rejects_oversized_primary_and_overlay_config_files() {
  let oversized = "#".repeat(4 * 1024 * 1024 + 1);

  // 1. Oversized primary config file is rejected cleanly.
  let ws_primary = TempDir::new("oversized-primary");
  ws_primary.write_file("cordis.yml", &oversized);
  let (fs1, _m1) = ws_primary.local_fs();
  let err1 = Include::start(Context::new(), fs1, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("oversized primary config must fail");
  assert!(matches!(err1, cordis_cli::runtime::include::IncludeError::InvalidConfig(_)), "expected InvalidConfig, got: {err1}");
  assert!(err1.to_string().contains("exceeding maximum allowed size"), "got: {err1}");

  // 2. Oversized overlay config file is rejected cleanly.
  let ws_overlay = TempDir::new("oversized-overlay");
  ws_overlay.write_file("cordis.yml", "[]\n");
  ws_overlay.write_file("cordis.local.yml", &oversized);
  let (fs2, _m2) = ws_overlay.local_fs();
  let err2 = Include::start(Context::new(), fs2, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("oversized overlay config must fail");
  assert!(matches!(err2, cordis_cli::runtime::include::IncludeError::InvalidConfig(_)), "expected InvalidConfig, got: {err2}");
  assert!(err2.to_string().contains("exceeding maximum allowed size"), "got: {err2}");
}

#[tokio::test]
async fn include_watch_recovers_from_truncated_mid_write_yaml() {
  use std::time::Duration;

  let ws = TempDir::new("watch-mid-write");
  ws.write_file("cordis.yml", "- id: app\n  name: counter\n  config:\n    count: 1\n");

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

  let (fs, _mount) = ws.local_fs();
  let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.yml".into(), watch: true, ..Default::default() }, comps).await.expect("start watch include");
  inc.settle().await.expect("settle");
  assert_eq!(*latest.lock().unwrap(), 1);

  // Write truncated YAML and genuinely observe the YAML parse error while existing state stays intact.
  ws.write_file("cordis.yml", "- id: app\n  name: [unterminated");
  let err = inc.refresh().await.expect_err("truncated YAML must fail refresh with a parse error");
  assert!(matches!(err, cordis_cli::runtime::include::IncludeError::LoadReconcile(cordis_cli::runtime::include::LoadReconcileError::Yaml(_))), "expected YAML parse error, got: {err}");
  assert_eq!(*latest.lock().unwrap(), 1, "active component state must remain intact after YAML parse error");

  // Now arm the waiter before writing valid YAML and wait for watcher recovery.
  let notified = updated.notified();
  tokio::pin!(notified);
  notified.as_mut().enable();
  ws.write_file("cordis.yml", "- id: app\n  name: counter\n  config:\n    count: 2\n");

  tokio::time::timeout(Duration::from_secs(4), async {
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
          notified.as_mut().enable();
        }
        _ = retry.tick() => {
          ws.write_file("cordis.yml", "- id: app\n  name: counter\n  config:\n    count: 2\n");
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

  let ws = TempDir::new("watch-atomic-rename");
  ws.write_file("cordis.yml", "- id: app\n  name: counter\n  config:\n    count: 10\n");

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

  let (fs, _mount) = ws.local_fs();
  let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.yml".into(), watch: true, ..Default::default() }, comps).await.expect("start watch include");
  inc.settle().await.expect("settle");
  assert_eq!(*latest.lock().unwrap(), 10);

  let notified = updated.notified();
  tokio::pin!(notified);
  notified.as_mut().enable();
  let tmp_path = ws.path().join("cordis.yml.tmp");
  let dst_path = ws.path().join("cordis.yml");
  std::fs::write(&tmp_path, "- id: app\n  name: counter\n  config:\n    count: 20\n").unwrap();
  std::fs::rename(&tmp_path, &dst_path).unwrap();

  tokio::time::timeout(Duration::from_secs(4), async {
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
          notified.as_mut().enable();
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

  let ws = TempDir::new("watch-dispose-confirm");
  ws.write_file("cordis.yml", "- id: app\n  name: item\n");

  let ctx = Context::new();
  let comps = ComponentMap::new();
  comps.register("item", Component::new(|_| Ok(EffectOutput::None)));

  let (fs, _mount) = ws.local_fs();
  let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.yml".into(), watch: true, ..Default::default() }, comps).await.expect("start watch include");
  inc.settle().await.expect("settle");

  // Trigger a watch event that enters the retry/confirmation window, then immediately dispose.
  ws.write_file("cordis.yml", "- id: app\n  name: [broken");
  tokio::task::yield_now().await;

  tokio::time::timeout(Duration::from_millis(500), inc.dispose()).await.expect("dispose must exit promptly during active retry/confirmation window").expect("dispose ok");
}

#[tokio::test]
async fn optional_fs_inject_starts_when_absent_confines_when_present_and_fails_closed_on_malformed_spec() {
  use std::sync::Mutex;
  use std::sync::atomic::{AtomicUsize, Ordering};

  use cordis_fs::{Fs, FsProvider, LocalFs, PathInput};
  use url::Url;

  let ws = TempDir::new("opt-fs-inject");
  let allowed_dir = ws.path().join("sandbox");
  let outside_dir = ws.path().join("outside");
  std::fs::create_dir_all(&allowed_dir).unwrap();
  std::fs::create_dir_all(&outside_dir).unwrap();
  std::fs::write(allowed_dir.join("ok.txt"), "inside-sandbox").unwrap();
  std::fs::write(outside_dir.join("secret.txt"), "outside-secret").unwrap();

  let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();
  let ok_file_url = Url::from_file_path(allowed_dir.join("ok.txt")).unwrap();
  let secret_file_url = Url::from_file_path(outside_dir.join("secret.txt")).unwrap();

  ws.write_file("cordis.yml", format!("- id: reader\n  name: fs-probe\n  inject:\n    std:fs:\n      required: false\n      root: \"{}\"\n", allowed_url));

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
  let (cfg_fs_absent, _m1) = ws.local_fs();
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
        let inside = fs_svc.read_text(PathInput::from(ok_url_c.as_str())).await.map_err(|e| e.to_string());
        let outside = fs_svc.read_text(PathInput::from(secret_url_c.as_str())).await.map_err(|e| e.to_string());
        *out_c.lock().unwrap() = Some((inside, outside));
        Ok(EffectOutput::None)
      })
    }),
  );

  let ctx_present = Context::new();
  let host_fs = Arc::new(Fs::new());
  let _host_mount = host_fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
  let _prov_fs = ctx_present.provide(Arc::clone(&host_fs)).unwrap();

  let (cfg_fs_present, _m2) = ws.local_fs();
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
    ws.write_file(&yml_name, bad_yml);
    let (cfg_fs, _m) = ws.local_fs();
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

  let ws = TempDir::new("bare-opt-inject");
  let fpath = ws.path().join("hello.txt");
  std::fs::write(&fpath, "hello-bare").unwrap();
  let furl = Url::from_file_path(&fpath).unwrap();

  ws.write_file(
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
  let (cfg_fs1, _m1) = ws.local_fs();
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
        let text = fs_svc.read_text(PathInput::from(furl_c.as_str())).await.expect("unconfined bare optional std:fs must read");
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

  let (cfg_fs2, _m2) = ws.local_fs();
  let inc2 = Include::start(ctx2.clone(), cfg_fs2, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps2).await.expect("start bare optional present");
  inc2.settle().await.expect("settle bare optional present");
  assert_eq!(*seen_present.lock().unwrap(), Some(("hello-bare".into(), 99)));
  inc2.dispose().await.expect("dispose present");
  ctx2.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn parse_yaml_rejects_alias_bomb_before_cloning() {
  // Exponential billion-laughs style YAML alias chain: 20 levels of 4x fanout = 4^20 > 1e12 nodes.
  // Checking node budget before cloning anchor subtrees must reject this immediately in O(1) memory/time.
  let mut yaml = String::from("a0: &a0 [1, 2, 3, 4]\n");
  for i in 1..=20 {
    yaml.push_str(&format!("a{i}: &a{i} [*a{prev}, *a{prev}, *a{prev}, *a{prev}]\n", prev = i - 1));
  }
  let ws = TempDir::new("yaml-alias-bomb");
  ws.write_file("cordis.yml", &yaml);
  let (fs, _m) = ws.local_fs();
  let start = std::time::Instant::now();
  let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("YAML alias bomb must be rejected");
  assert!(start.elapsed() < std::time::Duration::from_secs(2), "YAML alias bomb must fail fast without cloning, took {:?}", start.elapsed());
  assert!(err.to_string().contains("YAML node limit exceeded"), "unexpected error: {err}");
}

mod group_tests {
  use std::sync::{Arc, Mutex};

  use cordis_cli::runtime::include::{ComponentMap, ConfigValue, GROUP_NAME, Group, build_spec_spawner};
  use cordis_core::{Component, Context, EffectOutput, FiberOptions};

  use crate::common::obj;

  #[tokio::test]
  async fn group_reconciles_create_update_remove_and_preserves_order() {
    let ctx = Context::new();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_comp = Arc::clone(&seen);

    let comp = Component::with_config::<ConfigValue, _>(move |_ctx, cfg| {
      let label = cfg.get("label").and_then(ConfigValue::as_str).unwrap_or("none").to_owned();
      seen_comp.lock().unwrap().push(label);
      Ok(EffectOutput::None)
    });

    let map = ComponentMap::new();
    map.register("worker", comp);
    let group = Group::new(ctx.clone(), build_spec_spawner(map));

    let decl = |id: &str, label: &str| obj([("id", ConfigValue::String(id.into())), ("name", ConfigValue::String("worker".into())), ("config", obj([("label", ConfigValue::String(label.into()))]))]);

    group.reconcile(vec![decl("b", "first"), decl("a", "second")]).expect("reconcile initial");
    group.settle().await.expect("settle initial");

    let ids: Vec<String> = group.children().into_iter().map(|(id, _)| id).collect();
    assert_eq!(ids, vec!["b", "a"]);
    assert!(group.child("a").is_some());
    assert!(group.child("b").is_some());

    // Remove "b" and update "a"
    group.reconcile(vec![decl("a", "updated")]).expect("reconcile update");
    group.settle().await.expect("settle update");
    let ids: Vec<String> = group.children().into_iter().map(|(id, _)| id).collect();
    assert_eq!(ids, vec!["a"]);
    assert!(group.child("b").is_none());

    let err = group
      .reconcile(vec![ConfigValue::Int(1), obj([("name", ConfigValue::String("a".into()))]), obj([("id", ConfigValue::String("dup".into()))]), obj([("id", ConfigValue::String("dup".into()))])])
      .expect_err("invalid group config must fail reconcile");
    let msg = err.to_string();
    assert!(msg.contains("object"), "got: {msg}");
    assert!(msg.contains("id is required"), "got: {msg}");
    assert!(msg.contains("duplicate id dup"), "got: {msg}");

    group.dispose().await;
    assert!(group.children().is_empty());
  }

  #[tokio::test]
  async fn nested_group_component_runs_children() {
    let ctx = Context::new();
    let started = Arc::new(Mutex::new(0usize));
    let started_c = Arc::clone(&started);

    let map = ComponentMap::new();
    map.register(
      "leaf",
      Component::new(move |_| {
        *started_c.lock().unwrap() += 1;
        Ok(EffectOutput::None)
      }),
    );

    let group_comp = Group::component(build_spec_spawner(map));
    let items = vec![obj([
      ("id", ConfigValue::String("nested".into())),
      ("name", ConfigValue::String(GROUP_NAME.into())),
      ("config", ConfigValue::Array(vec![obj([("id", ConfigValue::String("leaf1".into())), ("name", ConfigValue::String("leaf".into()))])])),
    ])];

    let fiber = ctx.use_component_with(group_comp, Arc::new(items), FiberOptions::default()).expect("mount group");
    fiber.await_active().await.expect("group active");
    ctx.flush().await;
    assert_eq!(*started.lock().unwrap(), 1);
    fiber.dispose().await.expect("dispose");
  }

  #[tokio::test]
  async fn group_apply_actions_preserves_order_and_handles_recreate() {
    use cordis_cli::runtime::include::GroupAction;

    let ctx = Context::new();
    let map = ComponentMap::new();
    map.register("worker", Component::new(|_| Ok(EffectOutput::None)));
    let group = Group::new(ctx.clone(), build_spec_spawner(map));

    let decl = |id: &str, v: i64| obj([("id", ConfigValue::String(id.into())), ("name", ConfigValue::String("worker".into())), ("config", obj([("v", ConfigValue::Int(v))]))]);

    group
      .apply_actions(&[
        GroupAction::Create { id: "c".into(), config: decl("c", 1) },
        GroupAction::Create { id: "a".into(), config: decl("a", 2) },
        GroupAction::Create { id: "b".into(), config: decl("b", 3) },
      ])
      .expect("initial creates");
    group.settle().await.expect("settle initial");
    let ids: Vec<String> = group.children().into_iter().map(|(id, _)| id).collect();
    assert_eq!(ids, vec!["c", "a", "b"]);

    // Remove middle item "a", update "b", and re-create "c" in one batch.
    group
      .apply_actions(&[
        GroupAction::Remove { id: "a".into() },
        GroupAction::Update { id: "b".into(), config: decl("b", 30) },
        GroupAction::Remove { id: "c".into() },
        GroupAction::Create { id: "c".into(), config: decl("c", 10) },
      ])
      .expect("mixed batch");
    group.settle().await.expect("settle mixed");
    let ids: Vec<String> = group.children().into_iter().map(|(id, _)| id).collect();
    assert_eq!(ids, vec!["b", "c"]);
    assert!(group.child("a").is_none());
    assert!(group.child("b").is_some());
    assert!(group.child("c").is_some());

    group.dispose().await;
  }

  #[tokio::test]
  async fn group_spawner_reentrant_child_lookup_succeeds_without_deadlock() {
    use cordis_core::CoreError;

    let ctx = Context::new();
    let saw_group_meta = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_flag = Arc::clone(&saw_group_meta);

    let spawner: cordis_cli::runtime::include::SpecSpawner = Arc::new(move |child_ctx, _cfg| {
      let group = child_ctx.meta::<Group>("cordis.group").expect("cordis.group metadata must be present");
      let _ = group.child("existing");
      let _ = group.children();
      saw_flag.store(true, std::sync::atomic::Ordering::SeqCst);
      child_ctx.use_component_with(Component::new(|_| Ok(EffectOutput::None)), Arc::new(()), FiberOptions::default()).map_err(|e| CoreError::custom(e.to_string()))
    });

    let group = Group::new(ctx.clone(), spawner);
    let decl = |id: &str| obj([("id", ConfigValue::String(id.into())), ("name", ConfigValue::String("noop".into()))]);

    group.reconcile(vec![decl("existing"), decl("second")]).expect("re-entrant spawner must not deadlock");
    group.settle().await.expect("settle");
    assert!(saw_group_meta.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(group.children().len(), 2);
    group.dispose().await;
  }

  #[tokio::test]
  async fn group_mid_batch_spawner_failure_disposes_spawned_and_preserves_state() {
    use cordis_core::{CoreError, Fiber, FiberSnapshot};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let ctx = Context::new();
    let setup_count = Arc::new(AtomicUsize::new(0));
    let disposed_count = Arc::new(AtomicUsize::new(0));
    let spawned_new_ok: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));
    let setup_clone = Arc::clone(&setup_count);
    let disposed_clone = Arc::clone(&disposed_count);
    let spawned_clone = Arc::clone(&spawned_new_ok);

    let spawner: cordis_cli::runtime::include::SpecSpawner = Arc::new(move |child_ctx, cfg| {
      let id = cfg.get("id").and_then(ConfigValue::as_str).unwrap_or("").to_owned();
      if id == "fail-me" {
        return Err(CoreError::custom("intentional mid-batch spawner failure"));
      }
      let track = id == "new-ok";
      let setup_c = Arc::clone(&setup_clone);
      let disp_c = Arc::clone(&disposed_clone);
      let comp = Component::new(move |_| {
        if track {
          setup_c.fetch_add(1, Ordering::SeqCst);
        }
        let c = Arc::clone(&disp_c);
        Ok(EffectOutput::sync(move || {
          if track {
            c.fetch_add(1, Ordering::SeqCst);
          }
          Ok(())
        }))
      });
      let fiber = child_ctx.use_component_with(comp, Arc::new(()), FiberOptions::default())?;
      if track {
        *spawned_clone.lock().unwrap() = Some(fiber.clone());
      }
      Ok(fiber)
    });

    let group = Group::new(ctx.clone(), spawner);
    let decl = |id: &str| obj([("id", ConfigValue::String(id.into())), ("name", ConfigValue::String("worker".into()))]);

    group.reconcile(vec![decl("keep")]).expect("initial reconcile");
    group.settle().await.expect("settle initial");
    assert_eq!(group.children().len(), 1);
    let keep_fiber_id = group.child("keep").expect("keep fiber").id();

    let err = group.reconcile(vec![decl("keep"), decl("new-ok"), decl("fail-me")]).expect_err("mid-batch spawner error must fail reconcile");
    assert!(err.to_string().contains("intentional mid-batch"));

    ctx.flush().await;

    // Prior state must remain intact and the pre-spawned `new-ok` fiber must be disposed.
    let ids: Vec<String> = group.children().into_iter().map(|(id, _)| id).collect();
    assert_eq!(ids, vec!["keep"]);
    assert_eq!(group.child("keep").expect("keep still active").id(), keep_fiber_id);
    assert!(group.child("new-ok").is_none());
    let new_ok_fiber = spawned_new_ok.lock().unwrap().clone().expect("new-ok fiber handle captured");
    assert_eq!(new_ok_fiber.snapshot(), FiberSnapshot::Disposed, "already-spawned fiber must be disposed on mid-batch failure");
    assert_eq!(disposed_count.load(Ordering::SeqCst), setup_count.load(Ordering::SeqCst), "every setup that ran must have executed its disposer");

    group.dispose().await;
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn group_concurrent_dispose_during_unlocked_spawn_disposes_late_fibers() {
    use cordis_core::{Fiber, FiberSnapshot};
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let ctx = Context::new();
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let setup_count = Arc::new(AtomicUsize::new(0));
    let disposed_count = Arc::new(AtomicUsize::new(0));
    let late_fiber: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));

    let entered_c = Arc::clone(&entered);
    let release_c = Arc::clone(&release);
    let setup_c = Arc::clone(&setup_count);
    let disposed_c = Arc::clone(&disposed_count);
    let late_fiber_c = Arc::clone(&late_fiber);

    let spawner: cordis_cli::runtime::include::SpecSpawner = Arc::new(move |child_ctx, _cfg| {
      entered_c.wait();
      release_c.wait();
      let s = Arc::clone(&setup_c);
      let c = Arc::clone(&disposed_c);
      let comp = Component::new(move |_| {
        s.fetch_add(1, Ordering::SeqCst);
        let c = Arc::clone(&c);
        Ok(EffectOutput::sync(move || {
          c.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }))
      });
      let fiber = child_ctx.use_component_with(comp, Arc::new(()), FiberOptions::default())?;
      *late_fiber_c.lock().unwrap() = Some(fiber.clone());
      Ok(fiber)
    });

    let group = Group::new(ctx.clone(), spawner);
    let group_spawn = group.clone();
    let decl = obj([("id", ConfigValue::String("late".into())), ("name", ConfigValue::String("worker".into()))]);

    let handle = tokio::task::spawn_blocking(move || group_spawn.reconcile(vec![decl]));

    // Wait until spawner has entered (outside the GroupState mutex).
    tokio::task::spawn_blocking(move || entered.wait()).await.expect("entered barrier");

    // While spawner is blocked outside the mutex, Group::child must not stall and Group::dispose must complete.
    assert!(group.child("late").is_none());
    group.dispose().await;

    // Release the spawner so it finishes and attempts to commit into the disposed Group.
    tokio::task::spawn_blocking(move || release.wait()).await.expect("release barrier");

    handle.await.expect("spawn_blocking join").expect("reconcile on disposed group returns Ok");
    ctx.flush().await;

    assert!(group.children().is_empty(), "disposed group must remain empty after late spawn commit");
    let fiber = late_fiber.lock().unwrap().clone().expect("late fiber handle captured");
    assert_eq!(fiber.snapshot(), FiberSnapshot::Disposed, "late-arriving spawned fiber must be disposed instead of leaked");
    assert_eq!(disposed_count.load(Ordering::SeqCst), setup_count.load(Ordering::SeqCst), "every setup that ran must have executed its disposer");
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn spawn_decl_fiber_disposal_during_prev_teardown_skips_restart() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    let ctx = Context::new();
    let setup_count = Arc::new(AtomicUsize::new(0));
    let disposed_count = Arc::new(AtomicUsize::new(0));
    let teardown_entered = Arc::new(Notify::new());
    let teardown_release = Arc::new(Notify::new());

    let setup_c = Arc::clone(&setup_count);
    let disposed_c = Arc::clone(&disposed_count);
    let entered_c = Arc::clone(&teardown_entered);
    let release_c = Arc::clone(&teardown_release);

    let comp = Component::with_config::<ConfigValue, _>(move |_ctx, _cfg| {
      let idx = setup_c.fetch_add(1, Ordering::SeqCst);
      let disp = Arc::clone(&disposed_c);
      let entered = Arc::clone(&entered_c);
      let release = Arc::clone(&release_c);
      Ok(EffectOutput::async_disposer(move || {
        Box::pin(async move {
          if idx == 0 {
            entered.notify_one();
            release.notified().await;
          }
          disp.fetch_add(1, Ordering::SeqCst);
          Ok(())
        })
      }))
    });

    let map = ComponentMap::new();
    map.register("gated", comp);
    let spawner = build_spec_spawner(map);

    let decl = |v: i64| obj([("id", ConfigValue::String("w1".into())), ("name", ConfigValue::String("gated".into())), ("config", obj([("v", ConfigValue::Int(v))]))]);

    let controller = spawner(&ctx, decl(1)).expect("spawn decl controller");
    controller.await_active().await.expect("initial active");
    assert_eq!(setup_count.load(Ordering::SeqCst), 1);

    let ctrl_for_update = controller.clone();
    let update_task = tokio::spawn(async move { ctrl_for_update.update(Arc::new(decl(2))).await });

    // Wait until on_update is paused inside prev.dispose().await.
    teardown_entered.notified().await;

    // Start disposing the controller concurrently while prev.dispose().await is blocked.
    let dispose_sig = controller.signal();
    let ctrl_for_dispose = controller.clone();
    let dispose_task = tokio::spawn(async move { ctrl_for_dispose.dispose().await });
    dispose_sig.aborted().await;

    // Release the old child's teardown so on_update and controller.dispose() both complete.
    teardown_release.notify_one();
    dispose_task.await.expect("dispose task join").expect("controller dispose");
    let _ = update_task.await.expect("update task join");
    ctx.flush().await;

    assert_eq!(setup_count.load(Ordering::SeqCst), 1, "on_update must not start a replacement child after controller disposal");
    assert_eq!(disposed_count.load(Ordering::SeqCst), 1, "original child disposer must have run once");
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn spawn_decl_fiber_disposal_during_start_inner_disposes_late_child() {
    use cordis_core::{Fiber, FiberSnapshot};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    let ctx = Context::new();
    let setup_count = Arc::new(AtomicUsize::new(0));
    let disposed_count = Arc::new(AtomicUsize::new(0));
    let late_child: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));
    let start_entered = Arc::new(Notify::new());
    let start_release = Arc::new(Notify::new());

    let setup_c = Arc::clone(&setup_count);
    let disposed_c = Arc::clone(&disposed_count);
    let late_c = Arc::clone(&late_child);
    let entered_c = Arc::clone(&start_entered);
    let release_c = Arc::clone(&start_release);

    let comp = Component::with_config_async::<ConfigValue, _>(move |child_ctx, cfg| {
      let v = match cfg.get("v") {
        Some(ConfigValue::Int(v)) => *v,
        _ => 0,
      };
      let setup = Arc::clone(&setup_c);
      let disp = Arc::clone(&disposed_c);
      let late = Arc::clone(&late_c);
      let entered = Arc::clone(&entered_c);
      let release = Arc::clone(&release_c);
      Box::pin(async move {
        if v == 2 {
          *late.lock().unwrap() = Some(child_ctx.fiber().clone());
          entered.notify_one();
          release.notified().await;
        }
        setup.fetch_add(1, Ordering::SeqCst);
        Ok(EffectOutput::sync(move || {
          disp.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }))
      })
    });

    let map = ComponentMap::new();
    map.register("gated-start", comp);
    let spawner = build_spec_spawner(map);

    let decl = |v: i64| obj([("id", ConfigValue::String("w2".into())), ("name", ConfigValue::String("gated-start".into())), ("config", obj([("v", ConfigValue::Int(v))]))]);

    let controller = spawner(&ctx, decl(1)).expect("spawn decl controller");
    controller.await_active().await.expect("initial active");
    assert_eq!(setup_count.load(Ordering::SeqCst), 1);

    let ctrl_for_update = controller.clone();
    let update_task = tokio::spawn(async move { ctrl_for_update.update(Arc::new(decl(2))).await });

    // Wait until prev.dispose().await has finished and on_update is paused inside start_inner().await.
    start_entered.notified().await;

    // Start disposing the controller concurrently while start_inner().await is pending.
    let dispose_sig = controller.signal();
    let ctrl_for_dispose = controller.clone();
    let dispose_task = tokio::spawn(async move { ctrl_for_dispose.dispose().await });
    dispose_sig.aborted().await;

    // Release v2 startup so start_inner returns Some(late_child) and gets disposed immediately.
    start_release.notify_one();
    dispose_task.await.expect("dispose task join").expect("controller dispose");
    let _ = update_task.await.expect("update task join");
    ctx.flush().await;

    let late_fiber = late_child.lock().unwrap().clone().expect("late child fiber captured");
    assert_eq!(late_fiber.snapshot(), FiberSnapshot::Disposed, "late-started child fiber must be disposed instead of leaked");
    assert_eq!(setup_count.load(Ordering::SeqCst), 2, "both initial and late child ran setup");
    assert_eq!(disposed_count.load(Ordering::SeqCst), 2, "both initial and late child must be disposed (zero leaks)");
  }
}
