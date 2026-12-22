use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::{Component, Context, EffectOutput, EventOptions};
use cordis_fs::{Fs, FsProvider, LocalFs, MountGuard};
use cordis_include::{
    ChangeValue, ComponentMap, ConfigValue, Include, IncludeConfig, IncludeError,
    IncludeErrorEvent, IncludeErrorKind, is_native_dynamic_library, parse_fs_intercept,
};
use url::Url;

fn obj(entries: impl IntoIterator<Item = (&'static str, ConfigValue)>) -> ConfigValue {
    ConfigValue::object(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect::<Vec<_>>(),
    )
}

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    dir: PathBuf,
}

impl TempWorkspace {
    fn new(prefix: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-include-{prefix}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.dir.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(p, content).expect("write file");
    }

    fn fs(&self) -> (Fs, MountGuard) {
        let url = Url::from_directory_path(&self.dir).expect("dir url");
        let fs = Fs::with_base_url(url).expect("fs with base");
        let guard = fs
            .mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>)
            .expect("mount local fs");
        (fs, guard)
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn loads_yaml_overlays_env_and_refreshes() {
    let ws = TempWorkspace::new("yaml-ov");
    ws.write(
        "cordis.yml",
        r#"
- id: app
  name: echo
  config:
    msg: "hello-${WHO}"
    port: 8080
"#,
    );
    ws.write(
        "cordis.dev.yml",
        r#"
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
                let msg = c
                    .get("msg")
                    .and_then(ConfigValue::as_str)
                    .unwrap_or("")
                    .to_owned();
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
    let inc = Include::start(
        ctx,
        fs,
        IncludeConfig {
            path: "cordis.yml".into(),
            mode: Some("dev".into()),
            ..Default::default()
        }
        .with_env(Arc::new(env1)),
        comps,
    )
    .await
    .expect("start include");
    inc.settle().await.expect("settle");
    inc.verify_ledger().expect("ledger valid");
    assert_eq!(inc.watched_urls().len(), 4);
    assert_eq!(inc.children().len(), 1);
    assert_eq!(*seen.lock().unwrap(), vec![("hello-world".into(), 9090)]);

    let mut env2 = HashMap::new();
    env2.insert("WHO".into(), "cordis".into());
    inc.refresh_with_env(Arc::new(env2))
        .await
        .expect("refresh with new env");
    inc.settle().await.expect("settle after refresh");
    assert_eq!(
        *seen.lock().unwrap(),
        vec![("hello-world".into(), 9090), ("hello-cordis".into(), 9090),]
    );
    inc.dispose().await.expect("dispose");
}

#[tokio::test]
async fn creates_initial_json_updates_flushes_and_detects_stale_write() {
    let ws = TempWorkspace::new("json-init");
    let ctx = Context::new();
    let comps = ComponentMap::new();
    comps.register("noop", Component::new(|_| Ok(EffectOutput::None)));

    let initial = vec![obj([
        ("id", ConfigValue::String("n1".into())),
        ("name", ConfigValue::String("noop".into())),
        ("config", obj([("count", ConfigValue::Int(1))])),
    ])];

    let (fs, _mount) = ws.fs();
    let inc = Include::start(
        ctx,
        fs,
        IncludeConfig {
            path: "cordis.json".into(),
            initial: Some(initial),
            ..Default::default()
        },
        comps,
    )
    .await
    .expect("start with initial json");
    inc.settle().await.expect("settle");
    assert!(ws.dir.join("cordis.json").exists());

    inc.update_entry(
        "n1",
        vec![(
            "config".into(),
            ChangeValue::Set(obj([("count", ConfigValue::Int(2))])),
        )],
    )
    .expect("update_entry");
    inc.flush().await.expect("flush write");
    inc.verify_ledger().expect("ledger after write");
    let written = std::fs::read_to_string(ws.dir.join("cordis.json")).expect("read json");
    assert!(written.contains("\"count\": 2") || written.contains("\"count\":2"));

    // External modification triggers StaleWrite on next flush.
    ws.write("cordis.json", "[{\"id\":\"n1\",\"name\":\"noop\"}]\n");
    inc.remove_entry("n1").expect("remove_entry");
    let err = inc.flush().await.expect_err("must detect stale write");
    assert!(matches!(err, IncludeError::StaleWrite), "got: {err:?}");

    inc.dispose().await.expect("dispose");
}

#[tokio::test]
async fn emits_error_event_on_missing_file_and_rejects_native_dylib() {
    let ws = TempWorkspace::new("err-event");
    let ctx = Context::new();
    let events = Arc::new(Mutex::new(Vec::new()));
    let ev_c = Arc::clone(&events);
    let _sub = ctx
        .on::<IncludeErrorEvent, _>(
            move |snap| {
                ev_c.lock().unwrap().push(snap.clone());
                Ok(())
            },
            EventOptions::default(),
        )
        .expect("subscribe");

    let (fs, _mount) = ws.fs();
    let err = Include::start(
        ctx.clone(),
        fs,
        IncludeConfig {
            path: "missing.yml".into(),
            ..Default::default()
        },
        ComponentMap::new(),
    )
    .await
    .err()
    .expect("missing file must error");
    assert_eq!(err.kind(), IncludeErrorKind::NotFound);
    assert_eq!(events.lock().unwrap().len(), 1);
    assert_eq!(events.lock().unwrap()[0].kind, IncludeErrorKind::NotFound);

    assert!(is_native_dynamic_library("plugin.so"));
    assert!(is_native_dynamic_library("plugin.dll"));
    assert!(is_native_dynamic_library("plugin.dylib"));
    assert!(!is_native_dynamic_library("plugin.wasm"));
}

#[tokio::test]
async fn supports_isolate_realms_and_fs_intercept_parsing() {
    let ws = TempWorkspace::new("isolate");
    ws.write(
        "cordis.yml",
        r#"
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
    let inc = Include::start(
        ctx.clone(),
        fs,
        IncludeConfig {
            path: "cordis.yml".into(),
            ..Default::default()
        },
        comps,
    )
    .await
    .expect("start isolate");
    inc.settle().await.expect("settle");

    let recorded = realms.lock().unwrap().clone();
    assert_eq!(recorded.len(), 3);
    let root_realm = ctx.root().realm_of("svc");
    assert_ne!(recorded[0], root_realm);
    assert_eq!(recorded[1], recorded[2]);
    assert_ne!(recorded[0], recorded[1]);

    // Verify std:fs intercept parsing
    let fs_cfg = parse_fs_intercept(&ConfigValue::String("file:///tmp/sub".into()))
        .expect("valid fs intercept");
    assert!(fs_cfg.base_url().is_some());

    inc.dispose().await.expect("dispose");
}
