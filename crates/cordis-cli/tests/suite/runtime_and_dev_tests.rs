use crate::common;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "hmr")]
use cordis_cli::builder::hmr::{HMR_CLIENT_ROUTE, WasmHmr};
use cordis_cli::builder::run_dev_with_shutdown;
use cordis_cli::cli::DevOptions;
use cordis_cli::runtime::config::BuildRunOptions;
use cordis_cli::runtime::worker::{NativeRuntime, build_logger};
use cordis_cli::{EnvLoadOptions, WorkerConfig};
#[cfg(feature = "hmr")]
use cordis_integrity::MlDsa65Keypair;
use cordis_logger::{LogValue, OutputFormat};
#[cfg(feature = "hmr")]
use cordis_package_wasm::{WasmPluginManifest, WasmTrustPolicy, encode_wasm_envelope, sign_wasm_artifact};
#[cfg(feature = "hmr")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

use common::{TempDir, build_static_plugin_wasm, subscribe_service_notify, wait_notified};

fn base_worker_config(cfg_path: PathBuf) -> WorkerConfig {
  WorkerConfig { path: cfg_path.to_string_lossy().into_owned(), ..WorkerConfig::default() }
}

#[test]
fn build_logger_applies_format_file_rotation_and_surfaces_errors() {
  let dir = TempDir::new("logger");
  let log_path = dir.path().join("cordis.log");

  let mut cfg = base_worker_config(dir.path().join("cordis.yml"));
  cfg.log_level = Some("debug".into());
  cfg.log_format = Some(OutputFormat::Json);
  cfg.log_file = Some(log_path.to_string_lossy().into_owned());
  cfg.log_rotate = Some("size:1kb".into());
  cfg.log_max_files = Some(3);

  let svc = build_logger(&cfg).expect("build_logger should succeed");
  let logger = svc.logger("test");
  logger.info(vec![LogValue::from("hello json file logger")]);
  svc.flush();

  let content = std::fs::read_to_string(&log_path).expect("log file written");
  assert!(content.contains("hello json file logger"), "expected log message in file, got: {content}");
  assert!(content.trim_start().starts_with('{'), "expected JSON log format, got: {content}");

  // Invalid rotation policy returns StartupError.
  let mut bad_rot = cfg.clone();
  bad_rot.log_rotate = Some("not-a-valid-policy".into());
  assert!(build_logger(&bad_rot).is_err(), "invalid log_rotate must return StartupError");

  // Unwritable log file path (directory path) returns StartupError.
  let mut bad_file = base_worker_config(dir.path().join("cordis.yml"));
  bad_file.log_file = Some(dir.path().to_string_lossy().into_owned());
  assert!(build_logger(&bad_file).is_err(), "unwritable log_file must return StartupError");

  // Zero log_max_files returns StartupError.
  let mut zero_max = cfg.clone();
  zero_max.log_max_files = Some(0);
  assert!(build_logger(&zero_max).is_err(), "log_max_files = Some(0) must return StartupError");

  // log_rotate or log_max_files without log_file returns StartupError.
  let mut rot_no_file = base_worker_config(dir.path().join("cordis.yml"));
  rot_no_file.log_rotate = Some("daily".into());
  assert!(build_logger(&rot_no_file).is_err(), "log_rotate without log_file must return StartupError");

  let mut max_no_file = base_worker_config(dir.path().join("cordis.yml"));
  max_no_file.log_max_files = Some(2);
  assert!(build_logger(&max_no_file).is_err(), "log_max_files without log_file must return StartupError");
}

#[test]
fn build_logger_rotates_prunes_and_preserves_format_integrity() {
  fn list_archives(dir: &std::path::Path, base_prefix: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> =
      std::fs::read_dir(dir).expect("read log dir").filter_map(Result::ok).map(|e| e.path()).filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(base_prefix))).collect();
    out.sort();
    out
  }

  fn decode_postcard_frames(mut raw: &[u8]) -> Vec<cordis_logger::Message> {
    let mut out = Vec::new();
    while !raw.is_empty() {
      assert!(raw.len() >= 4, "truncated postcard frame header");
      let len = u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;
      raw = &raw[4..];
      assert!(raw.len() >= len, "truncated postcard frame body");
      out.push(cordis_logger::Message::from_postcard(&raw[..len]).expect("valid postcard log message"));
      raw = &raw[len..];
    }
    out
  }

  // 1. Size rotation + max_files retention across Pretty, JSON, and Postcard formats.
  for (label, fmt, policy) in [
    ("pretty", OutputFormat::Pretty, "size:180b"),
    ("json", OutputFormat::Json, "size:220b"),
    ("postcard", OutputFormat::Postcard, "size:160b"),
    ("daily-or-size", OutputFormat::Json, "daily-or-size:220b"),
  ] {
    let dir = TempDir::new(&format!("logger-rot-{label}"));
    let log_name = format!("{label}.log");
    let log_path = dir.path().join(&log_name);

    let mut cfg = base_worker_config(dir.path().join("cordis.yml"));
    cfg.log_format = Some(fmt);
    cfg.log_file = Some(log_path.to_string_lossy().into_owned());
    cfg.log_rotate = Some(policy.into());
    cfg.log_max_files = Some(2);

    let svc = build_logger(&cfg).unwrap_or_else(|e| panic!("build_logger ({label}) failed: {e}"));
    let logger = svc.logger("rot");
    for i in 0..12 {
      logger.info(vec![LogValue::from(format!("{label}-record-{i:02}-padding-0123456789abcdefghijklmnopqrstuvwxyz"))]);
    }
    svc.flush();

    let archives = list_archives(dir.path(), &format!("{log_name}."));
    assert!(!archives.is_empty(), "{label}: expected rotated archive files on disk");
    assert!(archives.len() <= 2, "{label}: archive count {} exceeded log_max_files=2: {archives:?}", archives.len());
    assert!(log_path.is_file(), "{label}: active log file must exist");

    let mut all_files = archives;
    all_files.push(log_path);
    let mut record_count = 0usize;
    for path in &all_files {
      match fmt {
        OutputFormat::Pretty => {
          let text = std::fs::read_to_string(path).expect("read pretty log");
          for line in text.lines().filter(|l| !l.trim().is_empty()) {
            assert!(line.contains(&format!("{label}-record-")), "unexpected pretty line in {}: {line}", path.display());
            record_count += 1;
          }
        }
        OutputFormat::Json => {
          let text = std::fs::read_to_string(path).expect("read json log");
          for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let val: serde_json::Value = serde_json::from_str(line).unwrap_or_else(|e| panic!("invalid JSON line in {}: {e}: {line}", path.display()));
            assert!(val.is_object(), "expected JSON object record");
            record_count += 1;
          }
        }
        OutputFormat::Postcard => {
          let bytes = std::fs::read(path).expect("read postcard log");
          let frames = decode_postcard_frames(&bytes);
          assert!(!frames.is_empty(), "expected non-empty postcard frames in {}", path.display());
          record_count += frames.len();
        }
      }
    }
    assert!(record_count >= 3, "{label}: expected retained records across archives and active file, got {record_count}");
  }

  // 2. Daily rotation policy is accepted and writes cleanly to active file within the same UTC day.
  let daily_dir = TempDir::new("logger-rot-daily");
  let daily_path = daily_dir.path().join("daily.log");
  let mut daily_cfg = base_worker_config(daily_dir.path().join("cordis.yml"));
  daily_cfg.log_format = Some(OutputFormat::Json);
  daily_cfg.log_file = Some(daily_path.to_string_lossy().into_owned());
  daily_cfg.log_rotate = Some("daily".into());
  daily_cfg.log_max_files = Some(5);

  let svc = build_logger(&daily_cfg).expect("build_logger with daily policy");
  svc.logger("daily").info(vec![LogValue::from("daily-policy-entry")]);
  svc.flush();
  let daily_text = std::fs::read_to_string(&daily_path).expect("read daily log");
  assert!(daily_text.contains("daily-policy-entry"));
  assert!(list_archives(daily_dir.path(), "daily.log.").is_empty(), "same-day writes should not rotate under daily policy");
}

#[cfg(feature = "hmr")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_wires_trust_keys_unsigned_policy_and_hmr_policy() {
  let dir = TempDir::new("trust-policy");
  let cfg_path = dir.path().join("cordis.yml");
  let wasm_path = dir.path().join("hello.wasm");
  let wasm_bytes = build_static_plugin_wasm(b"v1", b"ev");
  std::fs::write(&wasm_path, &wasm_bytes).unwrap();

  // Minimal config registering @cordisjs/hmr so we can verify it inherits the runtime loader policy.
  std::fs::write(&cfg_path, "- id: hmr\n  name: \"@cordisjs/hmr\"\n").unwrap();

  let kp = MlDsa65Keypair::generate().expect("generate ML-DSA-65 keypair");
  let pk_path = dir.path().join("trusted.pk");
  std::fs::write(&pk_path, kp.public_key().to_bytes()).unwrap();

  // 1. Strict mode (allow_unsigned_wasm = false) with --trust-key loads key into runtime loader
  //    and propagates strict policy to @cordisjs/hmr.
  let mut strict_cfg = base_worker_config(cfg_path.clone());
  strict_cfg.allow_unsigned_wasm = false;
  strict_cfg.trust_keys = vec![pk_path.to_string_lossy().into_owned()];
  let svc = build_logger(&strict_cfg).unwrap();
  let penv = BTreeMap::new();
  let rt = NativeRuntime::boot_with_env(&strict_cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot strict runtime");

  assert_eq!(rt.wasm_loader().trust_policy(), WasmTrustPolicy::Strict);
  // Unsigned .wasm must be rejected by the runtime loader.
  assert!(
    rt.wasm_loader().compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).is_err(),
    "strict loader must reject unsigned .wasm"
  );

  // @cordisjs/hmr service registered in Context must enforce the same strict policy.
  let hmr =
    rt.ctx().get_named::<WasmHmr>("std:hmr").or_else(|| rt.include().children().into_iter().find_map(|(_, f)| f.ctx().get_named::<WasmHmr>("std:hmr"))).expect("@cordisjs/hmr should register std:hmr");
  // Sign the artifact with the trusted key -> strict compile_file succeeds!
  let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&wasm_path);
  let env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("hello".into()), None).expect("sign wasm");
  std::fs::write(&sig_path, encode_wasm_envelope(&env).unwrap()).unwrap();

  let compiled = rt
    .wasm_loader()
    .compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .expect("strict loader should accept signed .wasm");
  let man = WasmPluginManifest::new("hello");
  let comp = rt.wasm_loader().into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man.clone()), observer: None }).unwrap();
  hmr.register(&wasm_path, comp, man, None).unwrap();

  // Remove the signature -> @cordisjs/hmr reload_path must reject unsigned reload under strict policy!
  std::fs::remove_file(&sig_path).unwrap();
  let ev = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev, cordis_cli::builder::hmr::ReloadEvent::Failed { .. }), "@cordisjs/hmr must reject unsigned reload under strict policy, got: {ev:?}");
  rt.shutdown().await;

  // 2. --allow-unsigned-wasm permits unsigned .wasm via runtime loader.
  let mut unsigned_cfg = base_worker_config(cfg_path);
  unsigned_cfg.allow_unsigned_wasm = true;
  let svc2 = build_logger(&unsigned_cfg).unwrap();
  let rt2 = NativeRuntime::boot_with_env(&unsigned_cfg, &svc2.logger("cordis"), Some(&penv)).await.expect("boot unsigned runtime");
  assert_eq!(rt2.wasm_loader().trust_policy(), WasmTrustPolicy::AllowUnsigned);
  assert!(rt2.wasm_loader().compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).is_ok());
  rt2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_wires_cli_wasm_plugins_manifests_and_inject() {
  let dir = TempDir::new("cli-wasm");
  let cfg_path = dir.path().join("cordis.yml");
  let wasm_path = dir.path().join("cli_plug.wasm");
  let manifest_path = dir.path().join("cli_plug.manifest.json");

  std::fs::write(&cfg_path, "[]\n").unwrap();
  std::fs::write(&wasm_path, build_static_plugin_wasm(b"ok", b"ev")).unwrap();
  std::fs::write(&manifest_path, r#"{"name":"cli-plug-from-manifest","allowed_events":["demo:ping"]}"#).unwrap();

  let mut cfg = base_worker_config(cfg_path.clone());
  cfg.allow_unsigned_wasm = true;
  cfg.wasm_plugins = vec![wasm_path.to_string_lossy().into_owned()];
  cfg.wasm_manifests = vec![manifest_path.to_string_lossy().into_owned()];
  cfg.wasm_inject = vec!["std:logger".into()];

  let svc = build_logger(&cfg).unwrap();
  let penv = BTreeMap::new();
  let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot with CLI --wasm, --wasm-manifest, --wasm-inject");

  let loaded = rt.include().wasm_plugins().all();
  assert_eq!(loaded.len(), 1, "expected 1 CLI WASM plugin loaded");
  assert_eq!(loaded[0].manifest.name, "cli-plug-from-manifest");
  assert!(loaded[0].manifest.inject.contains("std:logger"), "expected std:logger in manifest.inject: {:?}", loaded[0].manifest.inject);
  assert!(loaded[0].manifest.allowed_events.contains("demo:ping"), "expected demo:ping from explicit manifest: {:?}", loaded[0].manifest.allowed_events);
  rt.shutdown().await;

  // Forbidden native extension in --wasm is rejected cleanly at boot.
  let mut bad = base_worker_config(cfg_path);
  bad.allow_unsigned_wasm = true;
  bad.wasm_plugins = vec![dir.path().join("bad.so").to_string_lossy().into_owned()];
  assert!(NativeRuntime::boot_with_env(&bad, &svc.logger("cordis"), Some(&penv)).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_watch_reloads_config_and_env_files() {
  let dir = TempDir::new("watch-env");
  let cfg_path = dir.path().join("cordis.yml");
  let env_path = dir.path().join(".env");

  std::fs::write(&env_path, "APP_MODE=initial-mode\n").unwrap();
  std::fs::write(&cfg_path, "- id: env-check\n  name: \"@cordisjs/env\"\n  config:\n    mode: ${APP_MODE}\n").unwrap();

  let mut cfg = base_worker_config(cfg_path.clone());
  cfg.watch = true;
  let svc = build_logger(&cfg).unwrap();
  let penv = BTreeMap::new();
  let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot watch runtime");

  let tree_json = |r: &NativeRuntime| r.include().effective_tree().iter().map(cordis_cli::runtime::diagnostics::dump_json).collect::<Vec<_>>().join("\n");
  assert!(tree_json(&rt).contains("initial-mode"), "expected initial env value in effective tree: {}", tree_json(&rt));

  // OS watches are registered synchronously before boot_with_env returns;
  // subscribe to service events and update .env.
  let (svc_notify, _svc_sub) = subscribe_service_notify(&rt);
  std::fs::write(&env_path, "APP_MODE=reloaded-mode\n").unwrap();

  let reloaded = wait_notified(&svc_notify, Duration::from_secs(5), || tree_json(&rt).contains("reloaded-mode")).await;
  assert!(reloaded, "expected .env change to reload interpolated config");

  // Also update cordis.yml directly. Watch cordis.yml with a debounce slightly longer than
  // Include's default 50ms so Include's watcher marks dirty_read first, then synchronize via
  // Include::flush() (which only reconciles if Include's watcher marked dirty_read).
  let yml_fs = cordis_fs::Fs::new();
  let _yml_mount = yml_fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  let dir_url = url::Url::from_directory_path(dir.path()).unwrap();
  let yml_notify = Arc::new(Notify::new());
  let yml_notify_c = Arc::clone(&yml_notify);
  let yml_watcher = yml_fs
    .watch(dir_url, cordis_fs::WatchOptions { debounce_ms: Some(100), filter: Some(cordis_fs::WatchFilter::Predicate(Arc::new(|rel: &str, _| rel.replace('\\', "/").ends_with("cordis.yml")))) })
    .unwrap();
  let yml_unsub = yml_watcher.on_change(move |_| {
    yml_notify_c.notify_one();
  });

  std::fs::write(&cfg_path, "- id: env-check\n  name: \"@cordisjs/env\"\n  config:\n    mode: yml-updated-mode\n").unwrap();
  let yml_reloaded = tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let notified = yml_notify.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      let _ = rt.include().flush().await;
      if tree_json(&rt).contains("yml-updated-mode") {
        return true;
      }
      notified.await;
    }
  })
  .await
  .unwrap_or(false);
  yml_unsub();
  yml_watcher.dispose();
  assert!(yml_reloaded, "expected cordis.yml change to reload config");

  rt.shutdown().await;
}

#[cfg(feature = "hmr")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_dev_reports_initial_build_failures_and_manages_hmr_server_lifecycle() {
  let dir = TempDir::new("run-dev");
  let cfg_path = dir.path().join("cordis.yml");
  let penv = BTreeMap::new();

  // 1. Failing initial plugin build defers runtime boot into pre-boot watch loop and exits 1 on shutdown.
  let src_dir = dir.path().join("bad-plugin");
  std::fs::create_dir_all(&src_dir).unwrap();
  std::fs::write(
    &cfg_path,
    format!("plugins: []\nbuilds:\n  - id: bad-plug\n    source: \"{}\"\n    output: \"{}\"\n    build:\n      - \"false\"\n", src_dir.display(), dir.path().join("bad.wasm").display(),),
  )
  .unwrap();
  let fail_opts = DevOptions {
    config: base_worker_config(cfg_path.clone()),
    build: BuildRunOptions::default(),
    plugins: Vec::new(),
    skip_build: false,
    env: EnvLoadOptions::default(),
    debounce_ms: 50,
    hmr_port: 0,
    hmr_port_explicit: false,
    no_hmr: true,
  };
  let (fail_tx, fail_rx) = tokio::sync::oneshot::channel::<()>();
  let fail_penv = penv.clone();
  let fail_handle = tokio::spawn(async move {
    run_dev_with_shutdown(fail_opts, &fail_penv, async move {
      let _ = fail_rx.await;
    })
    .await
  });
  let _ = fail_tx.send(());
  let code = tokio::time::timeout(Duration::from_secs(5), fail_handle).await.expect("deferred dev shutdown timed out").unwrap().expect("run_dev should return Ok(1) on shutdown before build succeeds");
  assert_eq!(code, 1);

  // 2. Valid config with HMR enabled binds loopback server on requested port and serves /hmr/client.js.
  std::fs::write(&cfg_path, "[]\n").unwrap();
  // Pick a free ephemeral loopback port.
  let port = crate::common::free_loopback_port();

  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
  let (tx, rx) = tokio::sync::oneshot::channel::<()>();
  let dev_opts = DevOptions {
    config: base_worker_config(cfg_path.clone()),
    build: BuildRunOptions::default(),
    plugins: Vec::new(),
    skip_build: false,
    env: EnvLoadOptions::default(),
    debounce_ms: 50,
    hmr_port: port,
    hmr_port_explicit: false,
    no_hmr: false,
  };
  let penv_clone = penv.clone();
  let handle = tokio::spawn(async move {
    run_dev_with_shutdown(dev_opts, &penv_clone, async move {
      // Polled only after runtime boot, HMR server bind, and fs watches are ready.
      let _ = ready_tx.send(());
      let _ = rx.await;
    })
    .await
  });

  tokio::time::timeout(Duration::from_secs(5), ready_rx).await.expect("dev server startup timed out").expect("dev server exited before becoming ready");

  let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.expect("HMR server should accept connections immediately once ready");
  let req = format!("GET {HMR_CLIENT_ROUTE} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
  stream.write_all(req.as_bytes()).await.unwrap();
  let mut resp = String::new();
  stream.read_to_string(&mut resp).await.unwrap();
  assert!(resp.starts_with("HTTP/1.1 200"), "expected HTTP 200 from HMR client route, got: {resp}");
  assert!(resp.contains("EventSource"));

  let _ = tx.send(());
  let exit_code = handle.await.unwrap().expect("clean dev shutdown");
  assert_eq!(exit_code, 0);

  // 3. --no-hmr does NOT bind the HMR port and shuts down cleanly.
  let (ready_tx2, ready_rx2) = tokio::sync::oneshot::channel::<()>();
  let (tx2, rx2) = tokio::sync::oneshot::channel::<()>();
  let no_hmr_opts = DevOptions {
    config: base_worker_config(cfg_path),
    build: BuildRunOptions::default(),
    plugins: Vec::new(),
    skip_build: false,
    env: EnvLoadOptions::default(),
    debounce_ms: 50,
    hmr_port: port,
    hmr_port_explicit: false,
    no_hmr: true,
  };
  let penv_clone2 = penv.clone();
  let handle2 = tokio::spawn(async move {
    run_dev_with_shutdown(no_hmr_opts, &penv_clone2, async move {
      let _ = ready_tx2.send(());
      let _ = rx2.await;
    })
    .await
  });
  tokio::time::timeout(Duration::from_secs(5), ready_rx2).await.expect("no-hmr dev server startup timed out").expect("no-hmr dev server exited before becoming ready");
  assert!(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_err(), "port must not be bound when --no-hmr is set");
  let _ = tx2.send(());
  assert_eq!(handle2.await.unwrap().expect("clean no-hmr shutdown"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_watch_reloads_std_env_with_update_removal_and_rollback() {
  let dir = TempDir::new("watch-std-env");
  let cfg_path = dir.path().join("cordis.yml");
  let env_path = dir.path().join(".env");

  std::fs::write(&env_path, "APP_SECRET=initial-secret\nPROC_OVERRIDE=from-file\n").unwrap();
  // Note: no `${VAR}` interpolation in cordis.yml so Include does not recreate the
  // `@cordisjs/env` fiber; `std:env` must refresh via `EnvReloadRegistry`.
  std::fs::write(&cfg_path, "- id: env-svc\n  name: \"@cordisjs/env\"\n").unwrap();

  let mut cfg = base_worker_config(cfg_path.clone());
  cfg.watch = true;
  let svc = build_logger(&cfg).unwrap();
  let mut penv = BTreeMap::new();
  penv.insert("PROC_OVERRIDE".into(), "from-process".into());

  let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot watch runtime");

  let try_get_std_env = |r: &NativeRuntime| {
    r.ctx().get_named::<cordis_cli::cli::env::LoadedEnv>("std:env").or_else(|| r.include().children().into_iter().find_map(|(_, f)| f.ctx().get_named::<cordis_cli::cli::env::LoadedEnv>("std:env")))
  };
  let get_std_env = |r: &NativeRuntime| try_get_std_env(r).expect("@cordisjs/env should provide std:env");

  let initial = get_std_env(&rt);
  assert_eq!(initial.env.get("APP_SECRET"), Some("initial-secret"));
  assert_eq!(initial.env.get("PROC_OVERRIDE"), Some("from-process"), "process env must take precedence over .env");

  // 1. Update key in .env -> std:env reflects new value while process env still wins.
  let (svc_notify, _svc_sub) = subscribe_service_notify(&rt);
  std::fs::write(&env_path, "APP_SECRET=updated-secret\nPROC_OVERRIDE=from-file-v2\n").unwrap();

  let updated = wait_notified(&svc_notify, Duration::from_secs(5), || try_get_std_env(&rt).is_some_and(|cur| cur.env.get("APP_SECRET") == Some("updated-secret"))).await;
  assert!(updated, "expected std:env to reflect updated .env key");
  assert_eq!(get_std_env(&rt).env.get("PROC_OVERRIDE"), Some("from-process"));

  // 2. Remove APP_SECRET from .env and add ADDED_KEY -> std:env clears removed key.
  std::fs::write(&env_path, "ADDED_KEY=fresh-val\n").unwrap();
  let removed =
    wait_notified(&svc_notify, Duration::from_secs(5), || try_get_std_env(&rt).is_some_and(|cur| cur.env.get("ADDED_KEY") == Some("fresh-val") && cur.env.get("APP_SECRET").is_none())).await;
  assert!(removed, "expected std:env to clear removed .env key and expose added key");

  // 3. Rollback on unreadable/invalid UTF-8 .env -> std:env preserves prior valid LoadedEnv.
  std::fs::write(&env_path, [0xff_u8, 0xfe_u8, 0x00_u8]).unwrap();
  rt.env_reload().reload_all().await;
  let after_bad_env = get_std_env(&rt);
  assert_eq!(after_bad_env.env.get("ADDED_KEY"), Some("fresh-val"), "invalid .env bytes must preserve prior std:env");

  // 4. Rollback when include.refresh_with_env fails (malformed YAML) -> std:env skipped.
  std::fs::write(&cfg_path, ":::malformed: [yaml\n").unwrap();
  std::fs::write(&env_path, "ADDED_KEY=after-bad-yaml\n").unwrap();
  let mut bad_yaml_env = HashMap::new();
  bad_yaml_env.insert("ADDED_KEY".into(), "after-bad-yaml".into());
  assert!(rt.include().refresh_with_env(Arc::new(bad_yaml_env)).await.is_err(), "malformed YAML must fail include.refresh_with_env");
  let after_bad_yaml = get_std_env(&rt);
  assert_eq!(after_bad_yaml.env.get("ADDED_KEY"), Some("fresh-val"), "failed include.refresh_with_env must preserve prior std:env");

  // 5. Recovery: restoring valid cordis.yml and .env resumes normal watch hot-reload.
  std::fs::write(&cfg_path, "- id: env-svc\n  name: \"@cordisjs/env\"\n").unwrap();
  std::fs::write(&env_path, "ADDED_KEY=recovered-val\n").unwrap();
  let recovered = wait_notified(&svc_notify, Duration::from_secs(5), || try_get_std_env(&rt).is_some_and(|cur| cur.env.get("ADDED_KEY") == Some("recovered-val"))).await;
  assert!(recovered, "expected watcher to recover and reload valid .env after rollback");

  rt.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_watch_confines_env_watchers_to_config_dir() {
  let parent = TempDir::new("watch-confine");
  let config_dir = parent.path().join("app");
  let outside_dir = parent.path().join("outside");
  let nested_dir = config_dir.join("secrets");
  std::fs::create_dir_all(&nested_dir).unwrap();
  std::fs::create_dir_all(&outside_dir).unwrap();

  let cfg_path = config_dir.join("cordis.yml");
  std::fs::write(&cfg_path, "[]\n").unwrap();

  let abs_outside = outside_dir.join("abs.env");
  let parent_outside = outside_dir.join("parent.env");
  let sym_outside = outside_dir.join("sym.env");
  let valid_nested = nested_dir.join("custom.env");
  std::fs::write(&abs_outside, "ABS=1\n").unwrap();
  std::fs::write(&parent_outside, "PARENT=1\n").unwrap();
  std::fs::write(&sym_outside, "SYM=1\n").unwrap();
  std::fs::write(&valid_nested, "NESTED=1\n").unwrap();

  let mut env_files = vec![abs_outside.to_string_lossy().into_owned(), "../outside/parent.env".to_string(), "secrets/custom.env".to_string()];

  #[cfg(unix)]
  {
    let link_dir = config_dir.join("escape_link");
    std::os::unix::fs::symlink(&outside_dir, &link_dir).unwrap();
    env_files.push("escape_link/sym.env".to_string());
  }

  // NUL bytes in env_files must be rejected at boot and produce no watched paths.
  let nul_opts = EnvLoadOptions { mode: None, env_files: vec!["bad\0.env".to_string(), "secrets/custom.env".to_string()], no_env: false, ..EnvLoadOptions::default() };
  let expected_nested = std::fs::canonicalize(&nested_dir).unwrap().join("custom.env");
  assert!(cordis_cli::runtime::worker::resolve_watched_env_paths(&cfg_path, &nul_opts, &BTreeMap::new()).is_empty());

  let log_path = parent.path().join("confinement.log");
  let mut cfg = base_worker_config(cfg_path);
  cfg.watch = true;
  cfg.log_file = Some(log_path.to_string_lossy().into_owned());
  cfg.env = nul_opts;
  let svc = build_logger(&cfg).unwrap();
  let penv = BTreeMap::new();
  assert!(NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.is_err(), "boot_with_env must reject NUL bytes in env_files");

  cfg.env = EnvLoadOptions { mode: None, env_files, no_env: false, ..EnvLoadOptions::default() };
  let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot watch runtime with mixed env candidates");

  assert_eq!(rt.watched_env_paths(), std::slice::from_ref(&expected_nested), "only confined relative .env paths inside config_dir may be watched");
  assert_eq!(rt.env_watch_count(), 1, "only one OS watcher (for config_dir/secrets) should be registered");

  svc.flush();
  let log_content = std::fs::read_to_string(&log_path).expect("log file written");
  assert!(log_content.contains("skipping .env watcher candidate"), "expected logger.warn for skipped escaping candidates, got:\n{log_content}");

  rt.shutdown().await;
}

#[test]
fn watch_debouncer_enforces_max_wait_and_max_pending_overflow() {
  use std::time::Instant;

  use cordis_cli::runtime::worker::debouncer::WatchDebouncer;

  let t0 = Instant::now();
  let mut deb = WatchDebouncer::with_limits(Duration::from_millis(50), Duration::from_millis(150), 2);

  // Continuous pushes every 30ms must cap deadline at t0 + 150ms.
  deb.push("a", t0);
  assert_eq!(deb.deadline(), Some(t0 + Duration::from_millis(50)));
  deb.push("a", t0 + Duration::from_millis(30));
  assert_eq!(deb.deadline(), Some(t0 + Duration::from_millis(80)));
  deb.push("a", t0 + Duration::from_millis(120));
  assert_eq!(deb.deadline(), Some(t0 + Duration::from_millis(150)));
  assert!(deb.drain_ready(t0 + Duration::from_millis(149)).is_none());

  let batch = deb.drain_ready(t0 + Duration::from_millis(150)).expect("batch ready at max_wait");
  assert_eq!(batch.items, vec!["a"]);
  assert!(!batch.overflowed);
  assert_eq!(deb.deadline(), None);

  // After draining, first_event_at resets so a new cycle gets a fresh max_wait window.
  let t1 = t0 + Duration::from_millis(200);
  deb.push("x", t1);
  deb.push("y", t1 + Duration::from_millis(10));
  // Re-pushing an existing key at capacity must NOT overflow.
  deb.push("x", t1 + Duration::from_millis(15));
  assert!(!deb.is_overflowed());
  assert_eq!(deb.pending_len(), 2);

  // Pushing a distinct key past max_pending rejects insertion and sets overflowed.
  deb.push("z", t1 + Duration::from_millis(20));
  assert!(deb.is_overflowed());
  assert_eq!(deb.pending_len(), 2);

  let batch2 = deb.drain_ready(t1 + Duration::from_millis(70)).expect("overflowed batch ready");
  assert!(batch2.overflowed);
  assert_eq!(batch2.items.len(), 2);
  assert!(!deb.is_overflowed());
  assert_eq!(deb.pending_len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_env_watcher_reloads_under_continuous_writes() {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};

  let dir = TempDir::new("watch-env-starve");
  let cfg_path = dir.path().join("cordis.yml");
  let env_path = dir.path().join(".env");

  std::fs::write(&env_path, "APP_MODE=v0\n").unwrap();
  std::fs::write(&cfg_path, "- id: env-check\n  name: \"@cordisjs/env\"\n  config:\n    mode: ${APP_MODE}\n").unwrap();

  let mut cfg = base_worker_config(cfg_path);
  cfg.watch = true;
  let svc = build_logger(&cfg).unwrap();
  let penv = BTreeMap::new();
  let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot watch runtime");

  let tree_json = |r: &NativeRuntime| r.include().effective_tree().iter().map(cordis_cli::runtime::diagnostics::dump_json).collect::<Vec<_>>().join("\n");
  assert!(tree_json(&rt).contains("v0"));

  let (svc_notify, _svc_sub) = subscribe_service_notify(&rt);

  let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
  let writer_done = Arc::new(AtomicBool::new(false));
  let writer_done_c = Arc::clone(&writer_done);
  let env_path_c = env_path.clone();
  let writer = tokio::spawn(async move {
    // Fault-injection pacing: write every 30ms (< 50ms debounce) until the test observes a
    // max_wait (250ms) reload, exiting immediately once stop_rx is signalled.
    for i in 1..=150u32 {
      if *stop_rx.borrow() {
        break;
      }
      std::fs::write(&env_path_c, format!("APP_MODE=v{i}\n")).unwrap();
      if tokio::time::timeout(Duration::from_millis(30), stop_rx.changed()).await.is_ok() {
        break;
      }
    }
    writer_done_c.store(true, Ordering::Release);
  });

  // Writes arrive every 30ms (< 50ms debounce window); max_wait (250ms) must trigger a reload
  // while writes are still ongoing.
  let reloaded = wait_notified(&svc_notify, Duration::from_secs(5), || !tree_json(&rt).contains("\"v0\"")).await;
  assert!(reloaded, "env watcher should reload under continuous writes");
  assert!(!writer_done.load(Ordering::Acquire), "expected .env reload to fire within max_wait while writes were still active");

  let _ = stop_tx.send(true);
  writer.await.unwrap();
  std::fs::write(&env_path, "APP_MODE=v_final\n").unwrap();
  let converged = wait_notified(&svc_notify, Duration::from_secs(5), || tree_json(&rt).contains("\"v_final\"")).await;
  assert!(converged, "expected final .env value v_final after writes stop");

  rt.shutdown().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_dev_rebuilds_under_continuous_source_writes() {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};

  let dir = TempDir::new("run-dev-starve");
  let cfg_path = dir.path().join("cordis.yml");
  let src_dir = dir.path().join("plug-src");
  let src_file = src_dir.join("main.rs");
  let stub_wasm = dir.path().join("stub.wasm");
  let out_wasm = dir.path().join("plug.wasm");
  let build_log = dir.path().join("builds.log");

  std::fs::create_dir_all(&src_dir).unwrap();
  std::fs::write(&src_file, "// v0\n").unwrap();
  std::fs::write(&stub_wasm, build_static_plugin_wasm(b"v1", b"ev")).unwrap();

  let build_script = format!("cp '{}' '{}' && echo built >> '{}'", stub_wasm.display(), out_wasm.display(), build_log.display());
  std::fs::write(&cfg_path, format!("- id: fast-plug\n  name: \"./plug.wasm\"\n  source: \"{}\"\n  build:\n    - \"sh\"\n    - \"-c\"\n    - \"{}\"\n", src_dir.display(), build_script,)).unwrap();

  let hmr_port = crate::common::free_loopback_port();

  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
  let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
  let mut cfg = base_worker_config(cfg_path);
  cfg.allow_unsigned_wasm = true;
  let dev_opts = DevOptions {
    config: cfg,
    build: BuildRunOptions::default(),
    plugins: Vec::new(),
    skip_build: false,
    env: EnvLoadOptions::default(),
    debounce_ms: 160,
    hmr_port,
    hmr_port_explicit: false,
    no_hmr: false,
  };
  let penv = BTreeMap::new();
  let dev_handle = tokio::spawn(async move {
    run_dev_with_shutdown(dev_opts, &penv, async move {
      // Polled only after initial build, runtime boot, HMR server bind, and fs.watch setup.
      let _ = ready_tx.send(());
      let _ = shutdown_rx.await;
    })
    .await
  });

  let count_builds = || std::fs::read_to_string(&build_log).map(|s| s.lines().count()).unwrap_or(0);

  // Wait deterministically for initial build, runtime boot, HMR server, and source watchers.
  match tokio::time::timeout(Duration::from_secs(5), ready_rx).await {
    Ok(Ok(())) => {}
    Ok(Err(_)) => panic!("run_dev exited early: {:?}", dev_handle.await),
    Err(_) => panic!("expected initial dev build and HMR startup to complete"),
  }
  assert!(count_builds() >= 1, "initial build must have completed before dev server reached steady state");

  // Watch builds.log via cordis_fs so rebuild detection is event-driven without polling sleeps.
  let log_fs = cordis_fs::Fs::new();
  let _log_mount = log_fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  let dir_url = url::Url::from_directory_path(dir.path()).unwrap();
  let build_notify = Arc::new(Notify::new());
  let build_notify_c = Arc::clone(&build_notify);
  let log_watcher = log_fs
    .watch(dir_url, cordis_fs::WatchOptions { debounce_ms: Some(10), filter: Some(cordis_fs::WatchFilter::Predicate(Arc::new(|rel: &str, _| rel.replace('\\', "/").ends_with("builds.log")))) })
    .unwrap();
  let log_unsub = log_watcher.on_change(move |_| {
    build_notify_c.notify_one();
  });

  // Fault-injection pacing: continuously write source file faster than debounce_ms (160ms)
  // until rebuild #2 fires via max_wait, exiting immediately once stop_rx is signalled.
  let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
  let writer_done = Arc::new(AtomicBool::new(false));
  let writer_done_c = Arc::clone(&writer_done);
  let src_file_c = src_file.clone();
  let writer = tokio::spawn(async move {
    for i in 1..=100u32 {
      if *stop_rx.borrow() {
        break;
      }
      std::fs::write(&src_file_c, format!("// v{i}\n")).unwrap();
      if tokio::time::timeout(Duration::from_millis(70), stop_rx.changed()).await.is_ok() {
        break;
      }
    }
    writer_done_c.store(true, Ordering::Release);
  });

  let rebuilt = wait_notified(&build_notify, Duration::from_secs(5), || count_builds() >= 2).await;
  assert!(rebuilt, "dev rebuild loop should fire within max_wait under continuous writes");
  assert!(!writer_done.load(Ordering::Acquire), "expected dev rebuild to fire within max_wait while source writes were still active");

  let _ = stop_tx.send(true);
  writer.await.unwrap();
  log_unsub();
  log_watcher.dispose();
  let _ = shutdown_tx.send(());
  let exit_code = dev_handle.await.unwrap().expect("clean dev shutdown");
  assert_eq!(exit_code, 0);
}

#[cfg(feature = "hmr")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_dev_wires_css_prebuilt_wasm_template_reload_and_broadcasts_compile_errors() {
  use cordis_cli::builder::hmr::HMR_EVENTS_ROUTE;

  const MINIMAL_GUEST_WAT: &str = r#"
(component
  (core module $m
    (memory (export "memory") 1)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 1024))
    (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 0) (i32.const 0)) (i32.const 0))
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 0) (i32.const 0)) (i32.const 0))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 0) (i32.const 0))
      (i32.store (i32.const 4) (i32.const 16))
      (i32.store (i32.const 8) (i32.const 0))
      (i32.const 0))
    (func (export "dispose"))
  )
  (core instance $i (instantiate $m))
  (alias core export $i "memory" (core memory $mem))
  (alias core export $i "realloc" (core func $realloc))
  (func $apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $i "apply") (memory $mem) (realloc $realloc)))
  (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
  (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $i "on-call") (memory $mem) (realloc $realloc)))
  (func $dispose (canon lift (core func $i "dispose") (memory $mem) (realloc $realloc)))
  (instance $g (export "apply" (func $apply)) (export "on-event" (func $on_event)) (export "on-call" (func $on_call)) (export "dispose" (func $dispose)))
  (export "cordis:plugin/guest@1.0.0" (instance $g))
)
"#;
  let wasm_v1 = wat::parse_str(MINIMAL_GUEST_WAT).expect("parse minimal guest WAT v1");
  let wasm_v2 = wat::parse_str(MINIMAL_GUEST_WAT.replace("(i32.const 1024)", "(i32.const 2048)")).expect("parse minimal guest WAT v2");

  let dir = TempDir::new("dev-hmr-wiring");
  let src_dir = dir.path().join("plug-src");
  let target_dir = dir.path().join("target");
  let git_dir = dir.path().join(".git");
  std::fs::create_dir_all(&src_dir).unwrap();
  std::fs::create_dir_all(&target_dir).unwrap();
  std::fs::create_dir_all(&git_dir).unwrap();

  let src_file = src_dir.join("lib.rs");
  let fail_flag = dir.path().join("fail.flag");
  let stub_v1 = dir.path().join("stub_v1.wasm");
  let stub_v2 = dir.path().join("stub_v2.wasm");
  let prebuilt_wasm = dir.path().join("prebuilt.wasm");
  let built_wasm = dir.path().join("built.wasm");
  let css_file = dir.path().join("app.css");
  let cfg_path = dir.path().join("cordis.yml");

  std::fs::write(&src_file, "// v1\n").unwrap();
  std::fs::write(&stub_v1, &wasm_v1).unwrap();
  std::fs::write(&stub_v2, &wasm_v2).unwrap();
  std::fs::write(&prebuilt_wasm, &wasm_v1).unwrap();
  std::fs::write(&css_file, "body { color: black; }\n").unwrap();

  // Build script fails with an error message when fail.flag exists, otherwise alternates stub_v1/stub_v2.
  let build_script = format!("if [ -f '{}' ]; then echo 'simulated compile error' >&2; exit 1; fi; cp '{}' '{}'", fail_flag.display(), stub_v2.display(), built_wasm.display());

  #[cfg(feature = "template")]
  let tpl_section = "- id: tpl\n  name: \"@cordisjs/template\"\n";
  #[cfg(not(feature = "template"))]
  let tpl_section = "";

  std::fs::write(
    &cfg_path,
    format!(
      "{tpl_section}- id: prebuilt\n  name: \"./prebuilt.wasm\"\n- id: buildable\n  name: \"./built.wasm\"\n  source: \"{}\"\n  watch_extensions:\n    - \"rs\"\n  build:\n    - \"sh\"\n    - \"-c\"\n    - \"{}\"\n",
      src_dir.display(),
      build_script
    ),
  )
  .unwrap();

  let port = crate::common::free_loopback_port();

  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
  let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
  let mut wcfg = base_worker_config(cfg_path.clone());
  wcfg.allow_unsigned_wasm = true;
  let dev_opts = DevOptions {
    config: wcfg,
    build: BuildRunOptions::default(),
    plugins: Vec::new(),
    skip_build: false,
    env: EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() },
    debounce_ms: 40,
    hmr_port: port,
    hmr_port_explicit: true,
    no_hmr: false,
  };
  let dev_handle = tokio::spawn(async move {
    run_dev_with_shutdown(dev_opts, &BTreeMap::new(), async move {
      let _ = ready_tx.send(());
      let _ = shutdown_rx.await;
    })
    .await
  });

  if tokio::time::timeout(Duration::from_secs(8), ready_rx).await.expect("dev server startup timed out").is_err() {
    let res = dev_handle.await.expect("join dev task");
    panic!("dev server exited early: {res:?}");
  }

  // 1. Fetch /hmr/client.js to obtain session cookie.
  let mut js_stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.expect("connect HMR client.js");
  js_stream.write_all(format!("GET {HMR_CLIENT_ROUTE} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
  let mut js_resp = String::new();
  js_stream.read_to_string(&mut js_resp).await.unwrap();
  assert!(js_resp.starts_with("HTTP/1.1 200"), "client.js response: {js_resp}");
  let cookie = js_resp
    .lines()
    .find_map(|l| {
      let (k, v) = l.split_once(':')?;
      if k.eq_ignore_ascii_case("set-cookie") { v.trim().split(';').next().map(str::to_owned) } else { None }
    })
    .expect("Set-Cookie header on /hmr/client.js");

  // 1b. Replaying the read-only session cookie token as Authorization: Bearer on POST /hmr/reload must fail with 401.
  let cookie_val = cookie.split_once('=').map(|(_, v)| v).expect("cookie key=value");
  let mut reload_stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.expect("connect HMR reload");
  reload_stream
    .write_all(
      format!("POST /hmr/reload HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {cookie_val}\r\nContent-Type: application/x-postcard\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .as_bytes(),
    )
    .await
    .unwrap();
  let mut reload_resp = String::new();
  reload_stream.read_to_string(&mut reload_resp).await.unwrap();
  assert!(reload_resp.starts_with("HTTP/1.1 401"), "replaying events cookie as Bearer on /hmr/reload must return 401, got: {reload_resp}");

  // 2. Open /hmr/events SSE stream.
  let mut sse_stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.expect("connect HMR events");
  sse_stream.write_all(format!("GET {HMR_EVENTS_ROUTE} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\n\r\n").as_bytes()).await.unwrap();

  let mut sse_buf = String::new();
  let mut wait_for_sse = async |needle: &str| {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    let mut chunk = [0u8; 4096];
    loop {
      if sse_buf.contains(needle) {
        return sse_buf.clone();
      }
      let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
      assert!(!rem.is_zero(), "timed out waiting for SSE `{needle}`, buffer so far:\n{sse_buf}");
      let n = tokio::time::timeout(rem, sse_stream.read(&mut chunk)).await.unwrap_or_else(|_| panic!("timed out waiting for SSE `{needle}`, buffer:\n{sse_buf}")).expect("read SSE");
      assert!(n > 0, "SSE stream closed before `{needle}`, buffer:\n{sse_buf}");
      sse_buf.push_str(&String::from_utf8_lossy(&chunk[..n]));
    }
  };

  // Wait for initial connected frame.
  let _ = wait_for_sse("event: connected").await;

  // 3. CSS edit in base dir emits css-updated; ignored dirs (target/, .git/) emit nothing.
  std::fs::write(target_dir.join("ignored.css"), "body { color: red; }\n").unwrap();
  std::fs::write(git_dir.join("ignored.css"), "body { color: blue; }\n").unwrap();
  std::fs::write(&css_file, "body { color: green; }\n").unwrap();
  let snap = wait_for_sse("event: css-update").await;
  assert!(!snap.contains("ignored.css"), "ignored dirs must not emit HMR events:\n{snap}");

  // 4. Prebuilt .wasm overwrite emits reloaded.
  std::fs::write(&prebuilt_wasm, &wasm_v2).unwrap();
  let _ = wait_for_sse("prebuilt.wasm").await;

  // 5. Template edit emits full-reload when template feature is enabled.
  #[cfg(feature = "template")]
  {
    std::fs::write(dir.path().join("page.cordis"), "<h1>Updated</h1>\n").unwrap();
    let _ = wait_for_sse("event: full-reload").await;
  }

  // 6. Failing dev rebuild broadcasts ReloadEvent::Failed with phase "compile".
  std::fs::write(&fail_flag, "1").unwrap();
  std::fs::write(&src_file, "// trigger compile failure\n").unwrap();
  let fail_snap = wait_for_sse("event: failed").await;
  assert!(fail_snap.contains("\"phase\":\"compile\""), "expected compile phase in failed event:\n{fail_snap}");

  // 7. Fixing build and editing source triggers successful rebuild and ReloadEvent::Reloaded.
  std::fs::remove_file(&fail_flag).unwrap();
  std::fs::write(&src_file, "// trigger recovery\n").unwrap();
  let rec_snap = wait_for_sse("built.wasm").await;
  assert!(rec_snap.contains("event: reloaded"), "expected reloaded event on recovery:\n{rec_snap}");

  drop(sse_stream);
  let _ = shutdown_tx.send(());
  let exit_code = dev_handle.await.unwrap().expect("clean dev shutdown");
  assert_eq!(exit_code, 0);
}

#[cfg(unix)]
fn build_config_logging_plugin_wasm() -> Vec<u8> {
  const WAT: &str = r#"
(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (type $level (enum "trace" "debug" "info" "warn" "error"))
    (export "level" (type $level_t (eq $level)))
    (export "log" (func $log (param "level" $level_t) (param "message" string)))
  ))
  (core module $mem_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get 2) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $mem))
  (alias core export $mem_inst "realloc" (core func $realloc))
  (alias export $host "log" (func $host_log))
  (core func $host_log_lower (canon lower (func $host_log) (memory $mem)))
  (core module $impl_mod
    (import "env" "memory" (memory 1))
    (import "host" "log" (func $log (param i32 i32 i32)))
    (func (export "apply") (param $ptr i32) (param $len i32) (result i32)
      (local $i i32)
      (local $b i32)
      (block $done
        (loop $lp
          (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
          (local.set $b (i32.load8_u (i32.add (local.get $ptr) (local.get $i))))
          (if (i32.or (i32.lt_u (local.get $b) (i32.const 32)) (i32.ge_u (local.get $b) (i32.const 127)))
            (then (i32.store8 (i32.add (local.get $ptr) (local.get $i)) (i32.const 32)))
          )
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br $lp)
        )
      )
      (call $log (i32.const 3) (local.get $ptr) (local.get $len))
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 16))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "dispose"))
  )
  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance (export "memory" (memory $mem))))
    (with "host" (instance (export "log" (func $host_log_lower))))
  ))
  (func $apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $impl_inst "apply") (memory $mem) (realloc $realloc)))
  (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $impl_inst "on-event") (memory $mem) (realloc $realloc)))
  (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $impl_inst "on-call") (memory $mem) (realloc $realloc)))
  (func $dispose (canon lift (core func $impl_inst "dispose") (memory $mem) (realloc $realloc)))
  (instance $g (export "apply" (func $apply)) (export "on-event" (func $on_event)) (export "on-call" (func $on_call)) (export "dispose" (func $dispose)))
  (export "cordis:plugin/guest@1.0.0" (instance $g))
)
"#;
  wat::parse_str(WAT).expect("parse config-logging observer WAT")
}

#[cfg(unix)]
async fn wait_for_file_contains(path: &std::path::Path, needle: &str, timeout: Duration) -> String {
  let deadline = tokio::time::Instant::now() + timeout;
  let watch_fs = cordis_fs::Fs::new();
  let _watch_mount = watch_fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  let dir = path.parent().expect("watched file must have a parent directory");
  let dir_url = url::Url::from_directory_path(std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf())).unwrap();
  let file_name = path.file_name().unwrap().to_string_lossy().into_owned();
  let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(8);
  let watcher = watch_fs
    .watch(dir_url, cordis_fs::WatchOptions { debounce_ms: Some(10), filter: Some(cordis_fs::WatchFilter::Predicate(Arc::new(move |rel: &str, _| rel.replace('\\', "/").ends_with(&file_name)))) })
    .unwrap();
  let unsub = watcher.on_change(move |_| {
    let _ = tx.try_send(());
  });
  let result = loop {
    let contents = std::fs::read_to_string(path).unwrap_or_default();
    if contents.contains(needle) {
      break contents;
    }
    match tokio::time::timeout_at(deadline, rx.recv()).await {
      Ok(Some(())) => {}
      Ok(None) | Err(_) => {
        let final_contents = std::fs::read_to_string(path).unwrap_or_default();
        if final_contents.contains(needle) {
          break final_contents;
        }
        unsub();
        watcher.dispose();
        panic!("timed out waiting for `{}` to contain `{needle}`; actual contents:\n{final_contents}", path.display());
      }
    }
  };
  unsub();
  watcher.dispose();
  result
}

#[cfg(unix)]
async fn stop_child_gracefully(child: &mut tokio::process::Child) {
  if let Some(pid) = child.id() {
    let _ = std::process::Command::new("kill").args(["-INT", &pid.to_string()]).status();
  }
  if tokio::time::timeout(Duration::from_secs(5), child.wait()).await.is_err() {
    let _ = child.kill().await;
    let _ = child.wait().await;
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_live_env_reflects_edits_deletions_and_process_env_shadowing() {
  let dir = TempDir::new("live-env-reader");
  let cfg_path = dir.path().join("cordis.yml");
  let env_path = dir.path().join(".env");

  std::fs::write(&env_path, "DYNAMIC_KEY=v1\nREMOVABLE_KEY=present\nSHADOWED_KEY=from-dotenv-v1\n").unwrap();
  std::fs::write(&cfg_path, "- id: env-svc\n  name: \"@cordisjs/env\"\n  config:\n    summary: \"${DYNAMIC_KEY}|${REMOVABLE_KEY:-unset}|${SHADOWED_KEY}\"\n").unwrap();

  let mut cfg = base_worker_config(cfg_path);
  cfg.watch = true;
  let svc = build_logger(&cfg).unwrap();
  let mut penv = BTreeMap::new();
  penv.insert("SHADOWED_KEY".into(), "from-os".into());

  let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot watch runtime");
  let live_env = rt.live_env();

  let snap1 = live_env.snapshot();
  assert_eq!(snap1.get("DYNAMIC_KEY").map(String::as_str), Some("v1"));
  assert_eq!(snap1.get("REMOVABLE_KEY").map(String::as_str), Some("present"));
  assert_eq!(snap1.get("SHADOWED_KEY").map(String::as_str), Some("from-os"));

  let try_get_std_env = |r: &NativeRuntime| {
    r.ctx().get_named::<cordis_cli::cli::env::LoadedEnv>("std:env").or_else(|| r.include().children().into_iter().find_map(|(_, f)| f.ctx().get_named::<cordis_cli::cli::env::LoadedEnv>("std:env")))
  };
  let (svc_notify, _svc_sub) = subscribe_service_notify(&rt);

  std::fs::write(&env_path, "DYNAMIC_KEY=v2\nSHADOWED_KEY=from-dotenv-v2\n").unwrap();
  let reloaded = wait_notified(&svc_notify, Duration::from_secs(5), || {
    let cur = live_env.snapshot();
    cur.get("DYNAMIC_KEY").map(String::as_str) == Some("v2") && !cur.contains_key("REMOVABLE_KEY") && try_get_std_env(&rt).is_some_and(|e| e.env.get("DYNAMIC_KEY") == Some("v2"))
  })
  .await;
  assert!(reloaded, "expected live_env snapshot to reflect .env edit and deletion");

  let snap2 = live_env.snapshot();
  assert_eq!(snap2.get("DYNAMIC_KEY").map(String::as_str), Some("v2"));
  assert!(!snap2.contains_key("REMOVABLE_KEY"));
  assert_eq!(snap2.get("SHADOWED_KEY").map(String::as_str), Some("from-os"));

  let std_env = try_get_std_env(&rt).expect("std:env registered");
  assert_eq!(std_env.env.get("DYNAMIC_KEY"), Some("v2"));
  assert_eq!(std_env.env.get("REMOVABLE_KEY"), None);
  assert_eq!(std_env.env.get("SHADOWED_KEY"), Some("from-os"));

  rt.shutdown().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_run_in_process_watch_reloads_dotenv_edits_deletions_and_preserves_process_env() {
  let dir = TempDir::new("cli-inproc-watch-env");
  let cfg_path = dir.path().join("cordis.yml");
  let env_path = dir.path().join(".env");
  let log_path = dir.path().join("cordis.out.log");
  let observer_wasm = dir.path().join("observer.wasm");

  std::fs::write(&observer_wasm, build_config_logging_plugin_wasm()).unwrap();
  std::fs::write(&env_path, "DYNAMIC_KEY=v1\nREMOVABLE_KEY=present\nSHADOWED_KEY=from-dotenv-v1\n").unwrap();
  std::fs::write(&cfg_path, "- id: env-observer\n  name: \"./observer.wasm\"\n  config:\n    summary: \"DYNAMIC=${DYNAMIC_KEY}|REMOVABLE=${REMOVABLE_KEY:-unset}|SHADOWED=${SHADOWED_KEY}\"\n")
    .unwrap();

  let out_file = std::fs::File::create(&log_path).expect("create log file");
  let err_file = out_file.try_clone().expect("clone log file");
  let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_cordis"))
    .current_dir(dir.path())
    .env("SHADOWED_KEY", "from-os")
    .env_remove("DYNAMIC_KEY")
    .env_remove("REMOVABLE_KEY")
    .args(["run", "--in-process", "--watch", "--allow-unsigned-wasm", cfg_path.to_str().unwrap()])
    .stdout(std::process::Stdio::from(out_file))
    .stderr(std::process::Stdio::from(err_file))
    .spawn()
    .expect("spawn cordis run --in-process --watch");

  let _ = wait_for_file_contains(&log_path, "DYNAMIC=v1|REMOVABLE=present|SHADOWED=from-os", Duration::from_secs(8)).await;

  // Edit DYNAMIC_KEY, delete REMOVABLE_KEY, and attempt to override OS-shadowed SHADOWED_KEY.
  std::fs::write(&env_path, "DYNAMIC_KEY=v2\nSHADOWED_KEY=from-dotenv-v2\n").unwrap();
  let _ = wait_for_file_contains(&log_path, "DYNAMIC=v2|REMOVABLE=unset|SHADOWED=from-os", Duration::from_secs(8)).await;

  stop_child_gracefully(&mut child).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_dev_reloads_dotenv_for_runtime_and_debounced_plugin_rebuilds() {
  let dir = TempDir::new("cli-dev-watch-env");
  let cfg_path = dir.path().join("cordis.yml");
  let env_path = dir.path().join(".env");
  let log_path = dir.path().join("cordis.out.log");
  let build_log = dir.path().join("build-env.log");
  let src_dir = dir.path().join("plug-src");
  let src_file = src_dir.join("main.rs");
  let stub_wasm = dir.path().join("stub.wasm");
  let out_wasm = dir.path().join("plug.wasm");
  let observer_wasm = dir.path().join("observer.wasm");

  std::fs::create_dir_all(&src_dir).unwrap();
  std::fs::write(&src_file, "// v1\n").unwrap();
  std::fs::write(&stub_wasm, build_static_plugin_wasm(b"v1", b"ev")).unwrap();
  std::fs::write(&observer_wasm, build_config_logging_plugin_wasm()).unwrap();
  std::fs::write(&env_path, "DYNAMIC_KEY=v1\nREMOVABLE_KEY=present\nSHADOWED_KEY=from-dotenv-v1\n").unwrap();

  std::fs::write(
    &cfg_path,
    format!(
      "- id: env-observer\n  name: \"./observer.wasm\"\n  config:\n    summary: \"DYNAMIC=${{DYNAMIC_KEY}}|REMOVABLE=${{REMOVABLE_KEY:-unset}}|SHADOWED=${{SHADOWED_KEY}}\"\n- id: buildable\n  name: \"./plug.wasm\"\n  source: \"{}\"\n  build:\n    - sh\n    - -c\n    - |\n      cp '{}' '{}'\n      printf 'DYNAMIC=%s|REMOVABLE=%s|SHADOWED=%s\\n' \"$DYNAMIC_KEY\" \"$REMOVABLE_KEY\" \"$SHADOWED_KEY\" >> '{}'\n",
      src_dir.display(),
      stub_wasm.display(),
      out_wasm.display(),
      build_log.display(),
    ),
  )
  .unwrap();

  let out_file = std::fs::File::create(&log_path).expect("create log file");
  let err_file = out_file.try_clone().expect("clone log file");
  let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_cordis"))
    .current_dir(dir.path())
    .env("SHADOWED_KEY", "from-os")
    .env_remove("DYNAMIC_KEY")
    .env_remove("REMOVABLE_KEY")
    .args(["dev", "--allow-unsigned-wasm", "--no-hmr", "--debounce", "40", cfg_path.to_str().unwrap()])
    .stdout(std::process::Stdio::from(out_file))
    .stderr(std::process::Stdio::from(err_file))
    .spawn()
    .expect("spawn cordis dev");

  let _ = wait_for_file_contains(&build_log, "DYNAMIC=v1|REMOVABLE=present|SHADOWED=from-os", Duration::from_secs(8)).await;
  let _ = wait_for_file_contains(&log_path, "DYNAMIC=v1|REMOVABLE=present|SHADOWED=from-os", Duration::from_secs(8)).await;

  // Edit DYNAMIC_KEY, delete REMOVABLE_KEY, and attempt to override OS-shadowed SHADOWED_KEY.
  std::fs::write(&env_path, "DYNAMIC_KEY=v2\nSHADOWED_KEY=from-dotenv-v2\n").unwrap();
  let _ = wait_for_file_contains(&log_path, "DYNAMIC=v2|REMOVABLE=unset|SHADOWED=from-os", Duration::from_secs(8)).await;

  // Trigger a debounced plugin rebuild and verify it receives the reloaded live_env snapshot.
  std::fs::write(&src_file, "// v2\n").unwrap();
  let _ = wait_for_file_contains(&build_log, "DYNAMIC=v2|REMOVABLE=|SHADOWED=from-os", Duration::from_secs(8)).await;

  stop_child_gracefully(&mut child).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_dev_supports_plugin_filter_rejects_unknown_ids_and_skip_build() {
  let dir = TempDir::new("dev-plugin-skip-build");
  let cfg_path = dir.path().join("cordis.yml");
  let src_a = dir.path().join("plug-a");
  let src_b = dir.path().join("plug-b");
  let stub_wasm = dir.path().join("stub.wasm");
  let out_a = dir.path().join("a.wasm");
  let out_b = dir.path().join("b.wasm");
  let build_log = dir.path().join("builds.log");
  std::fs::create_dir_all(&src_a).unwrap();
  std::fs::create_dir_all(&src_b).unwrap();
  std::fs::write(src_a.join("main.rs"), "// a\n").unwrap();
  std::fs::write(src_b.join("main.rs"), "// b\n").unwrap();
  std::fs::write(&stub_wasm, build_static_plugin_wasm(b"v1", b"ev")).unwrap();

  let cp_a = format!("cp '{}' '{}' && echo a >> '{}'", stub_wasm.display(), out_a.display(), build_log.display());
  let cp_b = format!("cp '{}' '{}' && echo b >> '{}'", stub_wasm.display(), out_b.display(), build_log.display());
  std::fs::write(
    &cfg_path,
    format!(
      "- id: env-svc\n  name: \"@cordisjs/env\"\n  builds:\n    - id: alpha\n      source: \"{}\"\n      output: \"{}\"\n      build:\n        - \"sh\"\n        - \"-c\"\n        - \"{}\"\n    - id: beta\n      source: \"{}\"\n      output: \"{}\"\n      build:\n        - \"sh\"\n        - \"-c\"\n        - \"{}\"\n",
      src_a.display(),
      out_a.display(),
      cp_a,
      src_b.display(),
      out_b.display(),
      cp_b
    ),
  )
  .unwrap();

  let penv = BTreeMap::new();

  // 1. Unknown --plugin ID fails fast before NativeRuntime boots with cordis build diagnostics.
  let unknown_opts = DevOptions {
    config: base_worker_config(cfg_path.clone()),
    build: BuildRunOptions::default(),
    plugins: vec!["missing-plug".into()],
    skip_build: false,
    env: EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() },
    debounce_ms: 40,
    hmr_port: 0,
    hmr_port_explicit: false,
    no_hmr: true,
  };
  let err = run_dev_with_shutdown(unknown_opts, &penv, std::future::pending::<()>()).await.expect_err("unknown --plugin must fail fast");
  let err_msg = err.to_string();
  assert!(err_msg.contains("unknown plugin `missing-plug`"), "unexpected error: {err_msg}");
  assert!(err_msg.contains("alpha") && err_msg.contains("beta"), "error must list configured plugins: {err_msg}");
  assert!(!out_a.exists() && !out_b.exists(), "no plugin should build when --plugin is unknown");

  // 2. Empty --plugin ID fails fast before NativeRuntime boots.
  let empty_opts = DevOptions {
    config: base_worker_config(cfg_path.clone()),
    build: BuildRunOptions::default(),
    plugins: vec!["  ".into()],
    skip_build: false,
    env: EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() },
    debounce_ms: 40,
    hmr_port: 0,
    hmr_port_explicit: false,
    no_hmr: true,
  };
  let empty_err = run_dev_with_shutdown(empty_opts, &penv, std::future::pending::<()>()).await.expect_err("empty --plugin must fail fast");
  assert!(empty_err.to_string().contains("cannot be empty"), "unexpected error: {empty_err}");

  // 3. --plugin alpha builds only alpha and leaves beta unbuilt.
  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
  let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
  let mut filtered_cfg = base_worker_config(cfg_path.clone());
  filtered_cfg.allow_unsigned_wasm = true;
  let filtered_opts = DevOptions {
    config: filtered_cfg,
    build: BuildRunOptions::default(),
    plugins: vec!["alpha".into()],
    skip_build: false,
    env: EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() },
    debounce_ms: 40,
    hmr_port: 0,
    hmr_port_explicit: false,
    no_hmr: true,
  };
  let penv_c = penv.clone();
  let handle = tokio::spawn(async move {
    run_dev_with_shutdown(filtered_opts, &penv_c, async move {
      let _ = ready_tx.send(());
      let _ = shutdown_rx.await;
    })
    .await
  });
  tokio::time::timeout(Duration::from_secs(5), ready_rx).await.expect("filtered dev startup timed out").expect("filtered dev exited early");
  assert!(out_a.is_file(), "alpha must be built when selected with --plugin alpha");
  assert!(!out_b.exists(), "beta must not be built when filtered to alpha");
  let _ = shutdown_tx.send(());
  assert_eq!(handle.await.unwrap().expect("clean filtered dev shutdown"), 0);

  // 4. --skip-build skips initial build so pre-built artifact boots immediately while watch rebuilds still sign & run.
  let skip_cfg_path = dir.path().join("skip.yml");
  let prebuilt = dir.path().join("prebuilt.wasm");
  let skip_log = dir.path().join("skip-builds.log");
  std::fs::write(&prebuilt, build_static_plugin_wasm(b"v1", b"ev")).unwrap();
  let skip_cmd = format!("cp '{}' '{}' && echo rebuilt >> '{}'", stub_wasm.display(), prebuilt.display(), skip_log.display());
  std::fs::write(&skip_cfg_path, format!("- id: prebuilt-plug\n  name: \"./prebuilt.wasm\"\n  source: \"{}\"\n  build:\n    - \"sh\"\n    - \"-c\"\n    - \"{}\"\n", src_a.display(), skip_cmd))
    .unwrap();

  let (ready_tx2, ready_rx2) = tokio::sync::oneshot::channel::<()>();
  let (shutdown_tx2, shutdown_rx2) = tokio::sync::oneshot::channel::<()>();
  let mut skip_wcfg = base_worker_config(skip_cfg_path);
  skip_wcfg.allow_unsigned_wasm = true;
  let skip_opts = DevOptions {
    config: skip_wcfg,
    build: BuildRunOptions::default(),
    plugins: Vec::new(),
    skip_build: true,
    env: EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() },
    debounce_ms: 40,
    hmr_port: 0,
    hmr_port_explicit: false,
    no_hmr: true,
  };
  let handle2 = tokio::spawn(async move {
    run_dev_with_shutdown(skip_opts, &penv, async move {
      let _ = ready_tx2.send(());
      let _ = shutdown_rx2.await;
    })
    .await
  });
  tokio::time::timeout(Duration::from_secs(5), ready_rx2).await.expect("skip-build dev startup timed out").expect("skip-build dev exited early");
  assert!(!skip_log.exists(), "initial build must be skipped when --skip-build is set");

  // Editing source after startup still triggers watch rebuild.
  std::fs::write(src_a.join("main.rs"), "// trigger watch rebuild\n").unwrap();
  let _ = wait_for_file_contains(&skip_log, "rebuilt", Duration::from_secs(5)).await;

  let _ = shutdown_tx2.send(());
  assert_eq!(handle2.await.unwrap().expect("clean skip-build dev shutdown"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn env_reload_replaces_std_env_atomically_without_empty_lookup_gap() {
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

  let dir = TempDir::new("atomic-std-env");
  let cfg_path = dir.path().join("cordis.yml");
  let env_path = dir.path().join(".env");

  std::fs::write(&env_path, "SEQ=0\n").unwrap();
  std::fs::write(&cfg_path, "- id: env-svc\n  name: \"@cordisjs/env\"\n").unwrap();

  let cfg = base_worker_config(cfg_path);
  let svc = build_logger(&cfg).unwrap();
  let penv = BTreeMap::new();
  let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot runtime");

  let env_ctx = rt.include().children().into_iter().find_map(|(_, f)| f.ctx().get_named::<cordis_cli::cli::env::LoadedEnv>("std:env").map(|_| f.ctx().clone())).unwrap_or_else(|| rt.ctx().clone());
  assert_eq!(env_ctx.get_named::<cordis_cli::cli::env::LoadedEnv>("std:env").expect("initial std:env").env.get("SEQ"), Some("0"));

  let done = Arc::new(AtomicBool::new(false));
  let empty_gaps = Arc::new(AtomicUsize::new(0));
  let total_reads = Arc::new(AtomicUsize::new(0));

  let mut readers = Vec::new();
  for _ in 0..3 {
    let ctx_c = env_ctx.clone();
    let done_c = Arc::clone(&done);
    let gaps_c = Arc::clone(&empty_gaps);
    let reads_c = Arc::clone(&total_reads);
    readers.push(tokio::spawn(async move {
      while !done_c.load(Ordering::Acquire) {
        if ctx_c.get_named::<cordis_cli::cli::env::LoadedEnv>("std:env").is_none() {
          gaps_c.fetch_add(1, Ordering::Relaxed);
        }
        reads_c.fetch_add(1, Ordering::Relaxed);
        tokio::task::yield_now().await;
      }
    }));
  }

  for seq in 1..=30 {
    std::fs::write(&env_path, format!("SEQ={seq}\n")).unwrap();
    rt.env_reload().reload_all().await;
    let cur = env_ctx.get_named::<cordis_cli::cli::env::LoadedEnv>("std:env").expect("std:env present immediately after reload");
    assert_eq!(cur.env.get("SEQ"), Some(seq.to_string().as_str()));
  }

  done.store(true, Ordering::Release);
  for h in readers {
    h.await.expect("reader task");
  }

  assert_eq!(empty_gaps.load(Ordering::Relaxed), 0, "atomic Context::set_named must never expose an empty std:env lookup gap");
  assert!(total_reads.load(Ordering::Relaxed) > 0, "concurrent readers should have polled std:env");

  rt.shutdown().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_dev_guards_ephemeral_keygen_and_rejects_unsigned_unselected_plugins() {
  use cordis_integrity::MlDsa65Keypair;
  use cordis_package_wasm::{encode_wasm_envelope, sign_wasm_artifact};

  let dir = TempDir::new("dev-signing-guard");
  let cfg_path = dir.path().join("cordis.yml");
  let src_a = dir.path().join("plug-a");
  let src_b = dir.path().join("plug-b");
  let stub_wasm = dir.path().join("stub.wasm");
  let out_a = dir.path().join("a.wasm");
  let out_b = dir.path().join("b.wasm");
  std::fs::create_dir_all(&src_a).unwrap();
  std::fs::create_dir_all(&src_b).unwrap();
  let wasm_bytes = build_static_plugin_wasm(b"v1", b"ev");
  std::fs::write(&stub_wasm, &wasm_bytes).unwrap();
  std::fs::write(&out_b, &wasm_bytes).unwrap();

  let cp_a = format!("cp '{}' '{}'", stub_wasm.display(), out_a.display());
  let cp_b = format!("cp '{}' '{}'", stub_wasm.display(), out_b.display());
  std::fs::write(
    &cfg_path,
    format!(
      "- id: alpha\n  name: \"./a.wasm\"\n  source: \"{}\"\n  build:\n    - \"sh\"\n    - \"-c\"\n    - \"{}\"\n- id: beta\n  name: \"./b.wasm\"\n  source: \"{}\"\n  build:\n    - \"sh\"\n    - \"-c\"\n    - \"{}\"\n",
      src_a.display(),
      cp_a,
      src_b.display(),
      cp_b
    ),
  )
  .unwrap();

  let penv = BTreeMap::new();

  // 1. --plugin alpha when beta.wasm is unsigned and allow_unsigned_wasm is false returns an actionable error.
  let mut unsigned_cfg = base_worker_config(cfg_path.clone());
  unsigned_cfg.base_url = Some(dir.path().to_string_lossy().into_owned());
  unsigned_cfg.allow_unsigned_wasm = false;
  let unsigned_opts = DevOptions {
    config: unsigned_cfg,
    build: BuildRunOptions::default(),
    plugins: vec!["alpha".into()],
    skip_build: false,
    env: EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() },
    debounce_ms: 40,
    hmr_port: 0,
    hmr_port_explicit: false,
    no_hmr: true,
  };
  let err = run_dev_with_shutdown(unsigned_opts, &penv, std::future::pending::<()>()).await.expect_err("unsigned unselected plugin must fail with actionable error");
  let msg = err.to_string();
  assert!(msg.contains("beta"), "error must name unselected plugin: {msg}");
  assert!(msg.contains("--allow-unsigned-wasm") && msg.contains("--trust-key"), "error must be actionable: {msg}");

  // 2. Signing beta.wasm and providing --trust-key keeps existing trust keys intact and boots cleanly.
  let kp = MlDsa65Keypair::generate().unwrap();
  let pk_path = dir.path().join("beta.ml-dsa-65.pk");
  std::fs::write(&pk_path, kp.public_key().to_bytes()).unwrap();
  let env_b = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("beta".into()), None).unwrap();
  std::fs::write(cordis_package_wasm::wasm_signature_sidecar_path(&out_b), encode_wasm_envelope(&env_b).unwrap()).unwrap();

  let mut trusted_cfg = base_worker_config(cfg_path.clone());
  trusted_cfg.base_url = Some(dir.path().to_string_lossy().into_owned());
  trusted_cfg.allow_unsigned_wasm = false;
  trusted_cfg.trust_keys = vec![pk_path.to_string_lossy().into_owned()];
  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
  let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
  let trusted_opts = DevOptions {
    config: trusted_cfg,
    build: BuildRunOptions::default(),
    plugins: vec!["alpha".into()],
    skip_build: false,
    env: EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() },
    debounce_ms: 40,
    hmr_port: 0,
    hmr_port_explicit: false,
    no_hmr: true,
  };
  let penv_c = penv.clone();
  let handle = tokio::spawn(async move {
    run_dev_with_shutdown(trusted_opts, &penv_c, async move {
      let _ = ready_tx.send(());
      let _ = shutdown_rx.await;
    })
    .await
  });
  tokio::time::timeout(Duration::from_secs(5), ready_rx).await.expect("trusted filtered dev timed out").expect("trusted filtered dev exited early");
  let _ = shutdown_tx.send(());
  assert_eq!(handle.await.unwrap().expect("clean shutdown"), 0);

  // 3. --skip-build with allow_unsigned_wasm=false does not generate an ephemeral signing key or sign a.wasm.
  let sig_a = cordis_package_wasm::wasm_signature_sidecar_path(&out_a);
  let _ = std::fs::remove_file(&sig_a);
  let mut skip_cfg = base_worker_config(cfg_path);
  skip_cfg.base_url = Some(dir.path().to_string_lossy().into_owned());
  skip_cfg.allow_unsigned_wasm = false;
  skip_cfg.trust_keys = vec![pk_path.to_string_lossy().into_owned()];
  let skip_opts = DevOptions {
    config: skip_cfg,
    build: BuildRunOptions::default(),
    plugins: Vec::new(),
    skip_build: true,
    env: EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() },
    debounce_ms: 40,
    hmr_port: 0,
    hmr_port_explicit: false,
    no_hmr: true,
  };
  let skip_err = run_dev_with_shutdown(skip_opts, &penv, std::future::pending::<()>()).await.expect_err("skip-build without signature for a.wasm must fail strict boot");
  assert!(!sig_a.exists(), "skip-build must not sign a.wasm: {skip_err}");
}

#[cfg(unix)]
#[tokio::test]
async fn run_dev_defers_runtime_boot_until_failing_initial_build_recovers() {
  let dir = TempDir::new("dev-defer-boot");
  let src_dir = dir.path().join("plug");
  std::fs::create_dir_all(&src_dir).unwrap();
  let trigger = src_dir.join("src.txt");
  std::fs::write(&trigger, "broken").unwrap();
  let stub_wasm = dir.path().join("stub.wasm");
  std::fs::write(&stub_wasm, crate::common::build_static_plugin_wasm(b"ok", b"ev")).unwrap();
  let out_wasm = dir.path().join("plug.wasm");
  let failed_marker = dir.path().join("initial-build-failed");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(
    &cfg_path,
    format!(
      "- id: plug\n  name: ./plug.wasm\n  source: \"{}\"\n  watch_extensions: [\"txt\"]\n  build:\n    - \"sh\"\n    - \"-c\"\n    - \"if grep -q fixed '{}'; then cp '{}' '{}'; else touch '{}' && exit 1; fi\"\n",
      src_dir.display(),
      trigger.display(),
      stub_wasm.display(),
      out_wasm.display(),
      failed_marker.display(),
    ),
  )
  .unwrap();

  let port = crate::common::free_loopback_port();
  let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
  let mut cfg = base_worker_config(cfg_path);
  cfg.base_url = Some(dir.path().to_string_lossy().into_owned());
  cfg.allow_unsigned_wasm = true;
  let opts = DevOptions {
    config: cfg,
    build: BuildRunOptions::default(),
    plugins: Vec::new(),
    skip_build: false,
    env: EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() },
    debounce_ms: 30,
    hmr_port: port,
    hmr_port_explicit: false,
    no_hmr: false,
  };
  let penv = BTreeMap::new();
  let handle = tokio::spawn(async move {
    run_dev_with_shutdown(opts, &penv, async move {
      let _ = shutdown_rx.await;
    })
    .await
  });

  // Deterministically wait until the initial build attempt runs and fails; HMR must not bind yet.
  tokio::time::timeout(Duration::from_secs(4), async {
    let mut tick = tokio::time::interval(Duration::from_millis(10));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    while !failed_marker.is_file() {
      tick.tick().await;
    }
  })
  .await
  .expect("initial build attempt should run and record failure marker");
  assert!(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_err(), "HMR port must not bind before initial build succeeds");

  // Fix the source file -> pre-boot watch loop rebuilds and boots NativeRuntime + HMR.
  std::fs::write(&trigger, "fixed").unwrap();
  tokio::time::timeout(Duration::from_secs(5), async {
    let mut tick = tokio::time::interval(Duration::from_millis(25));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
      tick.tick().await;
      if out_wasm.is_file() && tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
        break;
      }
      if !out_wasm.is_file() {
        // Re-touch in case watch arming raced with the first write.
        let _ = std::fs::write(&trigger, "fixed\n");
      }
    }
  })
  .await
  .expect("pre-boot watch loop should rebuild and boot HMR once source is fixed");

  let _ = shutdown_tx.send(());
  assert_eq!(handle.await.unwrap().expect("clean shutdown"), 0);
}

#[tokio::test]
async fn native_runtime_derives_cli_capability_ceiling_and_clamps_allowed_env() {
  let dir = TempDir::new("cli-cap-ceiling");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(
    &cfg_path,
    "- id: my-plug\n  name: ./nonexistent-disabled.wasm\n  disabled: true\n  allowed_provides: [disabled_svc]\n- id: act\n  name: \"@cordisjs/timer\"\n  allowed_provides: [my_svc]\n  allowed_events: [lifecycle:disposed]\n  allowed_env: [ALLOWED_KEY, DENIED_KEY]\n  allowed_kv_stores: [main_kv]\n  allowed_variables: [VAR_A]\n  allowed_outbound_hosts: [\"api.example.com\"]\n  inject: [std:fs]\n",
  )
  .unwrap();

  let mut cfg = base_worker_config(cfg_path);
  cfg.base_url = Some(dir.path().to_string_lossy().into_owned());
  cfg.env_allow = vec!["ALLOWED_KEY".into()];
  let svc = build_logger(&cfg).expect("logger");
  let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&BTreeMap::new())).await.expect("boot runtime");
  let policy = rt.wasm_loader().capability_ceiling();
  assert!(policy.is_per_plugin(), "CLI runtime must use per-plugin capability ceilings");
  let default_caps = rt.wasm_loader().capabilities();
  assert!(!default_caps.allowed_provides().contains("my_svc"), "default ceiling for unknown plugins must remain deny-all");
  assert!(!policy.ceiling_for_plugin("my-plug").allowed_provides().contains("disabled_svc"));
  let caps = policy.ceiling_for_plugin("act");
  assert!(caps.allowed_provides().contains("my_svc"));
  assert!(!caps.allowed_provides().contains("disabled_svc"));
  assert!(caps.allowed_events().contains("lifecycle:disposed"));
  assert!(caps.allowed_env().contains("ALLOWED_KEY"));
  assert!(!caps.allowed_env().contains("DENIED_KEY"), "allowed_env must be clamped against config.env_allow");
  assert!(caps.allowed_kv_stores().contains("main_kv"));
  assert!(caps.allowed_variables().contains("VAR_A"));
  assert!(caps.allowed_inject().contains("std:fs"));
  assert!(!caps.allowed_outbound_hosts().is_empty());
  rt.shutdown().await;
}
