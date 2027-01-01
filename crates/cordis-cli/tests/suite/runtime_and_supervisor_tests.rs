use crate::common;
#[cfg(any(feature = "builder", feature = "template"))]
use crate::common::base_worker_config;
use crate::common::{TestProject, assert_err_contains, cfg_val, keygen, ps, rd, wr};
#[cfg(feature = "builder")]
use crate::common::{boot_runtime_with_env as boot_rt, build_static_plugin_wasm, dev_opts, no_env_opts, spawn_dev_ready, subscribe_service_notify, wait_notified};
#[cfg(all(feature = "json", feature = "server", feature = "http", feature = "template"))]
use cordis_cli::export_config_json_schema;
#[cfg(any(feature = "builder", feature = "template"))]
use cordis_cli::{BootOptions, NativeRuntime};
use cordis_cli::{
  BuiltinTemplate, ColorChoice, ComponentMap, CreateArgs, DEFAULT_MAX_FRAME_SIZE, DaemonConfig, EXIT_CODE_FATAL, EXIT_CODE_RELOAD, EnvLoadOptions, ExitDecision, FRAME_HEADER_LEN, HeartbeatPayload,
  Include, IncludeConfig, IpcError, IpcMessage, ScaffoldOptions, SignalKind, SupervisorPolicy, WatchBatch, WatchDebouncer, WorkerConfig, WorkerExitStatus, build_logger, decode_frame, encode_frame,
  load_cli_env_for_config, load_secret_key, lookup_config_key, read_frame, resolve_config_sync, resolve_worker_wasm_capabilities, run_debounced_channel_loop, run_scaffold_with_args,
  validate_log_rotate_spec, write_frame,
};
#[cfg(feature = "builder")]
use cordis_cli::{
  CheckOptions, CheckStatus, CliAction, DevExec, DevOptions, DoctorOptions, LoadedEnv, MAX_CONFIG_FILE_BYTES, MAX_KEY_FILE_BYTES, MAX_LEDGER_FILE_BYTES, MAX_MANIFEST_FILE_BYTES,
  MAX_SIGNATURE_FILE_BYTES, MAX_WASM_FILE_BYTES, SignLedgerOptions, SignWasmOptions, VerifyLedgerOptions, VerifyWasmOptions, atomic_write_wasm, build_dependency_graph_from_value, find_command,
  load_secret_key_async, load_wasm_manifest_file, lookup_config_key_with_paths, parse_args, read_bounded_string_async, run_check, run_command_bounded, run_dev, run_doctor, run_sign_ledger,
  run_sign_wasm, run_verify_ledger, run_verify_wasm, validate_rust_plugin_source,
};
#[cfg(unix)]
use cordis_cli::{ConfigBootstrap, ExitPayload, SharedState, StartPayload, Supervisor, WorkerLaunchSpec, bind_unix_listener, create_private_socket_dir, run_supervised_worker};
#[cfg(feature = "hmr")]
use cordis_cli::{
  HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_SESSION_COOKIE_NAME, HmrHttpControl, HmrReloadRequest, HmrServerHandle, MAX_HMR_RELOAD_PATH_LEN, MAX_HMR_RELOAD_PATHS, WasmHmr,
};
use cordis_core::{Component, Context, EffectOutput};
use cordis_fs::{Fs, LocalFs};
#[cfg(feature = "builder")]
use cordis_fs::{WatchFilter, WatchOptions};
#[cfg(feature = "builder")]
use cordis_integrity::IntegrityLedger;
use cordis_integrity::MlDsa65Keypair;
#[cfg(feature = "builder")]
use cordis_logger::LogValue;
use cordis_logger::OutputFormat;
#[cfg(all(feature = "builder", feature = "hmr"))]
use cordis_package_wasm::{CompileOptions, ComponentOptions, WasmSource, WasmTrustPolicy};
#[cfg(feature = "hmr")]
use cordis_package_wasm::{WasmPluginLoader, WasmResourceProfile};
use cordis_package_wasm::{WasmPluginManifest, sign_wasm_artifact};
#[cfg(feature = "builder")]
use cordis_package_wasm::{decode_wasm_envelope, encode_wasm_envelope, wasm_signature_sidecar_path};
use cordis_spec::ConfigValue;
use std::collections::{BTreeMap, HashMap};
#[cfg(feature = "builder")]
use std::fs::File;
use std::fs::Permissions;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
#[cfg(feature = "hmr")]
use tokio::io::AsyncReadExt;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(feature = "hmr")]
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
#[cfg(all(feature = "builder", feature = "hmr"))]
use tokio::sync::oneshot;
use tokio::sync::{Notify, mpsc};
fn tmp_leftovers(dir: &Path) -> Vec<std::fs::DirEntry> {
  std::fs::read_dir(dir).unwrap().filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().contains(".tmp.")).collect()
}
#[cfg(feature = "builder")]
fn try_std_env(rt: &NativeRuntime) -> Option<cordis_core::Scoped<LoadedEnv>> {
  rt.ctx().get_named::<LoadedEnv>("std:env").or_else(|| rt.include().children().into_iter().find_map(|(_, f)| rt.ctx().fiber_context(&f).and_then(|c| c.get_named::<LoadedEnv>("std:env"))))
}
#[cfg(feature = "builder")]
fn tree_str(rt: &NativeRuntime) -> String {
  rt.include().effective_tree().iter().map(|v| format!("{v:?}")).collect::<Vec<_>>().join("\n")
}
#[cfg(feature = "builder")]
async fn watch_suffix(dir: &Path, suffix: &'static str, debounce_ms: u64) -> (Arc<Notify>, impl FnOnce()) {
  let fs = Fs::new();
  let mount = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let url = url::Url::from_directory_path(dir).unwrap();
  let n = Arc::new(Notify::new());
  let nc = Arc::clone(&n);
  let w = fs
    .watch_async_with(
      url,
      WatchOptions {
        debounce_ms: Some(debounce_ms),
        filter: Some(WatchFilter::Predicate(Arc::new(move |rel: &str, _| rel.replace('\\', "/").ends_with(suffix)))),
        recursive: true,
        ..Default::default()
      },
    )
    .await
    .unwrap();
  let unsub = w.on_change(move |_| nc.notify_one());
  let _ = w.wait_ready().await;
  (n, move || {
    unsub();
    w.dispose();
    drop(mount);
  })
}
#[cfg(feature = "builder")]
#[test]
fn build_logger_applies_format_file_rotation_and_surfaces_errors() {
  let dir = TestProject::new("logger");
  let log_path = dir.join("cordis.log");
  let mut cfg = base_worker_config(dir.cfg_path());
  (cfg.log_level, cfg.log_format, cfg.log_file, cfg.log_rotate, cfg.log_max_files) = (Some("debug".into()), Some(OutputFormat::Json), Some(ps(&log_path)), Some("size:1kb".into()), Some(3));
  let svc = build_logger(&cfg).expect("build_logger");
  svc.logger("test").info(vec![LogValue::from("hello json file logger")]);
  svc.flush();
  let content = rd(&log_path);
  assert!(content.contains("hello json file logger") && content.trim_start().starts_with('{'), "got: {content}");
  let mut c = cfg.clone();
  c.log_rotate = Some("not-a-valid-policy".into());
  assert_err_contains(build_logger(&c), "invalid log rotation policy");
  let mut c = base_worker_config(dir.cfg_path());
  c.log_file = Some(ps(dir.path()));
  assert_err_contains(build_logger(&c), "log");
  let mut c = cfg.clone();
  c.log_max_files = Some(0);
  assert_err_contains(build_logger(&c), "log-max-files");
  let mut c = base_worker_config(dir.cfg_path());
  c.log_rotate = Some("daily".into());
  assert_err_contains(build_logger(&c), "log-file");
  let mut c = base_worker_config(dir.cfg_path());
  c.log_max_files = Some(2);
  assert_err_contains(build_logger(&c), "log-file");
}
#[cfg(feature = "builder")]
#[test]
fn build_logger_rotates_prunes_and_preserves_format_integrity() {
  fn list_archives(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> =
      std::fs::read_dir(dir).unwrap().filter_map(Result::ok).map(|e| e.path()).filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(prefix))).collect();
    out.sort();
    out
  }
  fn decode_postcard_frames(mut raw: &[u8]) -> Vec<cordis_logger::Message> {
    let mut out = Vec::new();
    while !raw.is_empty() {
      assert!(raw.len() >= 4);
      let len = u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;
      raw = &raw[4..];
      assert!(raw.len() >= len);
      out.push(cordis_logger::Message::from_postcard(&raw[..len]).expect("valid postcard"));
      raw = &raw[len..];
    }
    out
  }
  for (label, fmt, policy) in [
    ("pretty", OutputFormat::Pretty, "size:180b"),
    ("json", OutputFormat::Json, "size:220b"),
    ("postcard", OutputFormat::Postcard, "size:160b"),
    ("daily-or-size", OutputFormat::Json, "daily-or-size:220b"),
  ] {
    let dir = TestProject::new(&format!("logger-rot-{label}"));
    let log_name = format!("{label}.log");
    let log_path = dir.join(&log_name);
    let mut cfg = base_worker_config(dir.cfg_path());
    (cfg.log_format, cfg.log_file, cfg.log_rotate, cfg.log_max_files) = (Some(fmt), Some(ps(&log_path)), Some(policy.into()), Some(2));
    let svc = build_logger(&cfg).unwrap_or_else(|e| panic!("{label}: {e}"));
    let logger = svc.logger("rot");
    for i in 0..12 {
      logger.info(vec![LogValue::from(format!("{label}-record-{i:02}-padding-0123456789abcdefghijklmnopqrstuvwxyz"))]);
    }
    svc.flush();
    let mut all = list_archives(dir.path(), &format!("{log_name}."));
    assert!(!all.is_empty() && all.len() <= 2 && log_path.is_file(), "{label}: archives={all:?}");
    all.push(log_path);
    let mut count = 0usize;
    for path in &all {
      match fmt {
        OutputFormat::Pretty => {
          for l in rd(path).lines().filter(|l| !l.trim().is_empty()) {
            assert!(l.contains(&format!("{label}-record-")));
            count += 1;
          }
        }
        OutputFormat::Json => {
          for l in rd(path).lines().filter(|l| !l.trim().is_empty()) {
            assert!(serde_json::from_str::<serde_json::Value>(l).unwrap().is_object());
            count += 1;
          }
        }
        OutputFormat::Postcard => {
          let f = decode_postcard_frames(&std::fs::read(path).unwrap());
          assert!(!f.is_empty());
          count += f.len();
        }
      }
    }
    assert!(count >= 3, "{label}: count={count}");
  }
  let d = TestProject::new("logger-rot-daily");
  let dp = d.join("daily.log");
  let mut cfg = base_worker_config(d.cfg_path());
  (cfg.log_format, cfg.log_file, cfg.log_rotate, cfg.log_max_files) = (Some(OutputFormat::Json), Some(ps(&dp)), Some("daily".into()), Some(5));
  let svc = build_logger(&cfg).unwrap();
  svc.logger("daily").info(vec![LogValue::from("daily-policy-entry")]);
  svc.flush();
  assert!(rd(&dp).contains("daily-policy-entry") && list_archives(d.path(), "daily.log.").is_empty());
}
#[cfg(all(feature = "builder", feature = "hmr"))]
crate::common::mt_test!(native_runtime_wires_trust_keys_unsigned_policy_and_hmr_policy, async {
  let dir = TestProject::new("trust-policy");
  let wasm_bytes = build_static_plugin_wasm(b"v1", b"ev");
  let (cfg_path, wasm_path) = (dir.write_file("cordis.yml", "- id: hmr\n  name: \"@cordisjs/hmr\"\n"), dir.write_file("hello.wasm", &wasm_bytes));
  let kp = MlDsa65Keypair::generate().unwrap();
  let pk_path = dir.write_file("trusted.pk", kp.public_key().to_bytes());
  let mut strict_cfg = base_worker_config(cfg_path.clone());
  (strict_cfg.allow_unsigned_wasm, strict_cfg.trust_keys) = (false, vec![ps(&pk_path)]);
  let penv = BTreeMap::new();
  let rt = boot_rt(&strict_cfg, &penv).await;
  assert_eq!(rt.wasm_loader().trust_policy(), WasmTrustPolicy::Strict);
  assert_err_contains(rt.wasm_loader().compile(WasmSource::File(wasm_path.clone()), CompileOptions::default()).await.map(|o| o.unwrap()), "signature");
  let hmr = rt
    .ctx()
    .get_named::<WasmHmr>("std:hmr")
    .or_else(|| rt.include().children().into_iter().find_map(|(_, f)| rt.ctx().fiber_context(&f).and_then(|c| c.get_named::<WasmHmr>("std:hmr"))))
    .expect("std:hmr");
  let sig_path = wasm_signature_sidecar_path(&wasm_path);
  let env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("hello".into()), None).unwrap();
  wr(&sig_path, encode_wasm_envelope(&env).unwrap());
  let compiled = rt.wasm_loader().compile(WasmSource::File(wasm_path.clone()), CompileOptions::default()).await.map(|o| o.unwrap()).expect("signed compile");
  let man = WasmPluginManifest::new("hello");
  let comp = rt.wasm_loader().into_component(compiled, ComponentOptions { inject: Default::default(), manifest: Some(man.clone()), observer: None }).unwrap();
  hmr.register(&wasm_path, comp, man, None).unwrap();
  std::fs::remove_file(&sig_path).unwrap();
  assert!(matches!(hmr.reload_path(&wasm_path).await, cordis_cli::ReloadEvent::Failed { .. }));
  rt.shutdown().await;
  let mut unsigned_cfg = base_worker_config(cfg_path);
  unsigned_cfg.allow_unsigned_wasm = true;
  let rt2 = common::boot_runtime_with_env(&unsigned_cfg, &penv).await;
  assert_eq!(rt2.wasm_loader().trust_policy(), WasmTrustPolicy::AllowUnsigned);
  assert!(rt2.wasm_loader().compile(WasmSource::File(wasm_path), CompileOptions::default()).await.map(|o| o.unwrap()).is_ok());
  rt2.shutdown().await;
});
#[cfg(feature = "builder")]
crate::common::mt_test!(native_runtime_wires_cli_wasm_plugins_manifests_and_inject, async {
  let dir = TestProject::new("cli-wasm");
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  let wasm_path = dir.write_file("cli_plug.wasm", build_static_plugin_wasm(b"ok", b"ev"));
  let manifest_path = dir.write_file("cli_plug.manifest.json", r#"{"name":"cli-plug-from-manifest","allowed_events":["demo:ping"]}"#);
  let mut cfg = base_worker_config(cfg_path.clone());
  (cfg.allow_unsigned_wasm, cfg.wasm_plugins, cfg.wasm_manifests, cfg.wasm_inject) = (true, vec!["./cli_plug.wasm".into()], vec![ps(&manifest_path)], vec!["std:logger".into()]);
  let penv = BTreeMap::new();
  let rt = boot_rt(&cfg, &penv).await;
  let loaded = rt.include().wasm_plugins().all();
  assert!(loaded.len() == 1 && loaded[0].manifest.name == "cli-plug-from-manifest" && loaded[0].manifest.inject.contains("std:logger") && loaded[0].manifest.allowed_events.contains("demo:ping"));
  rt.shutdown().await;
  let mut bad = base_worker_config(cfg_path);
  (bad.allow_unsigned_wasm, bad.wasm_plugins) = (true, vec!["./bad.so".into()]);
  let svc = build_logger(&bad).unwrap();
  assert_err_contains(NativeRuntime::boot(&bad, &svc.logger("cordis"), BootOptions { base_process_env: Some(&penv), ..Default::default() }).await, ".wasm");
  let _ = wasm_path;
});
#[cfg(feature = "builder")]
crate::common::mt_test!(native_runtime_watch_reloads_config_and_env_files, async {
  let dir = TestProject::new("watch-env");
  let env_path = dir.write_file(".env", "APP_MODE=initial-mode\n");
  let cfg_path = dir.write_file("cordis.yml", "- id: env-check\n  name: \"@cordisjs/env\"\n  config:\n    mode: ${APP_MODE}\n");
  let mut cfg = base_worker_config(cfg_path.clone());
  cfg.watch = true;
  let rt = boot_rt(&cfg, &BTreeMap::new()).await;
  assert!(tree_str(&rt).contains("initial-mode"));
  let (svc_notify, _svc_sub) = subscribe_service_notify(&rt);
  wr(&env_path, "APP_MODE=reloaded-mode\n");
  assert!(wait_notified(&svc_notify, Duration::from_secs(5), || tree_str(&rt).contains("reloaded-mode")).await);
  let (yml_notify, yml_stop) = watch_suffix(dir.path(), "cordis.yml", 100).await;
  wr(&cfg_path, "- id: env-check\n  name: \"@cordisjs/env\"\n  config:\n    mode: yml-updated-mode\n");
  let yml_reloaded = tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let n = yml_notify.notified();
      tokio::pin!(n);
      n.as_mut().enable();
      let _ = rt.include().flush().await;
      if tree_str(&rt).contains("yml-updated-mode") {
        return true;
      }
      n.await;
    }
  })
  .await
  .unwrap_or(false);
  yml_stop();
  assert!(yml_reloaded);
  rt.shutdown().await;
});
#[cfg(all(feature = "builder", feature = "hmr"))]
crate::common::mt_test!(run_dev_reports_initial_build_failures_and_manages_hmr_server_lifecycle, async {
  let dir = TestProject::new("run-dev");
  let src_dir = dir.create_dir("bad-plugin");
  let cfg_path = dir.write_file("cordis.yml", format!("plugins: []\nbuilds:\n  - id: bad-plug\n    source: \"{}\"\n    output: \"./bad.wasm\"\n    build:\n      - \"false\"\n", src_dir.display()));
  let fail_opts = DevOptions { config: base_worker_config(cfg_path.clone()), debounce_ms: 50, no_hmr: true, ..Default::default() };
  let (ftx, frx) = oneshot::channel::<()>();
  let fh = tokio::spawn(async move {
    run_dev(fail_opts, DevExec { process_env: Some(&BTreeMap::new()), ..Default::default() }, async move {
      let _ = frx.await;
    })
    .await
  });
  let _ = ftx.send(());
  assert_eq!(tokio::time::timeout(Duration::from_secs(5), fh).await.unwrap().unwrap().unwrap(), 1);
  wr(&cfg_path, "[]\n");
  let (port, tx, h) =
    common::spawn_dev_with_port_retry(|port| DevOptions { config: base_worker_config(cfg_path.clone()), debounce_ms: 50, hmr_port: port, ..Default::default() }, Some(BTreeMap::new()), false, 5).await;
  let resp = common::send_raw_http_request(port, &format!("GET {HMR_CLIENT_ROUTE} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")).await;
  assert!(resp.starts_with("HTTP/1.1 200") && resp.contains("EventSource"));
  let _ = tx.send(());
  assert_eq!(h.await.unwrap().unwrap(), 0);
  let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
  let blocked_port = blocker.local_addr().unwrap().port();
  let (tx2, h2) =
    spawn_dev_ready(DevOptions { config: base_worker_config(cfg_path), debounce_ms: 50, hmr_port: blocked_port, strict_port: true, no_hmr: true, ..Default::default() }, BTreeMap::new(), 5).await;
  let _ = tx2.send(());
  assert_eq!(h2.await.unwrap().unwrap(), 0);
  drop(blocker);
});
#[cfg(feature = "builder")]
crate::common::mt_test!(native_runtime_watch_reloads_std_env_with_update_removal_and_rollback, async {
  let dir = TestProject::new("watch-std-env");
  let env_path = dir.write_file(".env", "APP_SECRET=initial-secret\nPROC_OVERRIDE=from-file\n");
  let cfg_path = dir.write_file("cordis.yml", "- id: env-svc\n  name: \"@cordisjs/env\"\n");
  let mut cfg = base_worker_config(cfg_path.clone());
  cfg.watch = true;
  let penv = BTreeMap::from([("PROC_OVERRIDE".into(), "from-process".into())]);
  let rt = boot_rt(&cfg, &penv).await;
  let init = try_std_env(&rt).expect("std:env");
  assert_eq!((init.env.get("APP_SECRET"), init.env.get("PROC_OVERRIDE")), (Some("initial-secret"), Some("from-process")));
  let (svc_notify, _svc_sub) = subscribe_service_notify(&rt);
  wr(&env_path, "APP_SECRET=updated-secret\nPROC_OVERRIDE=from-file-v2\n");
  assert!(wait_notified(&svc_notify, Duration::from_secs(5), || try_std_env(&rt).is_some_and(|c| c.env.get("APP_SECRET") == Some("updated-secret"))).await);
  assert_eq!(try_std_env(&rt).unwrap().env.get("PROC_OVERRIDE"), Some("from-process"));
  wr(&env_path, "ADDED_KEY=fresh-val\n");
  assert!(wait_notified(&svc_notify, Duration::from_secs(5), || try_std_env(&rt).is_some_and(|c| c.env.get("ADDED_KEY") == Some("fresh-val") && c.env.get("APP_SECRET").is_none())).await);
  wr(&env_path, [0xff_u8, 0xfe_u8, 0x00_u8]);
  rt.env_reload().reload_all().await;
  assert_eq!(try_std_env(&rt).unwrap().env.get("ADDED_KEY"), Some("fresh-val"));
  wr(&cfg_path, ":::malformed: [yaml\n");
  wr(&env_path, "ADDED_KEY=after-bad-yaml\n");
  let refresh_err = rt.include().refresh_with_env(Arc::new(HashMap::from([("ADDED_KEY".into(), "after-bad-yaml".into())]))).await.unwrap_err().to_string();
  assert!(!refresh_err.is_empty(), "malformed YAML refresh must report an error");
  assert_eq!(try_std_env(&rt).unwrap().env.get("ADDED_KEY"), Some("fresh-val"));
  wr(&cfg_path, "- id: env-svc\n  name: \"@cordisjs/env\"\n");
  wr(&env_path, "ADDED_KEY=recovered-val\n");
  assert!(wait_notified(&svc_notify, Duration::from_secs(5), || try_std_env(&rt).is_some_and(|c| c.env.get("ADDED_KEY") == Some("recovered-val"))).await);
  rt.shutdown().await;
});
#[cfg(feature = "builder")]
crate::common::mt_test!(native_runtime_watch_confines_env_watchers_to_config_dir, async {
  let parent = TestProject::new("watch-confine");
  let (config_dir, outside_dir, nested_dir) = (parent.create_dir("app"), parent.create_dir("outside"), parent.create_dir("app/secrets"));
  let cfg_path = parent.write_file("app/cordis.yml", "[]\n");
  let abs_outside = parent.write_file("outside/abs.env", "ABS=1\n");
  parent.write_file("outside/parent.env", "PARENT=1\n");
  parent.write_file("outside/sym.env", "SYM=1\n");
  parent.write_file("app/secrets/custom.env", "NESTED=1\n");
  let mut env_files = vec![ps(&abs_outside), "../outside/parent.env".into(), "secrets/custom.env".into()];
  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(&outside_dir, config_dir.join("escape_link")).unwrap();
    env_files.push("escape_link/sym.env".into());
  }
  let nul_opts = EnvLoadOptions { env_files: vec!["bad\0.env".into(), "secrets/custom.env".into()], ..EnvLoadOptions::default() };
  let expected_nested = std::fs::canonicalize(&nested_dir).unwrap().join("custom.env");
  assert!(cordis_cli::resolve_watched_env_paths(&cfg_path, &nul_opts, &BTreeMap::new()).is_empty());
  let log_path = parent.join("confinement.log");
  let mut cfg = base_worker_config(cfg_path);
  (cfg.watch, cfg.log_file, cfg.env) = (true, Some(ps(&log_path)), nul_opts);
  let svc = build_logger(&cfg).unwrap();
  let penv = BTreeMap::new();
  assert_err_contains(NativeRuntime::boot(&cfg, &svc.logger("cordis"), BootOptions { base_process_env: Some(&penv), ..Default::default() }).await, "nul");
  cfg.env = EnvLoadOptions { env_files, ..EnvLoadOptions::default() };
  let rt = NativeRuntime::boot(&cfg, &svc.logger("cordis"), BootOptions { base_process_env: Some(&penv), ..Default::default() }).await.expect("boot");
  assert_eq!((rt.watched_env_paths(), rt.env_watch_count()), (std::slice::from_ref(&expected_nested), 1));
  svc.flush();
  assert!(rd(&log_path).contains("skipping .env watcher candidate"));
  rt.shutdown().await;
});
#[cfg(feature = "builder")]
#[test]
fn watch_debouncer_enforces_max_wait_and_max_pending_overflow() {
  let t0 = Instant::now();
  let ms = Duration::from_millis;
  let mut deb = WatchDebouncer::with_limits(ms(50), ms(150), 2);
  deb.push("a", t0);
  assert_eq!(deb.deadline(), Some(t0 + ms(50)));
  deb.push("a", t0 + ms(30));
  assert_eq!(deb.deadline(), Some(t0 + ms(80)));
  deb.push("a", t0 + ms(120));
  assert_eq!(deb.deadline(), Some(t0 + ms(150)));
  assert!(deb.drain_ready(t0 + ms(149)).is_none());
  let b = deb.drain_ready(t0 + ms(150)).expect("ready");
  assert!(b.items == vec!["a"] && !b.overflowed && deb.deadline().is_none());
  let t1 = t0 + ms(200);
  deb.push("x", t1);
  deb.push("y", t1 + ms(10));
  deb.push("x", t1 + ms(15));
  assert!(!deb.is_overflowed() && deb.pending_len() == 2);
  deb.push("z", t1 + ms(20));
  assert!(deb.is_overflowed() && deb.pending_len() == 2);
  let b2 = deb.drain_ready(t1 + ms(70)).expect("overflowed");
  assert!(b2.overflowed && b2.items.len() == 2 && !deb.is_overflowed() && deb.pending_len() == 0);
}
#[cfg(feature = "builder")]
crate::common::mt_test!(native_runtime_env_watcher_reloads_under_continuous_writes, async {
  let dir = TestProject::new("watch-env-starve");
  let env_path = dir.write_file(".env", "APP_MODE=v0\n");
  let cfg_path = dir.write_file("cordis.yml", "- id: env-check\n  name: \"@cordisjs/env\"\n  config:\n    mode: ${APP_MODE}\n");
  let mut cfg = base_worker_config(cfg_path);
  cfg.watch = true;
  let rt = boot_rt(&cfg, &BTreeMap::new()).await;
  assert!(tree_str(&rt).contains("v0"));
  let (svc_notify, _svc_sub) = subscribe_service_notify(&rt);
  let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
  let (writer_done, env_path_c) = (Arc::new(AtomicBool::new(false)), env_path.clone());
  let wd = Arc::clone(&writer_done);
  let writer = tokio::spawn(async move {
    for i in 1..=250u32 {
      if *stop_rx.borrow() {
        break;
      }
      wr(&env_path_c, format!("APP_MODE=v{i}\n"));
      if tokio::time::timeout(Duration::from_millis(30), stop_rx.changed()).await.is_ok() {
        break;
      }
    }
    wd.store(true, Ordering::Release);
  });
  assert!(wait_notified(&svc_notify, Duration::from_secs(5), || !tree_str(&rt).contains("\"v0\"")).await);
  assert!(!writer_done.load(Ordering::Acquire));
  let _ = stop_tx.send(true);
  writer.await.unwrap();
  wr(&env_path, "APP_MODE=v_final\n");
  assert!(wait_notified(&svc_notify, Duration::from_secs(5), || tree_str(&rt).contains("\"v_final\"")).await);
  rt.shutdown().await;
});
#[cfg(all(feature = "builder", unix))]
crate::common::mt_test!(run_dev_rebuilds_under_continuous_source_writes, async {
  let dir = TestProject::new("run-dev-starve");
  let src_dir = dir.create_dir("plug-src");
  let (src_file, stub_wasm, out_wasm, build_log) =
    (dir.write_file("plug-src/main.rs", "// v0\n"), dir.write_file("stub.wasm", build_static_plugin_wasm(b"v1", b"ev")), dir.join("plug.wasm"), dir.join("builds.log"));
  let cfg_path = dir.write_file(
    "cordis.yml",
    format!(
      "- id: fast-plug\n  name: \"./plug.wasm\"\n  source: \"{}\"\n  build: [sh, -c, \"cp '{}' '{}' && echo built >> '{}'\"]\n",
      src_dir.display(),
      stub_wasm.display(),
      out_wasm.display(),
      build_log.display()
    ),
  );
  let mut cfg = base_worker_config(cfg_path);
  cfg.allow_unsigned_wasm = true;
  let (shutdown_tx, dev_handle) = spawn_dev_ready(DevOptions { config: cfg, debounce_ms: 160, hmr_port: 0, ..Default::default() }, BTreeMap::new(), 5).await;
  let count_builds = || std::fs::read_to_string(&build_log).map(|s| s.lines().count()).unwrap_or(0);
  assert!(count_builds() >= 1);
  let (build_notify, log_stop) = watch_suffix(dir.path(), "builds.log", 10).await;
  let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
  let (writer_done, src_c) = (Arc::new(AtomicBool::new(false)), src_file.clone());
  let wd = Arc::clone(&writer_done);
  let writer = tokio::spawn(async move {
    for i in 1..=100u32 {
      if *stop_rx.borrow() {
        break;
      }
      wr(&src_c, format!("// v{i}\n"));
      if tokio::time::timeout(Duration::from_millis(70), stop_rx.changed()).await.is_ok() {
        break;
      }
    }
    wd.store(true, Ordering::Release);
  });
  assert!(wait_notified(&build_notify, Duration::from_secs(5), || count_builds() >= 2).await);
  assert!(!writer_done.load(Ordering::Acquire));
  let _ = stop_tx.send(true);
  writer.await.unwrap();
  log_stop();
  let _ = shutdown_tx.send(());
  assert_eq!(dev_handle.await.unwrap().unwrap(), 0);
});
#[cfg(all(feature = "builder", feature = "hmr"))]
crate::common::mt_test!(run_dev_wires_css_prebuilt_wasm_template_reload_and_broadcasts_compile_errors, async {
  let (wasm_v1, wasm_v2) = (build_static_plugin_wasm(b"v1", &[]), build_static_plugin_wasm(b"v2", &[]));
  let dir = TestProject::new("dev-hmr-wiring");
  let (src_dir, target_dir, git_dir) = (dir.create_dir("plug-src"), dir.create_dir("target"), dir.create_dir(".git"));
  let src_file = dir.write_file("plug-src/lib.rs", "// v1\n");
  let (fail_flag, built_wasm) = (dir.join("fail.flag"), dir.join("built.wasm"));
  let _stub_v1 = dir.write_file("stub_v1.wasm", &wasm_v1);
  let stub_v2 = dir.write_file("stub_v2.wasm", &wasm_v2);
  let prebuilt_wasm = dir.write_file("prebuilt.wasm", &wasm_v1);
  let css_file = dir.write_file("app.css", "body { color: black; }\n");
  let build_script = format!("if [ -f '{}' ]; then echo 'simulated compile error' >&2; exit 1; fi; cp '{}' '{}'", fail_flag.display(), stub_v2.display(), built_wasm.display());
  #[cfg(feature = "template")]
  let tpl_section = "- id: tpl\n  name: \"@cordisjs/template\"\n";
  #[cfg(not(feature = "template"))]
  let tpl_section = "";
  let cfg_path = dir.write_file(
    "cordis.yml",
    format!(
      "{tpl_section}- id: prebuilt\n  name: \"./prebuilt.wasm\"\n- id: buildable\n  name: \"./built.wasm\"\n  source: \"{}\"\n  watch_extensions: [rs]\n  build: [sh, -c, \"{}\"]\n",
      src_dir.display(),
      build_script
    ),
  );
  let mut wcfg = base_worker_config(cfg_path);
  wcfg.allow_unsigned_wasm = true;
  let (port, shutdown_tx, dev_handle) = common::spawn_dev_with_port_retry(
    |port| DevOptions { config: wcfg.clone(), env: no_env_opts(), debounce_ms: 40, hmr_port: port, hmr_port_explicit: true, ..Default::default() },
    Some(BTreeMap::new()),
    false,
    8,
  )
  .await;
  let js_resp = common::send_raw_http_request(port, &format!("GET {HMR_CLIENT_ROUTE} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")).await;
  assert!(js_resp.starts_with("HTTP/1.1 200"));
  let cookie =
    js_resp.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie")).and_then(|(_, v)| v.trim().split(';').next().map(str::to_owned))).expect("Set-Cookie");
  let cookie_val = cookie.split_once('=').unwrap().1;
  let reload_resp = common::send_raw_http_request(
    port,
    &format!("POST /hmr/reload HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {cookie_val}\r\nContent-Type: application/x-postcard\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
  )
  .await;
  assert!(reload_resp.starts_with("HTTP/1.1 401"));
  let mut sse_stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
  sse_stream.write_all(format!("GET {HMR_EVENTS_ROUTE} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\n\r\n").as_bytes()).await.unwrap();
  let mut sse_buf = String::new();
  let mut wait_sse = async |needle: &str| {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    let mut chunk = [0u8; 4096];
    loop {
      if sse_buf.contains(needle) {
        return sse_buf.clone();
      }
      let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
      assert!(!rem.is_zero(), "SSE timeout `{needle}`:\n{sse_buf}");
      let n = tokio::time::timeout(rem, sse_stream.read(&mut chunk)).await.unwrap_or_else(|_| panic!("SSE timeout `{needle}`:\n{sse_buf}")).unwrap();
      assert!(n > 0, "SSE closed before `{needle}`");
      sse_buf.push_str(&String::from_utf8_lossy(&chunk[..n]));
    }
  };
  let _ = wait_sse("event: connected").await;
  wr(target_dir.join("ignored.css"), "body { color: red; }\n");
  wr(git_dir.join("ignored.css"), "body { color: blue; }\n");
  wr(&css_file, "body { color: green; }\n");
  assert!(!wait_sse("event: css-update").await.contains("ignored.css"));
  wr(&prebuilt_wasm, &wasm_v2);
  let _ = wait_sse("prebuilt.wasm").await;
  #[cfg(feature = "template")]
  {
    dir.write_file("page.cordis", "<h1>Updated</h1>\n");
    let _ = wait_sse("event: full-reload").await;
  }
  wr(&fail_flag, "1");
  wr(&src_file, "// trigger compile failure\n");
  assert!(wait_sse("event: failed").await.contains("\"phase\":\"compile\""));
  std::fs::remove_file(&fail_flag).unwrap();
  wr(&src_file, "// trigger recovery\n");
  assert!(wait_sse("built.wasm").await.contains("event: reloaded"));
  drop(sse_stream);
  let _ = shutdown_tx.send(());
  assert_eq!(dev_handle.await.unwrap().unwrap(), 0);
});
#[cfg(all(feature = "builder", unix))]
fn build_config_logging_plugin_wasm() -> Vec<u8> {
  common::wasm_helpers::build_guest_component_wasm(
    common::wasm_helpers::HostImports { call: false, provide: false, emit: false, log: true },
    1,
    4096,
    r#"    (func (export "apply") (param $ptr i32) (param $len i32) (result i32)
        (local $i i32) (local $b i32)
        (block $done (loop $lp
          (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
          (local.set $b (i32.load8_u (i32.add (local.get $ptr) (local.get $i))))
          (if (i32.or (i32.lt_u (local.get $b) (i32.const 32)) (i32.ge_u (local.get $b) (i32.const 127)))
            (then (i32.store8 (i32.add (local.get $ptr) (local.get $i)) (i32.const 32))))
          (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $lp)))
        (call $log (i32.const 3) (local.get $ptr) (local.get $len))
        (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
      (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
      (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
        (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 16)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256))
      (func (export "dispose"))"#,
  )
}
#[cfg(all(feature = "builder", unix))]
async fn wait_for_file_contains(path: &Path, needle: &str, timeout: Duration) -> String {
  let deadline = tokio::time::Instant::now() + timeout;
  let watch_fs = Fs::new();
  let _mount = watch_fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let dir = path.parent().expect("parent");
  let dir_url = url::Url::from_directory_path(std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf())).unwrap();
  let fname = path.file_name().unwrap().to_string_lossy().into_owned();
  let (tx, mut rx) = mpsc::channel::<()>(8);
  let w = watch_fs
    .watch_async_with(
      dir_url,
      WatchOptions { debounce_ms: Some(10), filter: Some(WatchFilter::Predicate(Arc::new(move |rel: &str, _| rel.replace('\\', "/").ends_with(&fname)))), recursive: true, ..Default::default() },
    )
    .await
    .unwrap();
  let unsub = w.on_change(move |_| {
    let _ = tx.try_send(());
  });
  let _ = w.wait_ready().await;
  let res = loop {
    let c = std::fs::read_to_string(path).unwrap_or_default();
    if c.contains(needle) {
      break c;
    }
    match tokio::time::timeout_at(deadline, rx.recv()).await {
      Ok(Some(())) => {}
      Ok(None) | Err(_) => {
        let fc = std::fs::read_to_string(path).unwrap_or_default();
        if fc.contains(needle) {
          break fc;
        }
        unsub();
        w.dispose();
        panic!("timeout waiting for `{}` to contain `{needle}`; actual:\n{fc}", path.display());
      }
    }
  };
  unsub();
  w.dispose();
  res
}
#[cfg(all(feature = "builder", unix))]
async fn stop_child_gracefully(child: &mut tokio::process::Child) {
  if let Some(pid) = child.id() {
    let _ = std::process::Command::new("kill").args(["-INT", &pid.to_string()]).status();
  }
  if tokio::time::timeout(Duration::from_secs(5), child.wait()).await.is_err() {
    let _ = child.kill().await;
    let _ = child.wait().await;
  }
}
#[cfg(feature = "builder")]
crate::common::mt_test!(native_runtime_live_env_reflects_edits_deletions_and_process_env_shadowing, async {
  let dir = TestProject::new("live-env-reader");
  let env_path = dir.write_file(".env", "DYNAMIC_KEY=v1\nREMOVABLE_KEY=present\nSHADOWED_KEY=from-dotenv-v1\n");
  let cfg_path = dir.write_file("cordis.yml", "- id: env-svc\n  name: \"@cordisjs/env\"\n  config:\n    summary: \"${DYNAMIC_KEY}|${REMOVABLE_KEY:-unset}|${SHADOWED_KEY}\"\n");
  let mut cfg = base_worker_config(cfg_path);
  cfg.watch = true;
  let rt = boot_rt(&cfg, &BTreeMap::from([("SHADOWED_KEY".into(), "from-os".into())])).await;
  let live_env = rt.live_env();
  let s1 = live_env.snapshot();
  assert_eq!((s1.get("DYNAMIC_KEY").map(String::as_str), s1.get("REMOVABLE_KEY").map(String::as_str), s1.get("SHADOWED_KEY").map(String::as_str)), (Some("v1"), Some("present"), Some("from-os")));
  let (svc_notify, _svc_sub) = subscribe_service_notify(&rt);
  wr(&env_path, "DYNAMIC_KEY=v2\nSHADOWED_KEY=from-dotenv-v2\n");
  assert!(
    wait_notified(&svc_notify, Duration::from_secs(5), || {
      let c = live_env.snapshot();
      c.get("DYNAMIC_KEY").map(String::as_str) == Some("v2") && !c.contains_key("REMOVABLE_KEY") && try_std_env(&rt).is_some_and(|e| e.env.get("DYNAMIC_KEY") == Some("v2"))
    })
    .await
  );
  let s2 = live_env.snapshot();
  assert!(s2.get("DYNAMIC_KEY").map(String::as_str) == Some("v2") && !s2.contains_key("REMOVABLE_KEY") && s2.get("SHADOWED_KEY").map(String::as_str) == Some("from-os"));
  let se = try_std_env(&rt).unwrap();
  assert_eq!((se.env.get("DYNAMIC_KEY"), se.env.get("REMOVABLE_KEY"), se.env.get("SHADOWED_KEY")), (Some("v2"), None, Some("from-os")));
  rt.shutdown().await;
});
#[cfg(all(feature = "builder", unix))]
crate::common::mt_test!(cli_run_in_process_watch_reloads_dotenv_edits_deletions_and_preserves_process_env, async {
  let dir = TestProject::new("cli-inproc-watch-env");
  dir.write_file("observer.wasm", build_config_logging_plugin_wasm());
  let env_path = dir.write_file(".env", "DYNAMIC_KEY=v1\nREMOVABLE_KEY=present\nSHADOWED_KEY=from-dotenv-v1\n");
  let cfg_path =
    dir.write_file("cordis.yml", "- id: env-observer\n  name: \"./observer.wasm\"\n  config:\n    summary: \"DYNAMIC=${DYNAMIC_KEY}|REMOVABLE=${REMOVABLE_KEY:-unset}|SHADOWED=${SHADOWED_KEY}\"\n");
  let log_path = dir.join("cordis.out.log");
  let out = File::create(&log_path).unwrap();
  let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_cordis"))
    .current_dir(dir.path())
    .env("SHADOWED_KEY", "from-os")
    .env_remove("DYNAMIC_KEY")
    .env_remove("REMOVABLE_KEY")
    .args(["run", "--in-process", "--watch", "--allow-unsigned-wasm", cfg_path.to_str().unwrap()])
    .stdout(std::process::Stdio::from(out.try_clone().unwrap()))
    .stderr(std::process::Stdio::from(out))
    .spawn()
    .unwrap();
  let _ = wait_for_file_contains(&log_path, "DYNAMIC=v1|REMOVABLE=present|SHADOWED=from-os", Duration::from_secs(8)).await;
  wr(&env_path, "DYNAMIC_KEY=v2\nSHADOWED_KEY=from-dotenv-v2\n");
  let _ = wait_for_file_contains(&log_path, "DYNAMIC=v2|REMOVABLE=unset|SHADOWED=from-os", Duration::from_secs(8)).await;
  stop_child_gracefully(&mut child).await;
});
#[cfg(all(feature = "builder", unix))]
crate::common::mt_test!(cli_dev_reloads_dotenv_for_runtime_and_debounced_plugin_rebuilds, async {
  let dir = TestProject::new("cli-dev-watch-env");
  let src_dir = dir.create_dir("plug-src");
  let src_file = dir.write_file("plug-src/main.rs", "// v1\n");
  let stub_wasm = dir.write_file("stub.wasm", build_static_plugin_wasm(b"v1", b"ev"));
  dir.write_file("observer.wasm", build_config_logging_plugin_wasm());
  let env_path = dir.write_file(".env", "DYNAMIC_KEY=v1\nREMOVABLE_KEY=present\nSHADOWED_KEY=from-dotenv-v1\n");
  let (log_path, build_log, out_wasm) = (dir.join("cordis.out.log"), dir.join("build-env.log"), dir.join("plug.wasm"));
  let cfg_path = dir.write_file(
    "cordis.yml",
    format!(
      "- id: env-observer\n  name: \"./observer.wasm\"\n  config:\n    summary: \"DYNAMIC=${{DYNAMIC_KEY}}|REMOVABLE=${{REMOVABLE_KEY:-unset}}|SHADOWED=${{SHADOWED_KEY}}\"\n- id: buildable\n  name: \"./plug.wasm\"\n  source: \"{}\"\n  build:\n    - sh\n    - -c\n    - |\n      cp '{}' '{}'\n      printf 'DYNAMIC=%s|REMOVABLE=%s|SHADOWED=%s\\n' \"$DYNAMIC_KEY\" \"$REMOVABLE_KEY\" \"$SHADOWED_KEY\" >> '{}'\n",
      src_dir.display(), stub_wasm.display(), out_wasm.display(), build_log.display(),
    ),
  );
  let out = File::create(&log_path).unwrap();
  let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_cordis"))
    .current_dir(dir.path())
    .env("SHADOWED_KEY", "from-os")
    .env_remove("DYNAMIC_KEY")
    .env_remove("REMOVABLE_KEY")
    .args(["dev", "--allow-unsigned-wasm", "--no-hmr", "--debounce", "40", cfg_path.to_str().unwrap()])
    .stdout(std::process::Stdio::from(out.try_clone().unwrap()))
    .stderr(std::process::Stdio::from(out))
    .spawn()
    .unwrap();
  let _ = wait_for_file_contains(&build_log, "DYNAMIC=v1|REMOVABLE=present|SHADOWED=from-os", Duration::from_secs(8)).await;
  let _ = wait_for_file_contains(&log_path, "DYNAMIC=v1|REMOVABLE=present|SHADOWED=from-os", Duration::from_secs(8)).await;
  wr(&env_path, "DYNAMIC_KEY=v2\nSHADOWED_KEY=from-dotenv-v2\n");
  let _ = wait_for_file_contains(&log_path, "DYNAMIC=v2|REMOVABLE=unset|SHADOWED=from-os", Duration::from_secs(8)).await;
  wr(&src_file, "// v2\n");
  let _ = wait_for_file_contains(&build_log, "DYNAMIC=v2|REMOVABLE=|SHADOWED=from-os", Duration::from_secs(8)).await;
  stop_child_gracefully(&mut child).await;
});
#[cfg(all(feature = "builder", unix))]
crate::common::mt_test!(run_dev_supports_plugin_filter_rejects_unknown_ids_and_skip_build, async {
  let dir = TestProject::new("dev-plugin-skip-build");
  let (src_a, src_b) = (dir.create_dir("plug-a"), dir.create_dir("plug-b"));
  dir.write_file("plug-a/main.rs", "// a\n");
  dir.write_file("plug-b/main.rs", "// b\n");
  let stub_wasm = dir.write_file("stub.wasm", build_static_plugin_wasm(b"v1", b"ev"));
  let (out_a, out_b, build_log) = (dir.join("a.wasm"), dir.join("b.wasm"), dir.join("builds.log"));
  let cfg_path = dir.write_file(
    "cordis.yml",
    format!(
      "- id: env-svc\n  name: \"@cordisjs/env\"\n  builds:\n    - id: alpha\n      source: \"{}\"\n      output: \"./a.wasm\"\n      build: [sh, -c, \"cp '{}' '{}' && echo a >> '{}'\"]\n    - id: beta\n      source: \"{}\"\n      output: \"./b.wasm\"\n      build: [sh, -c, \"cp '{}' '{}' && echo b >> '{}'\"]\n",
      src_a.display(), stub_wasm.display(), out_a.display(), build_log.display(), src_b.display(), stub_wasm.display(), out_b.display(), build_log.display()
    ),
  );
  let penv = BTreeMap::new();
  let err = run_dev(dev_opts(base_worker_config(cfg_path.clone()), vec!["missing-plug".into()]), DevExec { process_env: Some(&penv), ..Default::default() }, std::future::pending::<()>())
    .await
    .unwrap_err()
    .to_string();
  assert!(err.contains("unknown plugin `missing-plug`") && err.contains("alpha") && err.contains("beta") && !out_a.exists() && !out_b.exists());
  let empty_err =
    run_dev(dev_opts(base_worker_config(cfg_path.clone()), vec!["  ".into()]), DevExec { process_env: Some(&penv), ..Default::default() }, std::future::pending::<()>()).await.unwrap_err().to_string();
  assert!(empty_err.contains("cannot be empty"));
  let mut fcfg = base_worker_config(cfg_path);
  fcfg.allow_unsigned_wasm = true;
  let (stx, h) = spawn_dev_ready(dev_opts(fcfg, vec!["alpha".into()]), penv.clone(), 5).await;
  assert!(out_a.is_file() && !out_b.exists());
  let _ = stx.send(());
  assert_eq!(h.await.unwrap().unwrap(), 0);
  let prebuilt = dir.write_file("prebuilt.wasm", build_static_plugin_wasm(b"v1", b"ev"));
  let skip_log = dir.join("skip-builds.log");
  let skip_cfg_path = dir.write_file(
    "skip.yml",
    format!(
      "- id: prebuilt-plug\n  name: \"./prebuilt.wasm\"\n  source: \"{}\"\n  build: [sh, -c, \"cp '{}' '{}' && echo rebuilt >> '{}'\"]\n",
      src_a.display(),
      stub_wasm.display(),
      prebuilt.display(),
      skip_log.display()
    ),
  );
  let mut skip_wcfg = base_worker_config(skip_cfg_path);
  skip_wcfg.allow_unsigned_wasm = true;
  let (stx2, h2) = spawn_dev_ready(DevOptions { config: skip_wcfg, skip_build: true, env: no_env_opts(), debounce_ms: 40, no_hmr: true, ..Default::default() }, penv, 5).await;
  assert!(!skip_log.exists());
  wr(src_a.join("main.rs"), "// trigger watch rebuild\n");
  let _ = wait_for_file_contains(&skip_log, "rebuilt", Duration::from_secs(5)).await;
  let _ = stx2.send(());
  assert_eq!(h2.await.unwrap().unwrap(), 0);
});
#[cfg(feature = "builder")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn env_reload_replaces_std_env_atomically_without_empty_lookup_gap() {
  let dir = TestProject::new("atomic-std-env");
  let env_path = dir.write_file(".env", "SEQ=0\n");
  let cfg_path = dir.write_file("cordis.yml", "- id: env-svc\n  name: \"@cordisjs/env\"\n");
  let rt = boot_rt(&base_worker_config(cfg_path), &BTreeMap::new()).await;
  let env_ctx = rt.include().children().into_iter().find_map(|(_, f)| rt.ctx().fiber_context(&f).filter(|c| c.get_named::<LoadedEnv>("std:env").is_some())).unwrap_or_else(|| rt.ctx().clone());
  assert_eq!(env_ctx.get_named::<LoadedEnv>("std:env").unwrap().env.get("SEQ"), Some("0"));
  let (done, empty_gaps, total_reads) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let readers: Vec<_> = (0..3)
    .map(|_| {
      let (ctx_c, d, g, r) = (env_ctx.clone(), Arc::clone(&done), Arc::clone(&empty_gaps), Arc::clone(&total_reads));
      tokio::spawn(async move {
        while !d.load(Ordering::Acquire) {
          if ctx_c.get_named::<LoadedEnv>("std:env").is_none() {
            g.fetch_add(1, Ordering::Relaxed);
          }
          r.fetch_add(1, Ordering::Relaxed);
          tokio::task::yield_now().await;
        }
      })
    })
    .collect();
  for seq in 1..=30 {
    wr(&env_path, format!("SEQ={seq}\n"));
    rt.env_reload().reload_all().await;
    assert_eq!(env_ctx.get_named::<LoadedEnv>("std:env").unwrap().env.get("SEQ"), Some(seq.to_string().as_str()));
  }
  done.store(true, Ordering::Release);
  for h in readers {
    h.await.unwrap();
  }
  assert!(empty_gaps.load(Ordering::Relaxed) == 0 && total_reads.load(Ordering::Relaxed) > 0);
  rt.shutdown().await;
}
#[cfg(all(feature = "builder", unix))]
crate::common::mt_test!(run_dev_guards_ephemeral_keygen_and_rejects_unsigned_unselected_plugins, async {
  let dir = TestProject::new("dev-signing-guard");
  let (src_a, src_b) = (dir.create_dir("plug-a"), dir.create_dir("plug-b"));
  let wasm_bytes = build_static_plugin_wasm(b"v1", b"ev");
  let (stub_wasm, out_a, out_b) = (dir.write_file("stub.wasm", &wasm_bytes), dir.join("a.wasm"), dir.write_file("b.wasm", &wasm_bytes));
  let cfg_path = dir.write_file(
    "cordis.yml",
    format!(
      "- id: alpha\n  name: \"./a.wasm\"\n  source: \"{}\"\n  build: [sh, -c, \"cp '{}' '{}'\"]\n- id: beta\n  name: \"./b.wasm\"\n  source: \"{}\"\n  build: [sh, -c, \"cp '{}' '{}'\"]\n",
      src_a.display(),
      stub_wasm.display(),
      out_a.display(),
      src_b.display(),
      stub_wasm.display(),
      out_b.display()
    ),
  );
  let penv = BTreeMap::new();
  let mut ucfg = base_worker_config(cfg_path.clone());
  (ucfg.base_url, ucfg.allow_unsigned_wasm) = (Some(ps(dir.path())), false);
  let msg = run_dev(dev_opts(ucfg, vec!["alpha".into()]), DevExec { process_env: Some(&penv), ..Default::default() }, std::future::pending::<()>()).await.unwrap_err().to_string();
  assert!(msg.contains("beta") && msg.contains("--allow-unsigned-wasm") && msg.contains("--trust-key"));
  let kp = MlDsa65Keypair::generate().unwrap();
  let pk_path = dir.write_file("beta.ml-dsa-65.pk", kp.public_key().to_bytes());
  wr(wasm_signature_sidecar_path(&out_b), encode_wasm_envelope(&sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("beta".into()), None).unwrap()).unwrap());
  let mut tcfg = base_worker_config(cfg_path.clone());
  (tcfg.base_url, tcfg.allow_unsigned_wasm, tcfg.trust_keys) = (Some(ps(dir.path())), false, vec![ps(&pk_path)]);
  let (stx, h) = spawn_dev_ready(dev_opts(tcfg, vec!["alpha".into()]), penv.clone(), 5).await;
  let _ = stx.send(());
  assert_eq!(h.await.unwrap().unwrap(), 0);
  let sig_a = wasm_signature_sidecar_path(&out_a);
  let _ = std::fs::remove_file(&sig_a);
  let mut scfg = base_worker_config(cfg_path);
  (scfg.base_url, scfg.allow_unsigned_wasm, scfg.trust_keys) = (Some(ps(dir.path())), false, vec![ps(&pk_path)]);
  let skip_opts = DevOptions { config: scfg, skip_build: true, env: no_env_opts(), debounce_ms: 40, no_hmr: true, ..Default::default() };
  let skip_err =
    run_dev(skip_opts, DevExec { process_env: Some(&penv), ..Default::default() }, std::future::pending::<()>()).await.expect_err("unsigned plugin must fail when skip_build is true").to_string();
  assert!(
    !sig_a.exists() && (skip_err.contains("alpha") || skip_err.contains("a.wasm") || skip_err.contains("signature") || skip_err.contains("--allow-unsigned-wasm")),
    "unexpected skip_build error: {skip_err}"
  );
});
#[cfg(all(feature = "builder", unix))]
crate::common::mt_test!(run_dev_rejects_oversized_unselected_wasm_signature_sidecar, async {
  const MAX_SIG_BYTES: usize = 256 * 1024;
  const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
  let wasm_bytes = build_static_plugin_wasm(b"v1", b"ev");
  let proj = TestProject::new("dev-oversized-sig").with_dir("plug-a").with_dir("plug-b").with_wasm("stub.wasm", &wasm_bytes).with_wasm("b.wasm", &wasm_bytes);
  let (stub_wasm, out_a, out_b) = (proj.join("stub.wasm"), proj.join("a.wasm"), proj.join("b.wasm"));
  proj.write_config(format!(
    "- id: alpha\n  name: \"./a.wasm\"\n  source: \"{}\"\n  build: [sh, -c, \"cp '{}' '{}'\"]\n- id: beta\n  name: \"./b.wasm\"\n  source: \"{}\"\n  build: [sh, -c, \"cp '{}' '{}'\"]\n",
    proj.join("plug-a").display(),
    stub_wasm.display(),
    out_a.display(),
    proj.join("plug-b").display(),
    stub_wasm.display(),
    out_b.display()
  ));
  let kp = MlDsa65Keypair::generate().unwrap();
  let pk_path = proj.write_file("beta.ml-dsa-65.pk", kp.public_key().to_bytes());
  let sig_bytes = encode_wasm_envelope(&sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("x".repeat(MAX_SIG_BYTES + 1024)), None).unwrap()).unwrap();
  assert!(sig_bytes.len() > MAX_SIG_BYTES && sig_bytes.len() < MAX_MANIFEST_BYTES && decode_wasm_envelope(&sig_bytes).is_ok());
  wr(wasm_signature_sidecar_path(&out_b), &sig_bytes);
  let mut cfg = proj.worker_config();
  (cfg.allow_unsigned_wasm, cfg.trust_keys) = (false, vec![ps(&pk_path)]);
  let msg = run_dev(proj.dev_opts(cfg, vec!["alpha".into()]), DevExec { process_env: Some(&BTreeMap::new()), ..Default::default() }, std::future::pending::<()>()).await.unwrap_err().to_string();
  assert!(msg.contains("beta"));
});
#[cfg(all(feature = "builder", feature = "hmr", unix))]
#[tokio::test]
async fn run_dev_defers_runtime_boot_until_failing_initial_build_recovers() {
  let dir = TestProject::new("dev-defer-boot");
  let src_dir = dir.create_dir("plug");
  let trigger = dir.write_file("plug/src.txt", "broken");
  let stub_wasm = dir.write_file("stub.wasm", build_static_plugin_wasm(b"ok", b"ev"));
  let (out_wasm, failed_marker) = (dir.join("plug.wasm"), dir.join("initial-build-failed"));
  let cfg_path = dir.write_file(
    "cordis.yml",
    format!(
      "- id: plug\n  name: ./plug.wasm\n  source: \"{}\"\n  watch_extensions: [txt]\n  build: [sh, -c, \"if grep -q fixed '{}'; then cp '{}' '{}'; else touch '{}' && exit 1; fi\"]\n",
      src_dir.display(),
      trigger.display(),
      stub_wasm.display(),
      out_wasm.display(),
      failed_marker.display()
    ),
  );
  let ((ready_tx, mut ready_rx), (shutdown_tx, shutdown_rx)) = (oneshot::channel::<()>(), oneshot::channel::<()>());
  let mut cfg = base_worker_config(cfg_path);
  (cfg.base_url, cfg.allow_unsigned_wasm) = (Some(ps(dir.path())), true);
  let opts = DevOptions { config: cfg, env: no_env_opts(), debounce_ms: 30, hmr_port: 0, ..Default::default() };
  let handle = tokio::spawn(async move {
    run_dev(opts, DevExec { process_env: Some(&BTreeMap::new()), ready: Some(ready_tx), ..Default::default() }, async move {
      let _ = shutdown_rx.await;
    })
    .await
  });
  assert!(common::wait_dir_change_until(dir.path(), Duration::from_secs(4), || failed_marker.is_file()).await, "failure marker");
  assert!(matches!(ready_rx.try_recv(), Err(oneshot::error::TryRecvError::Empty)), "runtime should not boot before initial build succeeds");
  wr(&trigger, "fixed");
  assert!(common::wait_dir_change_until(dir.path(), Duration::from_secs(5), || out_wasm.is_file()).await, "pre-boot recovery wasm");
  tokio::time::timeout(Duration::from_secs(5), ready_rx).await.expect("pre-boot recovery timeout").expect("pre-boot recovery ready");
  let _ = shutdown_tx.send(());
  assert_eq!(handle.await.unwrap().unwrap(), 0);
}
#[cfg(all(feature = "builder", feature = "timer"))]
#[tokio::test]
async fn native_runtime_derives_cli_capability_ceiling_and_clamps_allowed_env() {
  let dir = TestProject::new("cli-cap-ceiling");
  let cfg_path = dir.write_file(
    "cordis.yml",
    "- id: my-plug\n  name: ./nonexistent-disabled.wasm\n  disabled: true\n  allowed_provides: [disabled_svc]\n- id: act\n  name: \"@cordisjs/timer\"\n  allowed_provides: [my_svc]\n  allowed_events: [lifecycle:disposed]\n  allowed_env: [ALLOWED_KEY, DENIED_KEY]\n  allowed_kv_stores: [main_kv]\n  allowed_variables: [VAR_A]\n  allowed_outbound_hosts: [\"api.example.com\"]\n  inject: [std:fs]\n",
  );
  let mut cfg = base_worker_config(cfg_path);
  (cfg.base_url, cfg.env_allow) = (Some(ps(dir.path())), vec!["ALLOWED_KEY".into()]);
  let rt = common::boot_runtime(&cfg).await;
  let policy = rt.wasm_loader().capability_ceiling();
  assert!(policy.is_per_plugin() && !rt.wasm_loader().capabilities().allowed_provides().contains("my_svc") && !policy.ceiling_for_plugin("my-plug").allowed_provides().contains("disabled_svc"));
  let c = policy.ceiling_for_plugin("act");
  assert!(c.allowed_provides().contains("my_svc") && !c.allowed_provides().contains("disabled_svc") && c.allowed_events().contains("lifecycle:disposed"));
  assert!(c.allowed_env().contains("ALLOWED_KEY") && !c.allowed_env().contains("DENIED_KEY") && c.allowed_kv_stores().contains("main_kv"));
  assert!(c.allowed_variables().contains("VAR_A") && c.allowed_inject().contains("std:fs") && !c.allowed_outbound_hosts().is_empty());
  rt.shutdown().await;
}
#[cfg(unix)]
fn worker_launch_spec(dir: &Path, mode: &str) -> WorkerLaunchSpec {
  let exe = std::env::current_exe().unwrap();
  let wrapper = dir.join(format!("worker-wrapper-{mode}.sh"));
  wr(
    &wrapper,
    format!(
      "#!/bin/sh\nif [ \"$1\" = \"--worker-ipc\" ]; then\n  export CORDIS_TEST_WORKER_IPC=\"$2\"\nfi\nexec '{}' --exact runtime_and_supervisor_tests::supervisor_worker_helper --ignored --nocapture\n",
      exe.display()
    ),
  );
  std::fs::set_permissions(&wrapper, Permissions::from_mode(0o755)).unwrap();
  WorkerLaunchSpec { program: wrapper, pre_args: Vec::new(), extra_env: vec![("CORDIS_TEST_WORKER_MODE".into(), mode.into())] }
}
#[cfg(unix)]
#[tokio::test]
#[ignore = "subprocess helper invoked by supervisor integration tests via CORDIS_TEST_WORKER_IPC"]
async fn supervisor_worker_helper() {
  let sock_path = match std::env::var("CORDIS_TEST_WORKER_IPC") {
    Ok(p) if !p.is_empty() => PathBuf::from(p),
    _ => return,
  };
  let mode = std::env::var("CORDIS_TEST_WORKER_MODE").unwrap_or_default();
  let mut stream = UnixStream::connect(&sock_path).await.unwrap();
  let Some(IpcMessage::ConfigBootstrap(bootstrap)) = read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE).await.unwrap() else { panic!("expected ConfigBootstrap") };
  write_frame(&mut stream, &IpcMessage::Start(StartPayload { daemon: bootstrap.config.daemon.clone() }), DEFAULT_MAX_FRAME_SIZE).await.unwrap();
  match mode.as_str() {
    "heartbeat_keepalive" => {
      for i in 1..=5u64 {
        tokio::task::yield_now().await;
        write_frame(&mut stream, &IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: i * 10 }), DEFAULT_MAX_FRAME_SIZE).await.unwrap();
      }
      write_frame(&mut stream, &IpcMessage::Exit(ExitPayload { signal: None, reason: Some("keepalive complete".into()) }), DEFAULT_MAX_FRAME_SIZE).await.unwrap();
    }
    "heartbeat_stall" => std::future::pending::<()>().await,
    "self_sigterm" | "self_sigabrt" => {
      let sig = if mode == "self_sigterm" { "-TERM" } else { "-ABRT" };
      let _ = std::process::Command::new("kill").args([sig, &std::process::id().to_string()]).status();
      std::future::pending::<()>().await;
    }
    "exit_stall" => {
      write_frame(&mut stream, &IpcMessage::Exit(ExitPayload { signal: None, reason: Some("stalling during shutdown".into()) }), DEFAULT_MAX_FRAME_SIZE).await.unwrap();
      std::future::pending::<()>().await;
    }
    "ipc_truncated_crash" => {
      stream.write_all(&[0x00, 0x01]).await.unwrap();
      stream.flush().await.unwrap();
      drop(stream);
      std::process::exit(42);
    }
    "ipc_oversized_frame" => {
      stream.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
      stream.flush().await.unwrap();
      drop(stream);
      std::process::exit(1);
    }
    "ipc_corrupt_stall" => {
      stream.write_all(&3u32.to_be_bytes()).await.unwrap();
      stream.write_all(&[0xff, 0xff, 0xff]).await.unwrap();
      stream.flush().await.unwrap();
      std::future::pending::<()>().await;
    }
    "shared_reload" => {
      if let Ok(rec) = std::env::var("CORDIS_TEST_SOCK_RECORD_FILE") {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(rec).unwrap();
        writeln!(f, "{}", sock_path.display()).unwrap();
      }
      if bootstrap.shared.entries.get("generation").map(Vec::as_slice) == Some(b"1".as_slice()) {
        assert!(bootstrap.shared.start_time_ms > 0);
        write_frame(&mut stream, &IpcMessage::Exit(ExitPayload { signal: None, reason: Some("shared state verified".into()) }), DEFAULT_MAX_FRAME_SIZE).await.unwrap();
      } else {
        let mut next = bootstrap.shared.clone();
        next.entries.insert("generation".into(), b"1".to_vec());
        write_frame(&mut stream, &IpcMessage::Shared(next), DEFAULT_MAX_FRAME_SIZE).await.unwrap();
        drop(stream);
        std::process::exit(EXIT_CODE_RELOAD);
      }
    }
    "fatal_exit" => {
      drop(stream);
      std::process::exit(EXIT_CODE_FATAL);
    }
    "crash_once_for_backoff" => {
      if let Ok(m) = std::env::var("CORDIS_TEST_BACKOFF_PID_FILE") {
        wr(Path::new(&m), std::process::id().to_string());
      }
      drop(stream);
      std::process::exit(1);
    }
    other => panic!("unknown mode: {other:?}"),
  }
}
#[cfg(unix)]
async fn run_sup(tag: &str, mode: &str, daemon: DaemonConfig, timeout_secs: u64) -> (i32, usize, String) {
  let dir = TestProject::new(tag);
  let o = tokio::time::timeout(Duration::from_secs(timeout_secs), Supervisor::new(WorkerConfig { daemon, ..WorkerConfig::default() }, worker_launch_spec(dir.path(), mode)).run())
    .await
    .unwrap_or_else(|_| panic!("{tag}: timeout"))
    .unwrap_or_else(|e| panic!("{tag}: {e}"));
  (o.exit_code, o.restarts, o.stop_reason)
}
#[cfg(unix)]
async fn spawn_bootstrapped_worker(tag: &str, daemon: DaemonConfig, ledger_out: Option<PathBuf>) -> (TestProject, UnixStream, tokio::task::JoinHandle<Result<i32, IpcError>>) {
  let dir = TestProject::new(tag);
  dir.write_file("cordis.yml", "[]\n");
  let sock_path = dir.join("worker.sock");
  let listener = bind_unix_listener(&sock_path).unwrap();
  let config = WorkerConfig { base_url: Some(ps(dir.path())), path: "cordis.yml".into(), ledger_out: ledger_out.map(|p| ps(&p)), daemon, ..WorkerConfig::default() };
  let sock_c = sock_path.clone();
  let task = tokio::spawn(async move { run_supervised_worker(&sock_c).await });
  let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
  write_frame(&mut stream, &IpcMessage::ConfigBootstrap(ConfigBootstrap { config, shared: SharedState { start_time_ms: 1, entries: Default::default() } }), DEFAULT_MAX_FRAME_SIZE).await.unwrap();
  assert!(matches!(tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.unwrap().unwrap(), Some(IpcMessage::Start(_))));
  (dir, stream, task)
}
#[cfg(unix)]
#[tokio::test]
async fn supervisor_heartbeat_signals_exit_timeout_and_ipc_error_policies() {
  let br = DaemonConfig { enabled: true, auto_restart: true, restart_delay_ms: 10, max_restart_delay_ms: 20, crash_window_ms: 60_000, stability_threshold_ms: 60_000, ..DaemonConfig::default() };
  let (c, r, s) = run_sup(
    "keepalive",
    "heartbeat_keepalive",
    DaemonConfig { enabled: true, auto_restart: true, heartbeat_timeout_ms: Some(1500), restart_delay_ms: 10, max_restarts: 2, ..DaemonConfig::default() },
    10,
  )
  .await;
  assert!((c, r) == (0, 0) && (s.contains("graceful shutdown") || s.contains("cleanly")));
  let (c, r, s) = run_sup("timeout-restart", "heartbeat_stall", DaemonConfig { heartbeat_timeout_ms: Some(120), max_restarts: 2, ..br.clone() }, 15).await;
  assert!(r == 2 && c != 0 && s.contains("crashed 3 times") && s.contains("limit: 2"));
  let (c, r, s) =
    run_sup("timeout-no-restart", "heartbeat_stall", DaemonConfig { enabled: true, auto_restart: false, heartbeat_timeout_ms: Some(120), max_restarts: 5, ..DaemonConfig::default() }, 10).await;
  assert!((r, c) == (0, 137) && s.contains("SIGKILL"));
  for (tag, mode, ec, sig) in [("sigterm", "self_sigterm", 143, "SIGTERM"), ("sigabrt", "self_sigabrt", 134, "SIGABRT")] {
    let (c, r, s) = run_sup(tag, mode, DaemonConfig { enabled: true, auto_restart: true, heartbeat_timeout_ms: None, max_restarts: 5, ..DaemonConfig::default() }, 10).await;
    assert!((r, c) == (0, ec) && s.contains(sig));
  }
  let (c, r, s) =
    run_sup("exit-timeout", "exit_stall", DaemonConfig { enabled: true, auto_restart: true, heartbeat_timeout_ms: None, exit_timeout_ms: 150, max_restarts: 5, ..DaemonConfig::default() }, 5).await;
  assert!((r, c) == (0, 137) && s.contains("graceful shutdown"));
  let (c, r, _) = run_sup("ipc-truncated", "ipc_truncated_crash", DaemonConfig { enabled: true, auto_restart: false, max_restarts: 3, ..DaemonConfig::default() }, 10).await;
  assert_eq!((r, c), (0, 42));
  let (c, r, s) = run_sup("ipc-oversized", "ipc_oversized_frame", DaemonConfig { max_restarts: 2, ..br.clone() }, 15).await;
  assert!(r == 2 && c != 0 && s.contains("crashed 3 times") && s.contains("limit: 2"));
  let (c, r, s) = run_sup("ipc-corrupt-stall", "ipc_corrupt_stall", DaemonConfig { max_restarts: 1, ..br }, 15).await;
  assert!((r, c) == (1, 137) && s.contains("crashed 2 times") && s.contains("limit: 1"));
  let (c, r, _) = run_sup("shared-reload", "shared_reload", DaemonConfig { enabled: true, auto_restart: false, max_restarts: 0, ..DaemonConfig::default() }, 10).await;
  assert_eq!((c, r), (0, 1));
  let (c, r, s) = run_sup("fatal-exit", "fatal_exit", DaemonConfig { enabled: true, auto_restart: true, max_restarts: 5, restart_delay_ms: 10, ..DaemonConfig::default() }, 10).await;
  assert!((r, c) == (0, EXIT_CODE_FATAL) && s.contains("fatal"));
}
#[cfg(unix)]
#[tokio::test]
async fn supervised_worker_heartbeats_split_frames_and_ipc_error_shutdown() {
  for (tag, interval_ms, timeout_ms, expect_hbs) in [("worker-hb-derived", None, Some(180), 4), ("worker-hb-explicit", Some(40), Some(240), 3), ("worker-hb-disabled", Some(0), Some(0), 0)] {
    let (_d, mut s, t) =
      spawn_bootstrapped_worker(tag, DaemonConfig { enabled: true, auto_restart: false, heartbeat_interval_ms: interval_ms, heartbeat_timeout_ms: timeout_ms, ..DaemonConfig::default() }, None).await;
    if expect_hbs > 0 {
      for _ in 0..expect_hbs {
        match tokio::time::timeout(Duration::from_secs(5), read_frame(&mut s, DEFAULT_MAX_FRAME_SIZE)).await.unwrap().unwrap() {
          Some(IpcMessage::Heartbeat(hb)) => assert!(hb.timestamp_ms > 0),
          other => panic!("expected Heartbeat, got {other:?}"),
        }
      }
      write_frame(&mut s, &IpcMessage::Exit(ExitPayload { signal: None, reason: Some("test complete".into()) }), DEFAULT_MAX_FRAME_SIZE).await.unwrap();
      assert_eq!(tokio::time::timeout(Duration::from_secs(5), t).await.unwrap().unwrap().unwrap(), 0);
    } else {
      tokio::time::pause();
      tokio::time::advance(Duration::from_secs(60)).await;
      tokio::task::yield_now().await;
      tokio::time::resume();
      write_frame(&mut s, &IpcMessage::Exit(ExitPayload { signal: None, reason: Some("test complete".into()) }), DEFAULT_MAX_FRAME_SIZE).await.unwrap();
      assert_eq!(tokio::time::timeout(Duration::from_secs(5), t).await.unwrap().unwrap().unwrap(), 0);
      assert!(read_frame(&mut s, DEFAULT_MAX_FRAME_SIZE).await.unwrap().is_none());
    }
  }
  let (_d, mut s, t) =
    spawn_bootstrapped_worker("split-frame", DaemonConfig { enabled: true, auto_restart: false, heartbeat_interval_ms: Some(30), heartbeat_timeout_ms: Some(300), ..DaemonConfig::default() }, None)
      .await;
  let exit_bytes = encode_frame(&IpcMessage::Exit(ExitPayload { signal: Some(SignalKind::SigTerm), reason: Some("split-frame-test".into()) }), DEFAULT_MAX_FRAME_SIZE).unwrap();
  assert!(exit_bytes.len() > 6);
  for chunk in [&exit_bytes[..2], &exit_bytes[2..6]] {
    s.write_all(chunk).await.unwrap();
    s.flush().await.unwrap();
    assert!(matches!(tokio::time::timeout(Duration::from_secs(2), read_frame(&mut s, DEFAULT_MAX_FRAME_SIZE)).await.unwrap().unwrap(), Some(IpcMessage::Heartbeat(_))));
  }
  s.write_all(&exit_bytes[6..]).await.unwrap();
  s.flush().await.unwrap();
  assert_eq!(tokio::time::timeout(Duration::from_secs(5), t).await.unwrap().unwrap().unwrap(), 0);
  let dir = TestProject::new("worker-ipc-err-ledger");
  let ledger_path = dir.join("integrity.ledger");
  let (_wd, mut s, t) = spawn_bootstrapped_worker("worker-ipc-err", DaemonConfig { enabled: true, auto_restart: false, ..DaemonConfig::default() }, Some(ledger_path.clone())).await;
  s.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
  s.flush().await.unwrap();
  assert_eq!(tokio::time::timeout(Duration::from_secs(5), t).await.unwrap().unwrap().unwrap(), 1);
  assert!(ledger_path.is_file());
}
#[cfg(all(unix, feature = "builder"))]
#[tokio::test]
async fn supervised_worker_sends_exit_ipc_on_sigterm_and_supervisor_cleans_sock_dir_on_sigterm() {
  let dir = TestProject::new("sigterm-e2e").with_empty_config();
  let cfg_path = dir.cfg_path().to_path_buf();
  let sock_path = dir.join("direct-worker.sock");
  let listener = bind_unix_listener(&sock_path).unwrap();
  let mut worker_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_cordis")).args(["--worker-ipc", sock_path.to_str().unwrap()]).spawn().unwrap();
  let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
  let config =
    WorkerConfig { base_url: Some(ps(dir.path())), path: "cordis.yml".into(), daemon: DaemonConfig { enabled: true, auto_restart: false, ..DaemonConfig::default() }, ..WorkerConfig::default() };
  write_frame(&mut stream, &IpcMessage::ConfigBootstrap(ConfigBootstrap { config, shared: SharedState { start_time_ms: 1, entries: Default::default() } }), DEFAULT_MAX_FRAME_SIZE).await.unwrap();
  assert!(matches!(tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.unwrap().unwrap(), Some(IpcMessage::Start(_))));
  assert!(std::process::Command::new("kill").args(["-TERM", &worker_child.id().unwrap().to_string()]).status().unwrap().success());
  let ef = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.unwrap().unwrap();
  assert!(matches!(ef, Some(IpcMessage::Exit(ExitPayload { signal: Some(SignalKind::SigTerm), .. }))));
  assert!(tokio::time::timeout(Duration::from_secs(5), worker_child.wait()).await.unwrap().unwrap().success());
  let tmp_dir = dir.create_dir("tmp");
  let mut sup_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_cordis")).env("TMPDIR", &tmp_dir).args(["run", "--no-env", cfg_path.to_str().unwrap()]).spawn().unwrap();
  let has_ipc = || std::fs::read_dir(&tmp_dir).is_ok_and(|rd| rd.filter_map(Result::ok).any(|e| e.file_name().to_string_lossy().starts_with("cordis-ipc-")));
  assert!(common::wait_dir_change_until(&tmp_dir, Duration::from_secs(5), has_ipc).await);
  assert!(std::process::Command::new("kill").args(["-TERM", &sup_child.id().unwrap().to_string()]).status().unwrap().success());
  assert!(tokio::time::timeout(Duration::from_secs(5), sup_child.wait()).await.unwrap().unwrap().code().is_some() && !has_ipc());
}
#[cfg(unix)]
#[tokio::test]
#[ignore = "subprocess helper invoked by supervisor signal tests via CORDIS_TEST_SIGNAL_PHASE"]
async fn supervisor_signal_driver_helper() {
  let Ok(phase) = std::env::var("CORDIS_TEST_SIGNAL_PHASE") else { return };
  let (work_dir, outcome_file) = (PathBuf::from(std::env::var("CORDIS_TEST_SIGNAL_DIR").unwrap()), PathBuf::from(std::env::var("CORDIS_TEST_OUTCOME_FILE").unwrap()));
  let (config, spec) = match phase.as_str() {
    "startup" => {
      let wrapper = work_dir.join("startup-block.sh");
      wr(&wrapper, format!("#!/bin/sh\ntouch '{}'\nexec sleep 30\n", work_dir.join("startup.ready").display()));
      std::fs::set_permissions(&wrapper, Permissions::from_mode(0o755)).unwrap();
      (
        WorkerConfig { daemon: DaemonConfig { enabled: true, auto_restart: true, max_restarts: 3, ..DaemonConfig::default() }, ..WorkerConfig::default() },
        WorkerLaunchSpec { program: wrapper, pre_args: Vec::new(), extra_env: Vec::new() },
      )
    }
    "backoff" => {
      let mut spec = worker_launch_spec(&work_dir, "crash_once_for_backoff");
      spec.extra_env.push(("CORDIS_TEST_BACKOFF_PID_FILE".into(), ps(work_dir.join("worker.pid"))));
      (
        WorkerConfig {
          daemon: DaemonConfig { enabled: true, auto_restart: true, max_restarts: 3, restart_delay_ms: 5_000, max_restart_delay_ms: 5_000, ..DaemonConfig::default() },
          ..WorkerConfig::default()
        },
        spec,
      )
    }
    other => panic!("unknown phase: {other:?}"),
  };
  let o = Supervisor::new(config, spec).run().await.unwrap();
  wr(&outcome_file, format!("{}|{}|{}", o.exit_code, o.restarts, o.stop_reason));
}
#[cfg(unix)]
#[tokio::test]
async fn supervisor_handles_sigterm_sigint_sighup_during_startup_and_restart_backoff() {
  let exe = std::env::current_exe().unwrap();
  for (sig_flag, sig_kind) in [("-TERM", SignalKind::SigTerm), ("-INT", SignalKind::SigInt), ("-HUP", SignalKind::SigHup)] {
    for phase in ["startup", "backoff"] {
      let dir = TestProject::new(&format!("sup-sig-{phase}-{}", sig_kind.as_str()));
      let outcome_file = dir.join("outcome.txt");
      let mut child = tokio::process::Command::new(&exe)
        .args(["--exact", "runtime_and_supervisor_tests::supervisor_signal_driver_helper", "--ignored", "--nocapture"])
        .env("CORDIS_TEST_SIGNAL_PHASE", phase)
        .env("CORDIS_TEST_SIGNAL_DIR", dir.path())
        .env("CORDIS_TEST_OUTCOME_FILE", &outcome_file)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
      let ready = if phase == "startup" {
        common::wait_dir_change_until(dir.path(), Duration::from_secs(5), || dir.join("startup.ready").is_file()).await
      } else {
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        tokio::time::timeout(Duration::from_secs(5), async move {
          while let Ok(Some(l)) = lines.next_line().await {
            if l.contains("restarting worker in ") {
              return true;
            }
          }
          false
        })
        .await
        .unwrap_or(false)
      };
      assert!(ready, "{phase}/{sig_kind}");
      assert!(std::process::Command::new("kill").args([sig_flag, &child.id().unwrap().to_string()]).status().unwrap().success());
      assert!(tokio::time::timeout(Duration::from_secs(5), child.wait()).await.unwrap().unwrap().success());
      let rec = rd(&outcome_file);
      let p: Vec<&str> = rec.splitn(3, '|').collect();
      assert!(p.len() == 3 && p[0].parse::<i32>().unwrap() == sig_kind.exit_code() && p[1].parse::<usize>().unwrap() == usize::from(phase != "startup"));
      assert!(p[2].contains(if phase == "startup" { "during startup" } else { "during restart backoff" }) && p[2].contains(sig_kind.as_str()));
    }
  }
}
#[test]
fn validate_log_rotate_spec_delegates_to_rotation_policy() {
  for (raw, exp) in [
    ("none", "none"),
    ("  NONE ", "none"),
    ("daily", "daily"),
    ("DAILY", "daily"),
    ("hourly", "hourly"),
    ("HOURLY", "hourly"),
    ("minutely", "minutely"),
    ("MINUTELY", "minutely"),
    ("size:1", "size:1b"),
    ("size:10b", "size:10b"),
    ("size:10kb", "size:10kb"),
    ("SIZE:50 MB", "size:50mb"),
    ("size:2gb", "size:2gb"),
    ("daily-or-size:100mb", "daily-or-size:100mb"),
    ("hourly-or-size:50mb", "hourly-or-size:50mb"),
    ("minutely-or-size:10kb", "minutely-or-size:10kb"),
  ] {
    let parsed = validate_log_rotate_spec(raw).unwrap();
    assert!(parsed == exp && parsed == raw.parse::<cordis_logger::RotationPolicy>().unwrap().to_string());
  }
  for bad in [
    "", "weekly", "secondly", "size:", "size:0", "size:0mb", "daily-or-size:0", "hourly-or-size:0", "minutely-or-size:0", "size:abc", "size:10k", "size:10x", "size:18446744073709551615kb",
    "daily-or-size:20000000000gb",
  ] {
    assert_err_contains(validate_log_rotate_spec(bad), "rotation");
    assert!(!bad.parse::<cordis_logger::RotationPolicy>().unwrap_err().to_string().is_empty());
  }
}
#[cfg(all(feature = "json", feature = "server", feature = "http", feature = "template"))]
#[test]
fn export_config_json_schema_preserves_all_service_schemas() {
  let root: serde_json::Value = serde_json::from_str(&export_config_json_schema(None).unwrap()).unwrap();
  assert!(root["title"] == "cordis.yml" && root["$schema"] == "https://json-schema.org/draft/2020-12/schema");
  assert!(root["properties"]["plugins"]["items"]["properties"]["inject"]["anyOf"].is_array() && root["properties"]["builds"]["items"]["properties"]["toolchain"]["enum"].is_array());
  for (arg, title, key) in [
    ("server", "@cordisjs/server", "port"),
    ("@cordisjs/server", "@cordisjs/server", "max_header_bytes"),
    ("http", "@cordisjs/http", "block_private_ips"),
    ("@cordisjs/http", "@cordisjs/http", "max_body_bytes"),
    ("env", "@cordisjs/env", "env_prefix"),
    ("template", "@cordisjs/template", "max_fuel"),
  ] {
    let v: serde_json::Value = serde_json::from_str(&export_config_json_schema(Some(arg)).unwrap()).unwrap();
    assert!(v["title"] == title && v["properties"][key].is_object());
  }
  assert_err_contains(export_config_json_schema(Some("unknown-service")), "unknown");
}
#[test]
fn canonical_module_paths_remain_accessible() {
  assert!(!cordis_cli::DEFAULT_WIT_VERSION.is_empty() && std::any::type_name::<IpcMessage>().ends_with("IpcMessage"));
  const { assert!(cordis_cli::MAX_EXPANSION_DEPTH > 0) };
  assert!(std::any::type_name::<cordis_cli::CliEnvResult>().ends_with("CliEnvResult") && std::any::type_name::<WatchDebouncer<String>>().contains("WatchDebouncer"));
  let (map, svc) = (ComponentMap::new(), cordis_logger::LoggerService::new());
  cordis_cli::register_builtin_components_with_wasm_loader(
    &map,
    cordis_cli::BuiltinComponentDeps {
      fs: Fs::new(),
      logger: svc.logger("test"),
      base_dir: None,
      env_map: None,
      route_registry: cordis_cli::wasm_bridges::ServerRouteRegistry::new(),
      allow_loopback_http: false,
      wasm_loader: None,
      env_reload: None,
      #[cfg(feature = "template")]
      template_registry: None,
    },
  );
  assert!(map.get("@cordisjs/env").is_some());
}
#[tokio::test(start_paused = true)]
async fn run_debounced_channel_loop_coalesces_batches_and_handles_overflow() {
  let (tx, rx) = mpsc::channel::<u32>(8);
  let (overflow, batches, count, bn) = (Arc::new(AtomicBool::new(false)), Arc::new(std::sync::Mutex::new(Vec::new())), Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
  let (bc, cc, bnc, ov) = (Arc::clone(&batches), Arc::clone(&count), Arc::clone(&bn), Arc::clone(&overflow));
  let h = tokio::spawn(async move {
    run_debounced_channel_loop(rx, ov, WatchDebouncer::with_limits(Duration::from_millis(25), Duration::from_millis(200), 64), |mut batch: WatchBatch<u32>| {
      let (bc, cc, bnc) = (Arc::clone(&bc), Arc::clone(&cc), Arc::clone(&bnc));
      async move {
        batch.items.sort_unstable();
        bc.lock().unwrap().push((batch.items, batch.overflowed));
        cc.fetch_add(1, Ordering::SeqCst);
        bnc.notify_one();
        true
      }
    })
    .await;
  });
  for x in [1, 2, 1] {
    tx.send(x).await.unwrap();
  }
  tokio::time::timeout(Duration::from_secs(2), bn.notified()).await.unwrap();
  overflow.store(true, Ordering::SeqCst);
  tx.send(9).await.unwrap();
  tokio::time::timeout(Duration::from_secs(2), bn.notified()).await.unwrap();
  drop(tx);
  h.await.unwrap();
  let rec = batches.lock().unwrap().clone();
  assert!(count.load(Ordering::SeqCst) == 2 && rec == vec![(vec![1, 2], false), (vec![9], true)]);
}
#[tokio::test]
async fn sync_resolver_and_async_include_reach_parity_on_overlays_env_and_overrides() {
  let dir = TestProject::new("parity");
  let base = dir.write_file("cordis.yml", "- id: srv\n  name: test:svc\n  config:\n    host: \"${HOST:-127.0.0.1}\"\n    port: 3000\n    nested:\n      a: 1\n      b: 2\n");
  dir.write_file("cordis.local.yml", "- id: srv\n  name: test:svc\n  config:\n    nested:\n      b: 20\n");
  dir.write_file("cordis.production.yml", "- id: srv\n  name: test:svc\n  config:\n    port: 8080\n");
  let env_bt: BTreeMap<String, String> = BTreeMap::from([("HOST".into(), "0.0.0.0".into()), ("APP__SRV__NESTED__A".into(), "99".into())]);
  let env_hm: HashMap<String, String> = env_bt.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
  let cli_env = load_cli_env_for_config(&ps(&base), &EnvLoadOptions { mode: Some("production".into()), ..Default::default() }, Some(&env_bt)).unwrap();
  let overrides = vec![("srv.port".into(), "9090".into())];
  let sync_res = resolve_config_sync(&base, &cli_env, Some("APP"), &overrides).unwrap();
  let components = ComponentMap::new();
  components.register("test:svc", Component::new(|_| Ok(EffectOutput::None)));
  let fs = Fs::new();
  let _m = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let inc = Include::start(
    Context::new(),
    fs,
    IncludeConfig {
      path: format!("file://{}", base.display()),
      mode: Some("production".into()),
      env: Some(Arc::new(env_hm)),
      env_prefix: Some("APP".into()),
      cli_overrides: overrides,
      ..Default::default()
    },
    components,
  )
  .await
  .unwrap();
  let async_val = ConfigValue::Array(inc.effective_tree());
  inc.dispose().await.unwrap();
  assert_eq!(sync_res.value, async_val);
  assert_eq!(lookup_config_key(&sync_res.value, "srv.host").and_then(ConfigValue::as_str), Some("0.0.0.0"));
  assert_eq!(
    (lookup_config_key(&sync_res.value, "srv.port"), lookup_config_key(&sync_res.value, "srv.nested.a"), lookup_config_key(&sync_res.value, "srv.nested.b")),
    (Some(&cfg_val!(9090)), Some(&cfg_val!(99)), Some(&cfg_val!(20)))
  );
}
#[cfg(feature = "hmr")]
crate::common::mt_test!(hmr_cookie_auth_enforces_4096_byte_and_64_pair_dos_bounds, async {
  let token = "secret-token-value".to_owned();
  let ctrl = HmrHttpControl::with_token(WasmHmr::with_defaults(Context::new(), WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).unwrap()), token.clone());
  let client = common::HmrTestClient::new(&ctrl);
  let rjs = client.send("GET", HMR_CLIENT_ROUTE, &[("host", "127.0.0.1:3000")], &[]).await;
  assert_eq!(rjs.status, 200);
  let ctok = rjs.headers.get("set-cookie").unwrap().split(';').next().unwrap().trim().strip_prefix(&format!("{HMR_SESSION_COOKIE_NAME}=")).unwrap().to_owned();
  assert_ne!(ctok, token);
  let big = format!("pad={}; {HMR_SESSION_COOKIE_NAME}={ctok}", "a".repeat(4096));
  let many = format!("{}; {HMR_SESSION_COOKIE_NAME}={ctok}", (0..64).map(|i| format!("k{i}=v{i}")).collect::<Vec<_>>().join("; "));
  for (cookie, status) in [(format!("{HMR_SESSION_COOKIE_NAME}={token}"), 401), (format!("{HMR_SESSION_COOKIE_NAME}={ctok}"), 200), (big, 401), (many, 401)] {
    assert_eq!(client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &cookie)], &[]).await.status, status);
  }
});
#[cfg(feature = "hmr")]
crate::common::mt_test!(hmr_reload_enforces_path_count_and_path_length_caps, async {
  let token = "reload-cap-test-token".to_owned();
  let auth = format!("Bearer {token}");
  let ctrl = HmrHttpControl::with_token(WasmHmr::with_defaults(Context::new(), WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).unwrap()), token);
  let client = common::HmrTestClient::new(&ctrl);
  for paths in [(0..=MAX_HMR_RELOAD_PATHS).map(|i| format!("p{i}.wasm")).collect::<Vec<_>>(), vec!["a".repeat(MAX_HMR_RELOAD_PATH_LEN + 1)]] {
    let body = postcard::to_allocvec(&HmrReloadRequest { paths }).unwrap();
    assert_eq!(client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &auth), ("content-type", "application/x-postcard")], &body).await.status, 400);
  }
});
#[cfg(feature = "hmr")]
crate::common::mt_test!(hmr_server_handle_serves_client_js_and_events_over_loopback, async {
  let ctrl = HmrHttpControl::with_token(WasmHmr::with_defaults(Context::new(), WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).unwrap()), "loopback-hmr-token");
  let handle = HmrServerHandle::start(0, ctrl).await.unwrap();
  let port = handle.addr().port();
  assert_ne!(port, 0);
  let resp = common::send_raw_http_request(port, &format!("GET {HMR_CLIENT_ROUTE} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")).await;
  assert!(resp.starts_with("HTTP/1.1 200"));
  let cookie = resp.lines().find(|l| l.to_ascii_lowercase().starts_with("set-cookie:")).unwrap().split_once(':').unwrap().1.trim().split(';').next().unwrap().trim().to_owned();
  assert!(cookie.starts_with(&format!("{HMR_SESSION_COOKIE_NAME}=")));
  let mut sse = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
  sse.write_all(format!("GET {HMR_EVENTS_ROUTE} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\n\r\n").as_bytes()).await.unwrap();
  let mut buf = [0u8; 512];
  let n = tokio::time::timeout(Duration::from_secs(2), sse.read(&mut buf)).await.unwrap().unwrap();
  let head = String::from_utf8_lossy(&buf[..n]);
  assert!(head.starts_with("HTTP/1.1 200") && head.to_ascii_lowercase().contains("text/event-stream"));
  drop(sse);
  handle.shutdown().await;
});
#[test]
fn resolve_worker_wasm_capabilities_registers_signed_sidecar_under_both_decl_key_and_sidecar_name() {
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut sidecar = WasmPluginManifest::new("sidecar-canonical-name");
  sidecar.allowed_events.insert("safe:event".into());
  sidecar.signature = Some(sign_wasm_artifact(kp.secret_key(), b"\0asm\x01\0\0\0", Some(sidecar.name.clone()), Some(&sidecar)).unwrap());
  let policy = resolve_worker_wasm_capabilities(&["cli-injected-svc".into()], &[], &[], &HashMap::new(), &[(Some("decl-alias".into()), sidecar)]).unwrap();
  let ceilings = policy.per_plugin_ceilings().unwrap();
  for key in ["decl-alias", "sidecar-canonical-name"] {
    let caps = ceilings.get(key).unwrap();
    assert!(caps.allowed_events().contains("safe:event") && !caps.allowed_inject().contains("cli-injected-svc"));
  }
}
#[test]
fn sql_capability_schema_inline_and_signed_sidecar_ceiling() {
  use cordis_cli::{builtin_config_schema, decl_wasm_manifest_schema};

  // 1. Both root config schema and declarative WASM manifest schema export `allowed_sql_databases`.
  let (root_schema, _, _) = builtin_config_schema(None).unwrap();
  let root_json = serde_json::to_string(&root_schema).unwrap();
  assert!(root_json.contains("allowed_sql_databases"), "root schema missing allowed_sql_databases");
  let decl_json = serde_json::to_string(&decl_wasm_manifest_schema()).unwrap();
  assert!(decl_json.contains("allowed_sql_databases"), "decl_wasm_manifest_schema missing allowed_sql_databases");

  // 2. Inline `allowed_sql_databases` and camelCase `allowedSqlDatabases` resolve into capability ceilings.
  let decls_doc = cordis_cli::parse_yaml("- id: sql-snake\n  name: ./a.wasm\n  allowed_sql_databases: [analytics, main]\n- id: sql-camel\n  name: ./b.wasm\n  allowedSqlDatabases: [billing]\n");
  let inline_policy = resolve_worker_wasm_capabilities(&[], &[], decls_doc.value.as_array().unwrap(), &HashMap::new(), &[]).unwrap();
  let inline_ceilings = inline_policy.per_plugin_ceilings().unwrap();
  assert!(inline_ceilings.get("sql-snake").unwrap().allowed_sql_databases().contains("analytics"));
  assert!(inline_ceilings.get("sql-snake").unwrap().allowed_sql_databases().contains("main"));
  assert!(inline_ceilings.get("sql-camel").unwrap().allowed_sql_databases().contains("billing"));

  // 3. Signed sidecar `allowed_sql_databases` propagates into capability ceilings under both decl key and sidecar name.
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut sidecar = WasmPluginManifest::new("signed-sql-plugin");
  sidecar.allowed_sql_databases.insert("primary_db".into());
  sidecar.signature = Some(sign_wasm_artifact(kp.secret_key(), b"\0asm\x01\0\0\0", Some(sidecar.name.clone()), Some(&sidecar)).unwrap());
  let signed_policy = resolve_worker_wasm_capabilities(&[], &[], &[], &HashMap::new(), &[(Some("sql-alias".into()), sidecar.clone())]).unwrap();
  let signed_ceilings = signed_policy.per_plugin_ceilings().unwrap();
  for key in ["sql-alias", "signed-sql-plugin"] {
    assert!(signed_ceilings.get(key).unwrap().allowed_sql_databases().contains("primary_db"), "missing SQL ceiling for {key}");
  }

  // 4. Inline `allowed_sql_databases` cannot escalate beyond a signed sidecar's ceiling.
  let tamper_doc = cordis_cli::parse_yaml("- id: sql-alias\n  name: ./signed.wasm\n  allowed_sql_databases: [evil_db]\n");
  let tamper_policy = resolve_worker_wasm_capabilities(&[], &[], tamper_doc.value.as_array().unwrap(), &HashMap::new(), &[(Some("sql-alias".into()), sidecar)]).unwrap();
  let tamper_caps = tamper_policy.per_plugin_ceilings().unwrap().get("sql-alias").unwrap();
  assert!(tamper_caps.allowed_sql_databases().contains("primary_db") && !tamper_caps.allowed_sql_databases().contains("evil_db"), "inline allowed_sql_databases must not escalate signed sidecar");
}
#[cfg(all(unix, feature = "builder"))]
#[tokio::test]
async fn run_command_bounded_kills_hung_child_on_timeout_and_caps_output() {
  let mut cmd = tokio::process::Command::new("sh");
  cmd.args(["-c", "sleep 30"]);
  let t0 = Instant::now();
  let err = run_command_bounded(&mut cmd, "sh", Duration::from_millis(120), 4096).await.unwrap_err();
  assert!(t0.elapsed() < Duration::from_secs(3) && err.to_string().contains("timed out"));
  let mut loud = tokio::process::Command::new("sh");
  loud.args(["-c", "head -c 2048 /dev/zero | tr '\\0' 'x'"]);
  let (status, out, _) = run_command_bounded(&mut loud, "sh", Duration::from_secs(5), 256).await.unwrap();
  assert!(status.success() && !out.is_empty() && out.len() <= 256);
}
#[cfg(unix)]
#[tokio::test]
async fn supervisor_startup_timeout_kills_stalled_worker_before_start_frame() {
  let dir = TestProject::new("sup-startup-timeout");
  let script = dir.write_file("hang-worker.sh", "#!/bin/sh\nsleep 30\n");
  std::fs::set_permissions(&script, Permissions::from_mode(0o755)).unwrap();
  let cfg = WorkerConfig { daemon: DaemonConfig { auto_restart: false, exit_timeout_ms: 150, ..DaemonConfig::default() }, ..WorkerConfig::default() };
  let t0 = Instant::now();
  let res = Supervisor::new(cfg, WorkerLaunchSpec { program: script, pre_args: Vec::new(), extra_env: Vec::new() })
    .with_startup_timeout(Duration::from_millis(150))
    .with_ipc_write_timeout(Duration::from_millis(200))
    .run()
    .await
    .unwrap();
  assert!(t0.elapsed() < Duration::from_secs(4) && res.exit_code != 0);
}
#[cfg(unix)]
#[tokio::test]
async fn supervisor_ipc_rejects_mismatched_pid_and_drops_listener_after_accept() {
  let dir = TestProject::new("sup-pid-single-accept");
  let wrong_marker = dir.join("wrong_pid_received_bootstrap.txt");
  let wrong_script = dir.write_file(
    "wrong-pid-worker.sh",
    format!("#!/bin/sh\npython3 -c 'import socket,sys\ns=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\ns.connect(sys.argv[1])\ndata=s.recv(16)\nif data:\n  open(sys.argv[2],\"w\").write(\"leaked\")\n' \"$2\" '{}'\n", wrong_marker.display()),
  );
  std::fs::set_permissions(&wrong_script, Permissions::from_mode(0o755)).unwrap();
  let cfg = WorkerConfig { daemon: DaemonConfig { auto_restart: false, exit_timeout_ms: 200, ..DaemonConfig::default() }, ..WorkerConfig::default() };
  let res_bad = Supervisor::new(cfg.clone(), WorkerLaunchSpec { program: wrong_script, pre_args: Vec::new(), extra_env: Vec::new() })
    .with_startup_timeout(Duration::from_secs(3))
    .with_ipc_write_timeout(Duration::from_millis(300))
    .run()
    .await
    .unwrap();
  assert!(res_bad.exit_code != 0 && !wrong_marker.exists());
  let ok_marker = dir.join("single_accept_ok.txt");
  let ok_script = dir.write_file(
    "single-accept-worker.sh",
    format!(
      "#!/bin/sh\nexec python3 -c 'import socket,sys\ns1=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\ns1.connect(sys.argv[1])\nhdr=b\"\"\nwhile len(hdr)<4:\n  c=s1.recv(4-len(hdr))\n  assert c\n  hdr+=c\nn=int.from_bytes(hdr,\"big\")\nbuf=b\"\"\nwhile len(buf)<n:\n  c=s1.recv(n-len(buf))\n  assert c\n  buf+=c\ns2=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\nrefused=False\ntry:\n  s2.connect(sys.argv[1])\nexcept OSError:\n  refused=True\nassert refused\nopen(sys.argv[2],\"w\").write(\"ok\")\ns1.close()\n' \"$2\" '{}'\n",
      ok_marker.display()
    ),
  );
  std::fs::set_permissions(&ok_script, Permissions::from_mode(0o755)).unwrap();
  let res_ok = Supervisor::new(cfg, WorkerLaunchSpec { program: ok_script, pre_args: Vec::new(), extra_env: Vec::new() })
    .with_startup_timeout(Duration::from_secs(3))
    .with_ipc_write_timeout(Duration::from_millis(300))
    .run()
    .await
    .unwrap();
  assert!(res_ok.exit_code == 0 && rd(&ok_marker) == "ok");
}
#[cfg(feature = "builder")]
const VALID_COMPONENT_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];
#[cfg(feature = "builder")]
fn create_sparse(path: &Path, len: u64) {
  File::create(path).unwrap().set_len(len).unwrap();
}
#[cfg(all(feature = "builder", unix))]
fn create_fifo(path: &Path) {
  assert!(std::process::Command::new("mkfifo").arg(path).status().unwrap().success());
}
#[cfg(feature = "builder")]
#[test]
fn diagnostics_rejects_oversized_and_non_regular_files() {
  let (dir, env_opts, penv) = (TestProject::new("diag"), no_env_opts(), BTreeMap::new());
  let chk = |p: &Path| run_check(&CheckOptions { path: ps(p), extra_plugins: vec![], env: env_opts.clone(), config_overrides: vec![], json: false, graph: None }, Some(&penv));
  let cfg_dir = dir.create_dir("cfg_dir.yml");
  let r1 = chk(&cfg_dir);
  assert!(!r1.is_ok() && r1.diagnostics.iter().any(|d| d.message.contains("not a regular file")));
  let big_cfg = dir.join("big.yml");
  create_sparse(&big_cfg, (MAX_CONFIG_FILE_BYTES + 1) as u64);
  let r2 = chk(&big_cfg);
  assert!(!r2.is_ok() && r2.diagnostics.iter().any(|d| d.message.contains("exceeds maximum allowed size")));
  let ok_cfg = dir.write_file("cordis.yml", "[]\n");
  let big_wasm = dir.join("big.wasm");
  create_sparse(&big_wasm, (MAX_WASM_FILE_BYTES + 1) as u64);
  let _wasm_dir = dir.create_dir("dir.wasm");
  let doc = run_doctor(
    &DoctorOptions { path: ps(&ok_cfg), extra_plugins: vec!["./big.wasm".into(), "./dir.wasm".into()], allow_unsigned_wasm: true, env: env_opts.clone(), ..Default::default() },
    Some(&penv),
    Some(dir.path()),
  );
  assert!(
    doc.has_failures()
      && doc.checks.iter().any(|c| c.status == CheckStatus::Fail && c.message.contains("exceeds maximum allowed size"))
      && doc.checks.iter().any(|c| c.status == CheckStatus::Fail && c.message.contains("not a regular file"))
  );
  let (sk, pk) = (dir.join("k.sk"), dir.join("k.pk"));
  keygen(&sk, &pk, true).unwrap();
  let valid_wasm = dir.write_file("ok.wasm", VALID_COMPONENT_WASM);
  create_sparse(&wasm_signature_sidecar_path(&valid_wasm), (MAX_SIGNATURE_FILE_BYTES + 1) as u64);
  let doc_sig =
    run_doctor(&DoctorOptions { path: ps(&ok_cfg), extra_plugins: vec!["./ok.wasm".into()], trust_keys: vec![ps(&pk)], env: env_opts, ..Default::default() }, Some(&penv), Some(dir.path()));
  assert!(doc_sig.has_failures() && doc_sig.checks.iter().any(|c| c.status == CheckStatus::Fail && c.message.contains("exceeds maximum allowed size")));
}
#[cfg(feature = "builder")]
#[tokio::test]
async fn integrity_rejects_oversized_and_non_regular_files() {
  let dir = TestProject::new("integ");
  let sk_dir = dir.create_dir("sk_dir");
  assert!(load_secret_key(&sk_dir).unwrap_err().contains("not a regular file") && load_secret_key_async(&sk_dir).await.unwrap_err().contains("not a regular file"));
  let big_sk = dir.join("big.sk");
  create_sparse(&big_sk, (MAX_KEY_FILE_BYTES + 1) as u64);
  #[cfg(unix)]
  std::fs::set_permissions(&big_sk, Permissions::from_mode(0o600)).unwrap();
  assert!(load_secret_key(&big_sk).unwrap_err().contains("exceeds maximum allowed size") && load_secret_key_async(&big_sk).await.unwrap_err().contains("exceeds maximum allowed size"));
  let (sk, pk) = (dir.join("dev.sk"), dir.join("dev.pk"));
  keygen(&sk, &pk, true).unwrap();
  let big_wasm = dir.join("big.wasm");
  create_sparse(&big_wasm, (MAX_WASM_FILE_BYTES + 1) as u64);
  assert!(
    run_sign_wasm(&SignWasmOptions { wasm_path: ps(&big_wasm), secret_key_path: ps(&sk), plugin_name: Some("p".into()), ..Default::default() }).unwrap_err().contains("exceeds maximum allowed size")
  );
  let ok_wasm = dir.write_file("ok.wasm", VALID_COMPONENT_WASM);
  let big_sig = dir.join("big.sig");
  create_sparse(&big_sig, (MAX_SIGNATURE_FILE_BYTES + 1) as u64);
  assert!(
    run_verify_wasm(&VerifyWasmOptions { wasm_path: ps(&ok_wasm), sig_path: Some(ps(&big_sig)), trust_keys: vec![ps(&pk)], ..Default::default() })
      .unwrap_err()
      .contains("exceeds maximum allowed size")
  );
  let big_ledger = dir.join("big.ledger");
  create_sparse(&big_ledger, (MAX_LEDGER_FILE_BYTES + 1) as u64);
  assert!(run_sign_ledger(&SignLedgerOptions { ledger_path: ps(&big_ledger), secret_key_path: ps(&sk), ..Default::default() }).unwrap_err().contains("exceeds maximum allowed size"));
  assert!(run_verify_ledger(&VerifyLedgerOptions { ledger_path: ps(&big_ledger), ..Default::default() }).unwrap_err().contains("exceeds maximum allowed size"));
  let valid_ledger = dir.write_file("ok.ledger", IntegrityLedger::new().to_postcard().unwrap());
  assert!(
    run_verify_ledger(&VerifyLedgerOptions { ledger_path: ps(&valid_ledger), sig_path: Some(ps(&big_sig)), trust_keys: vec![ps(&pk)], ..Default::default() })
      .unwrap_err()
      .contains("exceeds maximum allowed size")
  );
  let txt = dir.write_file("note.txt", "hello bounded async");
  assert_eq!(read_bounded_string_async(&txt, 64).await.unwrap(), "hello bounded async");
  assert!(read_bounded_string_async(&txt, 5).await.unwrap_err().to_string().contains("exceeds maximum allowed size"));
  assert!(read_bounded_string_async(&sk_dir, 64).await.unwrap_err().to_string().contains("not a regular file"));
}
#[cfg(feature = "builder")]
#[test]
fn provenance_builder_and_manifest_reject_oversized_and_non_regular_files() {
  let dir = TestProject::new("prov-bld-man");
  let env_opts = EnvLoadOptions { no_env: true, mode: Some("production".into()), ..EnvLoadOptions::default() };
  let base_cfg = dir.join("cordis.yml");
  create_sparse(&base_cfg, (MAX_CONFIG_FILE_BYTES + 1) as u64);
  let env_res = load_cli_env_for_config(&ps(&base_cfg), &env_opts, Some(&BTreeMap::new())).unwrap();
  assert!(resolve_config_sync(&base_cfg, &env_res, None, &[]).err().unwrap().contains("exceeds maximum allowed size"));
  wr(&base_cfg, "port: 8080\n");
  let overlay = dir.join("cordis.production.yml");
  create_sparse(&overlay, (MAX_CONFIG_FILE_BYTES + 1) as u64);
  assert!(resolve_config_sync(&base_cfg, &env_res, None, &[]).err().unwrap().contains("exceeds maximum allowed size"));
  std::fs::remove_file(&overlay).unwrap();
  std::fs::create_dir(&overlay).unwrap();
  assert!(resolve_config_sync(&base_cfg, &env_res, None, &[]).err().unwrap().contains("not a regular file"));
  let crate_big = dir.create_dir("crate_big");
  create_sparse(&crate_big.join("Cargo.toml"), (MAX_CONFIG_FILE_BYTES + 1) as u64);
  assert!(validate_rust_plugin_source(&crate_big, "big").unwrap_err().to_string().contains("exceeds maximum allowed size"));
  let crate_dir = dir.create_dir("crate_dir");
  std::fs::create_dir_all(crate_dir.join("Cargo.toml")).unwrap();
  assert!(validate_rust_plugin_source(&crate_dir, "dir").unwrap_err().to_string().contains("not a regular file"));
  let big_man = dir.join("big.manifest.json");
  create_sparse(&big_man, (MAX_MANIFEST_FILE_BYTES + 1) as u64);
  assert!(load_wasm_manifest_file(&big_man).unwrap_err().contains("exceeds maximum allowed size"));
  assert!(load_wasm_manifest_file(&dir.create_dir("dir.manifest.json")).unwrap_err().contains("not a regular file"));
}
#[cfg(all(feature = "builder", unix))]
#[tokio::test]
async fn unix_fifos_are_rejected_without_blocking_across_all_loaders() {
  let (dir, env_opts, penv) = (TestProject::new("fifo"), no_env_opts(), BTreeMap::new());
  let (fifo_cfg, fifo_key, fifo_man, crate_fifo) = (dir.join("cordis.yml"), dir.join("secret.sk"), dir.join("plug.manifest.json"), dir.create_dir("crate_fifo"));
  for p in [&fifo_cfg, &fifo_key, &fifo_man, &crate_fifo.join("Cargo.toml")] {
    create_fifo(p);
  }
  let rep = run_check(&CheckOptions { path: ps(&fifo_cfg), extra_plugins: vec![], env: env_opts.clone(), config_overrides: vec![], json: false, graph: None }, Some(&penv));
  assert!(!rep.is_ok() && rep.diagnostics.iter().any(|d| d.message.contains("not a regular file")));
  let env_res = load_cli_env_for_config(&ps(&fifo_cfg), &env_opts, Some(&penv)).unwrap();
  assert!(resolve_config_sync(&fifo_cfg, &env_res, None, &[]).err().unwrap().contains("not a regular file"));
  assert!(load_secret_key(&fifo_key).unwrap_err().contains("not a regular file") && load_secret_key_async(&fifo_key).await.unwrap_err().contains("not a regular file"));
  assert!(load_wasm_manifest_file(&fifo_man).unwrap_err().contains("not a regular file") && validate_rust_plugin_source(&crate_fifo, "fifo").unwrap_err().to_string().contains("not a regular file"));
  assert!(read_bounded_string_async(&fifo_cfg, 1024).await.unwrap_err().to_string().contains("not a regular file"));
}
#[cfg(feature = "builder")]
#[test]
fn o1_graph_deduplication_and_large_config_object_key_lookup() {
  let items: Vec<_> = (0..100).map(|i| ConfigValue::object(vec![("id".into(), ConfigValue::String(format!("plug-{}", i % 25))), ("name".into(), cfg_val!("@cordisjs/logger"))])).collect();
  let snap = build_dependency_graph_from_value(&ConfigValue::Array(items));
  assert!(snap.nodes.len() == 26 && snap.nodes[0] == "root" && snap.nodes[1] == "plug-0" && snap.nodes[25] == "plug-24" && snap.edges.len() == 100);
  let mut entries: Vec<(String, ConfigValue)> = (0..64).map(|i| (format!("k{i}"), ConfigValue::Int(i))).collect();
  entries.push((
    "svc".into(),
    ConfigValue::object(vec![
      ("name".into(), cfg_val!("@cordisjs/server")),
      ("config".into(), ConfigValue::object((0..32).map(|i| (format!("opt_{i}"), ConfigValue::String(format!("val_{i}")))).collect::<Vec<_>>())),
    ]),
  ));
  let big_obj = ConfigValue::object(entries);
  assert_eq!((lookup_config_key(&big_obj, "k0"), lookup_config_key(&big_obj, "k63"), lookup_config_key(&big_obj, "missing")), (Some(&cfg_val!(0)), Some(&cfg_val!(63)), None));
  let (val, sem, _) = lookup_config_key_with_paths(&big_obj, "svc.opt_31").unwrap();
  assert!(val == &cfg_val!("val_31") && sem == "svc.config.opt_31");
}
#[cfg(feature = "builder")]
crate::common::mt_test!(o1_manifest_matching_in_worker_and_cli_option_dispatch, async {
  for (q, exp) in [("run", "run"), ("start", "run"), ("validate", "check"), ("completion", "completions")] {
    assert_eq!(find_command(q).unwrap().name, exp);
  }
  assert!(find_command("nonexistent-cmd").is_none());
  let sv = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
  match parse_args(&sv(&["keygen", "-f", "-s", "a.sk", "--out-public=a.pk"]), WorkerConfig::default()).unwrap() {
    CliAction::Keygen(o) => assert!(o.force && o.out_secret == "a.sk" && o.out_public == "a.pk"),
    other => panic!("unexpected: {other:?}"),
  }
  assert!(parse_args(&sv(&["check", "--jso"]), WorkerConfig::default()).unwrap_err().to_string().contains("did you mean `--json`?"));
  let dir = TestProject::new("worker-man").with_empty_config();
  let man_path = dir.write_file("alpha.manifest.json", serde_json::to_vec(&WasmPluginManifest::new("alpha")).unwrap());
  let mut wcfg = WorkerConfig { path: ps(dir.cfg_path()), base_url: Some(ps(dir.path())), wasm_manifests: vec![ps(&man_path)], allow_unsigned_wasm: true, ..WorkerConfig::default() };
  wcfg.env.no_env = true;
  boot_rt(&wcfg, &BTreeMap::new()).await.shutdown().await;
});
#[test]
fn atomic_0o600_secret_key_generation_cleans_up_temp_files_and_rejects_symlinks() {
  let dir = TestProject::new("keygen");
  let (sk, pk) = (dir.join("atomic.ml-dsa-65.sk"), dir.join("atomic.ml-dsa-65.pk"));
  let out = keygen(&sk, &pk, false).unwrap();
  assert!(out.secret_key_path == sk && out.public_key_path == pk && load_secret_key(&sk).is_ok() && tmp_leftovers(dir.path()).is_empty());
  #[cfg(unix)]
  {
    use std::os::unix::fs::MetadataExt;
    let m1 = std::fs::symlink_metadata(&sk).unwrap();
    assert_eq!(m1.permissions().mode() & 0o777, 0o600);
    keygen(&sk, &pk, true).unwrap();
    let m2 = std::fs::symlink_metadata(&sk).unwrap();
    assert!(m2.permissions().mode() & 0o777 == 0o600 && m1.ino() != m2.ino() && load_secret_key(&sk).is_ok());
    let target_file = dir.write_file("protected.txt", "do-not-overwrite");
    let (live_link, dangling_target, dangling_link) = (dir.join("live-link.sk"), dir.join("nonexistent-target.sk"), dir.join("dangling-link.sk"));
    std::os::unix::fs::symlink(&target_file, &live_link).unwrap();
    std::os::unix::fs::symlink(&dangling_target, &dangling_link).unwrap();
    for (label, link) in [("live", &live_link), ("dangling", &dangling_link)] {
      for force in [false, true] {
        assert!(keygen(link, &dir.join(format!("{label}-{force}.pk")), force).unwrap_err().contains("symlink"));
      }
    }
    assert!(rd(&target_file) == "do-not-overwrite" && !dangling_target.exists() && tmp_leftovers(dir.path()).is_empty());
  }
}
#[tokio::test]
async fn strict_postcard_ipc_decoding_rejects_trailing_bytes() {
  let msg = IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: 1_700_000_000_000 });
  let valid_frame = encode_frame(&msg, DEFAULT_MAX_FRAME_SIZE).unwrap();
  assert_eq!(decode_frame(&valid_frame, DEFAULT_MAX_FRAME_SIZE).unwrap(), (msg.clone(), valid_frame.len()));
  let mut async_buf = Vec::new();
  write_frame(&mut async_buf, &msg, DEFAULT_MAX_FRAME_SIZE).await.unwrap();
  assert_eq!(read_frame(&mut std::io::Cursor::new(async_buf), DEFAULT_MAX_FRAME_SIZE).await.unwrap(), Some(msg));
  let mut payload = valid_frame[FRAME_HEADER_LEN..].to_vec();
  payload.extend_from_slice(&[0xde, 0xad]);
  let mut polluted = (payload.len() as u32).to_be_bytes().to_vec();
  polluted.extend_from_slice(&payload);
  assert!(matches!(decode_frame(&polluted, DEFAULT_MAX_FRAME_SIZE), Err(IpcError::Decode(_))));
  assert!(matches!(read_frame(&mut std::io::Cursor::new(polluted), DEFAULT_MAX_FRAME_SIZE).await, Err(IpcError::Decode(_))));
}
#[test]
fn rust_app_template_has_no_inline_cfg_test_and_scaffolds_tests_file() {
  let files = BuiltinTemplate::RustApp.files();
  let get = |p: &str| files.iter().find(|f| f.path == p).unwrap().contents;
  assert!(!get("src/main.rs").contains("#[cfg(test)]") && !get("src/lib.rs").contains("#[cfg(test)]"));
  assert!(get("tests/health_tests.rs").contains("#[test]") && get("tests/health_tests.rs").contains("#[tokio::test]"));
  let dir = TestProject::new("scaffold-rust-app");
  assert_eq!(run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { template: Some("rust-app".into()), project: Some("my-demo-app".into()), yes: true, ..Default::default() }, dir.path()), 0);
  let proj = dir.join("my-demo-app");
  let (dm, dl, dt) = (rd(proj.join("src/main.rs")), rd(proj.join("src/lib.rs")), rd(proj.join("tests/health_tests.rs")));
  assert!(!dm.contains("#[cfg(test)]") && dm.contains("my_demo_app::mount_routes") && !dl.contains("#[cfg(test)]") && dl.contains("my-demo-app"));
  assert!(dt.contains("use my_demo_app::{") && dt.contains("\"my-demo-app\"") && !dt.contains("{{crate_name}}") && !dt.contains("{{project_name}}"));
}
#[test]
fn supervisor_policy_evaluate_exit_transitions_and_backoff_boundaries() {
  let base = DaemonConfig {
    enabled: true,
    auto_restart: true,
    max_restarts: 3,
    crash_window_ms: 10_000,
    stability_threshold_ms: 5_000,
    restart_delay_ms: 100,
    max_restart_delay_ms: 250,
    backoff_multiplier: 2.0,
    ..DaemonConfig::default()
  };
  let mut policy = SupervisorPolicy::new(base.clone());
  let crash = WorkerExitStatus { code: Some(1), signal: None, started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false };
  assert!(
    matches!(policy.evaluate_exit(WorkerExitStatus { started: false, uptime_ms: None, ..crash }, 1_000), ExitDecision::Stop { exit_code: 1, ref reason } if reason.contains("before sending Start"))
  );
  assert!(matches!(policy.evaluate_exit(WorkerExitStatus { code: Some(0), exiting: true, ..crash }, 1_000), ExitDecision::Stop { exit_code: 0, ref reason } if reason.contains("graceful shutdown")));
  assert!(matches!(policy.evaluate_exit(WorkerExitStatus { code: Some(0), ..crash }, 1_000), ExitDecision::Stop { exit_code: 0, .. }));
  assert!(matches!(policy.evaluate_exit(WorkerExitStatus { code: Some(EXIT_CODE_FATAL), ..crash }, 1_000), ExitDecision::Stop { exit_code: EXIT_CODE_FATAL, .. }));
  for sig in [SignalKind::SigTerm, SignalKind::SigAbrt, SignalKind::SigBus, SignalKind::SigFpe, SignalKind::SigIll, SignalKind::SigSegv, SignalKind::SigStop] {
    assert!(matches!(policy.evaluate_exit(WorkerExitStatus { code: None, signal: Some(sig), ..crash }, 1_000), ExitDecision::Stop { exit_code, .. } if exit_code == sig.exit_code()));
  }
  assert_eq!(policy.evaluate_exit(WorkerExitStatus { code: Some(EXIT_CODE_RELOAD), ..crash }, 1_000), ExitDecision::RestartImmediate);
  assert_eq!(policy.crash_count(), 0);
  let hb_kill = WorkerExitStatus { code: None, signal: Some(SignalKind::SigKill), heartbeat_timed_out: true, ..crash };
  assert_eq!(policy.evaluate_exit(hb_kill, 1_000), ExitDecision::RestartAfter { delay_ms: 100 });
  assert_eq!(policy.crash_count(), 1);
  let mut no_auto = SupervisorPolicy::new(DaemonConfig { auto_restart: false, ..base.clone() });
  assert!(matches!(no_auto.evaluate_exit(hb_kill, 1_000), ExitDecision::Stop { exit_code, .. } if exit_code == SignalKind::SigKill.exit_code()));
  assert_eq!(policy.evaluate_exit(crash, 1_500), ExitDecision::RestartAfter { delay_ms: 200 });
  assert_eq!(policy.evaluate_exit(crash, 2_000), ExitDecision::RestartAfter { delay_ms: 250 });
  assert!(matches!(policy.evaluate_exit(WorkerExitStatus { code: None, ..crash }, 2_500), ExitDecision::Stop { exit_code: 1, ref reason } if reason.contains("limit: 3")));
  let mut stable = SupervisorPolicy::new(base.clone());
  assert_eq!(
    (stable.evaluate_exit(crash, 1_000), stable.evaluate_exit(crash, 2_000), stable.crash_count()),
    (ExitDecision::RestartAfter { delay_ms: 100 }, ExitDecision::RestartAfter { delay_ms: 200 }, 2)
  );
  assert_eq!((stable.evaluate_exit(WorkerExitStatus { uptime_ms: Some(5_000), ..crash }, 7_000), stable.crash_count()), (ExitDecision::RestartAfter { delay_ms: 100 }, 1));
  let mut window = SupervisorPolicy::new(base.clone());
  assert_eq!(
    (window.evaluate_exit(crash, 1_000), window.evaluate_exit(crash, 2_000), window.evaluate_exit(crash, 20_000), window.crash_count()),
    (ExitDecision::RestartAfter { delay_ms: 100 }, ExitDecision::RestartAfter { delay_ms: 200 }, ExitDecision::RestartAfter { delay_ms: 100 }, 1)
  );
  let mut zero = SupervisorPolicy::new(DaemonConfig { restart_delay_ms: 0, max_restart_delay_ms: 0, ..base });
  assert_eq!(zero.evaluate_exit(crash, 1_000), ExitDecision::RestartImmediate);
}
#[tokio::test]
async fn ipc_sync_and_async_error_boundaries() {
  let msg = IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: 42 });
  let frame = encode_frame(&msg, DEFAULT_MAX_FRAME_SIZE).unwrap();
  let plen = frame.len() - FRAME_HEADER_LEN;
  let exact = encode_frame(&msg, plen).unwrap();
  assert_eq!(decode_frame(&exact, plen).unwrap().0, msg);
  assert!(matches!(encode_frame(&msg, plen - 1), Err(IpcError::FrameTooLarge { len, max }) if len == plen && max == plen - 1));
  assert!(matches!(decode_frame(&exact, plen - 1), Err(IpcError::FrameTooLarge { len, max }) if len == plen && max == plen - 1));
  let z = 0u32.to_be_bytes();
  assert!(matches!(decode_frame(&z, DEFAULT_MAX_FRAME_SIZE), Err(IpcError::EmptyFrame)));
  assert!(matches!(read_frame(&mut std::io::Cursor::new(z.to_vec()), DEFAULT_MAX_FRAME_SIZE).await, Err(IpcError::EmptyFrame)));
  assert!(matches!(decode_frame(&[0x00, 0x01], DEFAULT_MAX_FRAME_SIZE), Err(IpcError::TruncatedFrame { expected: 4, actual: 2 })));
  assert!(matches!(read_frame(&mut std::io::Cursor::new(vec![0x00, 0x01]), DEFAULT_MAX_FRAME_SIZE).await, Err(IpcError::TruncatedFrame { expected: 4, actual: 2 })));
  let trunc = &frame[..frame.len() - 1];
  assert!(matches!(decode_frame(trunc, DEFAULT_MAX_FRAME_SIZE), Err(IpcError::TruncatedFrame { .. })));
  assert!(matches!(read_frame(&mut std::io::Cursor::new(trunc.to_vec()), DEFAULT_MAX_FRAME_SIZE).await, Err(IpcError::TruncatedFrame { .. })));
  assert!(matches!(read_frame(&mut std::io::Cursor::new(frame), plen - 1).await, Err(IpcError::FrameTooLarge { .. })));
  assert_eq!(read_frame(&mut std::io::Cursor::new(Vec::<u8>::new()), DEFAULT_MAX_FRAME_SIZE).await.unwrap(), None);
}
#[cfg(unix)]
#[tokio::test]
async fn private_socket_dir_and_unix_listener_enforce_restrictive_permissions() {
  let sock_dir = TestProject::from_existing(create_private_socket_dir().unwrap());
  assert_eq!(std::fs::symlink_metadata(sock_dir.path()).unwrap().permissions().mode() & 0o777, 0o700);
  let sock_path = sock_dir.join("supervisor.sock");
  let listener = bind_unix_listener(&sock_path).unwrap();
  assert_eq!(std::fs::symlink_metadata(&sock_path).unwrap().permissions().mode() & 0o777, 0o600);
  drop(listener);
}
#[cfg(feature = "builder")]
#[test]
fn atomic_write_wasm_writes_valid_components_cleans_temp_files_and_preserves_existing_on_invalid_header() {
  let dir = TestProject::new("atomic-wasm");
  let dest = dir.join("plugin.wasm");
  let (v1, v2) = ([0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0x01, 0x02], [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0x03, 0x04, 0x05]);
  atomic_write_wasm(&dest, &v1).unwrap();
  assert!(std::fs::read(&dest).unwrap() == v1 && tmp_leftovers(dir.path()).is_empty());
  atomic_write_wasm(&dest, &v2).unwrap();
  assert!(std::fs::read(&dest).unwrap() == v2 && tmp_leftovers(dir.path()).is_empty());
  let core = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for bad in [&[][..], &b"not-a-wasm-file"[..], &core[..]] {
    assert!(atomic_write_wasm(&dest, bad).unwrap_err().to_string().contains("invalid WASM component"));
    assert!(std::fs::read(&dest).unwrap() == v2 && tmp_leftovers(dir.path()).is_empty());
  }
}
#[test]
fn build_logger_wires_color_choice_keeps_file_logs_plain_and_filters_per_target() {
  let dir = TestProject::new("logger-color-and-target");
  let log_path = dir.join("app.log");
  let svc = build_logger(&WorkerConfig { log_level: Some("warn,http=debug".into()), log_file: Some(ps(&log_path)), color: ColorChoice::Always, ..WorkerConfig::default() }).unwrap();
  svc.logger("other").info(vec!["dropped-info".into()]);
  svc.logger("http").debug(vec!["kept-http-debug".into()]);
  svc.logger("other").warn(vec!["kept-other-warn".into()]);
  drop(svc);
  let c = rd(&log_path);
  assert!(!c.contains("\x1b[") && !c.contains("dropped-info") && c.contains("kept-http-debug") && c.contains("kept-other-warn"));
}
#[tokio::test]
async fn group_rename_provider_waits_for_disposing_owner_with_async_consumer() {
  use cordis_cli::{Group, GroupAction, build_spec_spawner};
  let (ctx, map) = (Context::new(), ComponentMap::new());
  let (teardown_entered, teardown_release, consumer_starts) = (Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(AtomicUsize::new(0)));
  map.register(
    "demo-provider",
    Component::with_config::<ConfigValue, _>(|ctx, cfg| {
      let val = cfg.get("val").and_then(ConfigValue::as_str).unwrap_or("none").to_owned();
      let _ = ctx.provide_named("demo:svc", Arc::new(val))?;
      Ok(EffectOutput::None)
    })
    .with_provide(["demo:svc"]),
  );
  let (te, tr, cs) = (Arc::clone(&teardown_entered), Arc::clone(&teardown_release), Arc::clone(&consumer_starts));
  map.register(
    "demo-consumer",
    Component::new(move |_| {
      let run = cs.fetch_add(1, Ordering::SeqCst);
      let (te, tr) = (Arc::clone(&te), Arc::clone(&tr));
      Ok(EffectOutput::async_disposer(move || {
        Box::pin(async move {
          if run == 0 {
            te.notify_one();
            tokio::time::timeout(Duration::from_secs(5), tr.notified()).await.expect("teardown release");
          }
          Ok(())
        })
      }))
    })
    .with_inject(["demo:svc"]),
  );
  let group = Group::new(ctx.clone(), build_spec_spawner(map));
  let prov = |id: &str, val: &str| cfg_val!({ "id": ConfigValue::String(id.into()), "name": "demo-provider", "config": { "val": ConfigValue::String(val.into()) } });
  let consumer = cfg_val!({ "id": "consumer", "name": "demo-consumer" });
  group.reconcile(vec![prov("prov-old", "v1"), consumer.clone()]).unwrap();
  group.settle().await.unwrap();
  assert_eq!(ctx.get_named::<String>("demo:svc").as_deref().map(String::as_str), Some("v1"));
  assert_eq!(consumer_starts.load(Ordering::SeqCst), 1);

  let actions = group.reconcile(vec![prov("prov-new", "v2"), consumer]).unwrap();
  let remove_idx = actions.iter().position(|a| matches!(a, GroupAction::Remove { id } if id == "prov-old")).expect("remove action");
  let create_idx = actions.iter().position(|a| matches!(a, GroupAction::Create { id, .. } if id == "prov-new")).expect("create action");
  assert!(remove_idx < create_idx, "expected Remove before Create, got: {actions:?}");

  let settle_group = group.clone();
  let settle_task = tokio::spawn(async move { settle_group.settle().await });
  tokio::time::timeout(Duration::from_secs(5), teardown_entered.notified()).await.expect("consumer teardown entered");
  teardown_release.notify_one();
  tokio::time::timeout(Duration::from_secs(5), settle_task).await.expect("settle timeout").unwrap().unwrap();
  assert_eq!(ctx.get_named::<String>("demo:svc").as_deref().map(String::as_str), Some("v2"));
  assert_eq!(consumer_starts.load(Ordering::SeqCst), 2);
  group.dispose().await;
}
#[tokio::test]
async fn group_move_provider_across_groups_waits_for_async_consumer_teardown() {
  use cordis_cli::{GROUP_NAME, Group, build_spec_spawner};
  let (ctx, map) = (Context::new(), ComponentMap::new());
  let (teardown_entered, teardown_release, consumer_starts) = (Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(AtomicUsize::new(0)));
  map.register(
    "moved-provider",
    Component::with_config::<ConfigValue, _>(|ctx, cfg| {
      let val = cfg.get("val").and_then(ConfigValue::as_str).unwrap_or("none").to_owned();
      let _ = ctx.provide_named("demo:moved", Arc::new(val))?;
      Ok(EffectOutput::None)
    }),
  );
  let (te, tr, cs) = (Arc::clone(&teardown_entered), Arc::clone(&teardown_release), Arc::clone(&consumer_starts));
  map.register(
    "moved-consumer",
    Component::new(move |_| {
      let run = cs.fetch_add(1, Ordering::SeqCst);
      let (te, tr) = (Arc::clone(&te), Arc::clone(&tr));
      Ok(EffectOutput::async_disposer(move || {
        Box::pin(async move {
          if run == 0 {
            te.notify_one();
            tokio::time::timeout(Duration::from_secs(5), tr.notified()).await.expect("teardown release");
          }
          Ok(())
        })
      }))
    })
    .with_inject(["demo:moved"]),
  );
  let parent = Group::new(ctx.clone(), build_spec_spawner(map));
  let group_decl = |gid: &str, pid: &str, val: &str| {
    cfg_val!({
      "id": ConfigValue::String(gid.into()),
      "name": ConfigValue::String(GROUP_NAME.into()),
      "config": [{
        "id": ConfigValue::String(pid.into()),
        "name": "moved-provider",
        "provide": ["demo:moved"],
        "config": { "val": ConfigValue::String(val.into()) }
      }]
    })
  };
  let consumer = cfg_val!({ "id": "consumer", "name": "moved-consumer" });
  parent.reconcile(vec![group_decl("group-a", "prov-a", "from-a"), consumer.clone()]).unwrap();
  parent.settle().await.unwrap();
  assert_eq!(ctx.get_named::<String>("demo:moved").as_deref().map(String::as_str), Some("from-a"));
  assert_eq!(consumer_starts.load(Ordering::SeqCst), 1);

  parent.reconcile(vec![group_decl("group-b", "prov-b", "from-b"), consumer]).unwrap();
  let settle_parent = parent.clone();
  let settle_task = tokio::spawn(async move { settle_parent.settle().await });
  tokio::time::timeout(Duration::from_secs(5), teardown_entered.notified()).await.expect("consumer teardown entered");
  teardown_release.notify_one();
  tokio::time::timeout(Duration::from_secs(5), settle_task).await.expect("settle timeout").unwrap().unwrap();
  assert_eq!(ctx.get_named::<String>("demo:moved").as_deref().map(String::as_str), Some("from-b"));
  assert_eq!(consumer_starts.load(Ordering::SeqCst), 2);
  parent.dispose().await;
}
#[tokio::test]
async fn group_duplicate_provider_against_active_or_restarting_owner_fails_immediately() {
  use cordis_cli::{Group, build_spec_spawner};
  let (root, map) = (cordis_core::RootHandle::new(), ComponentMap::new());
  let ctx = root.context().clone();
  let (restart_entered, restart_release, runs) = (Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(AtomicUsize::new(0)));
  map.register(
    "dup-provider",
    Component::with_config::<ConfigValue, _>(|ctx, _| {
      let _ = ctx.provide_named("demo:dup", Arc::new(1u32))?;
      Ok(EffectOutput::None)
    })
    .with_provide(["demo:dup"]),
  );
  let (re, rr, rc) = (Arc::clone(&restart_entered), Arc::clone(&restart_release), Arc::clone(&runs));
  map.register(
    "restarting-provider",
    Component::with_config_async::<ConfigValue, _>(move |ctx, _| {
      let (re, rr, run) = (Arc::clone(&re), Arc::clone(&rr), rc.fetch_add(1, Ordering::SeqCst));
      Box::pin(async move {
        let _ = ctx.provide_named("demo:restarting", Arc::new(run))?;
        if run == 1 {
          re.notify_one();
          tokio::time::timeout(Duration::from_secs(5), rr.notified()).await.expect("restart release");
        }
        Ok(EffectOutput::None)
      })
    })
    .with_provide(["demo:restarting"]),
  );
  let group = Group::new(ctx.clone(), build_spec_spawner(map));
  let dup_decl = |id: &str| cfg_val!({ "id": ConfigValue::String(id.into()), "name": "dup-provider" });
  group.reconcile(vec![dup_decl("p1")]).unwrap();
  group.settle().await.unwrap();
  group.reconcile(vec![dup_decl("p1"), dup_decl("p2")]).unwrap();
  let active_err = tokio::time::timeout(Duration::from_secs(5), group.settle()).await.expect("active dup must not block").unwrap_err().to_string();
  assert!(active_err.contains("contended demo:dup"), "expected contended provider error, got: {active_err}");

  let restart_decl = |id: &str| cfg_val!({ "id": ConfigValue::String(id.into()), "name": "restarting-provider" });
  group.reconcile(vec![restart_decl("r1")]).unwrap();
  group.settle().await.unwrap();
  let owner = root.service_provider("demo:restarting").expect("restarting provider registered");
  let _ = owner.restart();
  tokio::time::timeout(Duration::from_secs(5), restart_entered.notified()).await.expect("restarting apply entered");
  assert!(!owner.is_disposed());

  group.reconcile(vec![restart_decl("r1"), restart_decl("r2")]).unwrap();
  let r2 = group.child("r2").expect("r2 spawned");
  let restart_err = tokio::time::timeout(Duration::from_secs(5), r2.await_active()).await.expect("restarting dup must not block").unwrap_err().to_string();
  assert!(restart_err.contains("contended demo:restarting"), "expected contended provider error, got: {restart_err}");
  restart_release.notify_one();
  let settle_err = tokio::time::timeout(Duration::from_secs(5), group.settle()).await.expect("settle after release").unwrap_err().to_string();
  assert!(settle_err.contains("contended demo:restarting"), "expected contended provider error, got: {settle_err}");
  group.dispose().await;
}

#[cfg(feature = "template")]
#[tokio::test]
async fn template_dir_confinement_errors_use_plain_language() {
  let dir = TestProject::new("tpl-dir-confine-plain");
  let mut cases: Vec<(&str, String, &str)> = vec![("missing", "no-such-views".into(), "template dir `no-such-views`")];
  #[cfg(unix)]
  let _outside = {
    let outside = TestProject::new("tpl-dir-confine-outside");
    std::os::unix::fs::symlink(outside.path(), dir.path().join("ext_link")).unwrap();
    cases.push(("escape", "ext_link".into(), "escapes base directory"));
    outside
  };
  for (label, sub_val, expected_substr) in cases {
    let cfg_path = dir.write_file(&format!("{label}.yml"), format!("- id: tpl\n  name: \"@cordisjs/template\"\n  config:\n    dir: \"{sub_val}\"\n"));
    let mut cfg = base_worker_config(cfg_path);
    cfg.base_url = Some(ps(dir.path()));
    let log_svc = build_logger(&cfg).unwrap();
    let err = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() })
      .await
      .err()
      .expect("invalid template dir must fail boot")
      .to_string();
    assert!(err.contains(expected_substr), "{label}: expected `{expected_substr}` in error, got: {err}");
    for raw_debug in ["BaseIo", "TargetIo", "Escapes", "Os {"] {
      assert!(!err.contains(raw_debug), "{label}: error must not leak raw debug token `{raw_debug}`: {err}");
    }
  }
}

#[cfg(unix)]
#[tokio::test]
async fn supervisor_async_ipc_bind_and_cleanup_removes_socket_and_dir_across_reload() {
  let dir = TestProject::new("sup-async-ipc-bind-cleanup");
  let sock_record = dir.join("recorded_sockets.txt");
  let mut spec = worker_launch_spec(dir.path(), "shared_reload");
  spec.extra_env.push(("CORDIS_TEST_SOCK_RECORD_FILE".into(), ps(&sock_record)));
  let outcome = tokio::time::timeout(
    Duration::from_secs(10),
    Supervisor::new(WorkerConfig { daemon: DaemonConfig { enabled: true, auto_restart: true, ..DaemonConfig::default() }, ..WorkerConfig::default() }, spec).run(),
  )
  .await
  .expect("supervisor async ipc lifecycle timeout")
  .expect("supervisor async ipc lifecycle succeeded");
  assert_eq!(outcome.exit_code, 0);
  assert_eq!(outcome.restarts, 1);

  let recorded: Vec<String> = rd(&sock_record).lines().map(str::to_owned).collect();
  assert_eq!(recorded.len(), 2, "expected 2 socket bind/accept cycles across reload, got: {recorded:?}");
  assert_eq!(recorded[0], recorded[1], "supervisor should reuse private socket path across reload");
  let sock_path = PathBuf::from(&recorded[0]);
  assert!(!sock_path.exists(), "socket file must be unlinked after supervisor exit: {}", sock_path.display());
  assert!(!sock_path.parent().unwrap().exists(), "private socket dir must be removed after supervisor exit");
}

#[cfg(feature = "server")]
#[test]
fn validate_builtin_server_rejects_nul_byte_static_root() {
  let mut sf = cordis_spec::ConfigObject::new();
  sf.insert("root".to_owned(), cordis_cli::ConfigValue::String("public\0evil".to_owned()));
  let mut top = cordis_spec::ConfigObject::new();
  top.insert("static_files".to_owned(), cordis_cli::ConfigValue::Object(sf));
  let cfg = cordis_cli::ConfigValue::Object(top);
  let err = cordis_cli::validate_builtin_service_config("@cordisjs/server", &cfg).unwrap_err();
  assert!(err.contains("NUL"), "expected NUL-byte rejection error, got: {err}");
}

#[tokio::test]
async fn include_hot_update_preserves_inner_fiber_and_restarts_on_structural_change() {
  let dir = TestProject::new("include-inplace-update");
  let cfg_path = dir.write_file(
    "cordis.yml",
    "- id: stateful\n  name: demo:stateful\n  config:\n    rev: 1\n- id: grp\n  name: \"@cordisjs/group\"\n  config:\n    - id: child1\n      name: demo:stateful\n      config:\n        rev: 10\n",
  );
  let fs = Fs::new();
  let _m = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let ctx = Context::new();
  let starts = Arc::new(AtomicUsize::new(0));
  let updates = Arc::new(AtomicUsize::new(0));
  let last_revs = Arc::new(std::sync::Mutex::new(Vec::<i64>::new()));
  let fiber_ids = Arc::new(std::sync::Mutex::new(Vec::<u64>::new()));
  let (st_c, up_c, rev_c, fid_c) = (Arc::clone(&starts), Arc::clone(&updates), Arc::clone(&last_revs), Arc::clone(&fiber_ids));
  let components = ComponentMap::new();
  components.register(
    "demo:stateful",
    Component::with_config::<ConfigValue, _>(move |c: Context, cfg: Arc<ConfigValue>| {
      st_c.fetch_add(1, Ordering::SeqCst);
      fid_c.lock().unwrap().push(c.fiber().id());
      if let Some(r) = cfg.as_object().and_then(|o| o.iter().find(|(k, _)| k == "rev").map(|(_, v)| v)).and_then(ConfigValue::as_i64) {
        rev_c.lock().unwrap().push(r);
      }
      let up_inner = Arc::clone(&up_c);
      let rev_inner = Arc::clone(&rev_c);
      let _sub = c.fiber().on_update(move |next_any, _| {
        let (up_inner, rev_inner) = (Arc::clone(&up_inner), Arc::clone(&rev_inner));
        Box::pin(async move {
          up_inner.fetch_add(1, Ordering::SeqCst);
          if let Some(r) = next_any.downcast_ref::<ConfigValue>().and_then(ConfigValue::as_object).and_then(|o| o.iter().find(|(k, _)| k == "rev").map(|(_, v)| v)).and_then(ConfigValue::as_i64) {
            rev_inner.lock().unwrap().push(r);
          }
          Ok(())
        })
      });
      Ok(EffectOutput::None)
    }),
  );
  let inc = Include::start(ctx, fs, IncludeConfig { path: url::Url::from_file_path(&cfg_path).unwrap().to_string(), ..IncludeConfig::default() }, components).await.unwrap();
  inc.settle().await.unwrap();
  assert_eq!(starts.load(Ordering::SeqCst), 2, "initial start should mount top-level plugin and nested group child");
  assert_eq!(updates.load(Ordering::SeqCst), 0);
  let initial_fids = fiber_ids.lock().unwrap().clone();
  assert_eq!(initial_fids.len(), 2);

  // 1. Non-structural config update for both top-level plugin and nested group child must run `on_update` in place.
  wr(
    &cfg_path,
    "- id: stateful\n  name: demo:stateful\n  config:\n    rev: 2\n- id: grp\n  name: \"@cordisjs/group\"\n  config:\n    - id: child1\n      name: demo:stateful\n      config:\n        rev: 20\n",
  );
  inc.refresh().await.unwrap();
  inc.settle().await.unwrap();
  assert_eq!(starts.load(Ordering::SeqCst), 2, "non-structural config update must NOT restart inner fibers");
  assert_eq!(updates.load(Ordering::SeqCst), 2, "both plugin and nested group child must receive in-place on_update");
  assert_eq!(*fiber_ids.lock().unwrap(), initial_fids, "inner fiber IDs must remain identical across in-place update");
  let revs = last_revs.lock().unwrap().clone();
  assert!(revs.contains(&2) && revs.contains(&20), "updated config values should be delivered to on_update: {revs:?}");

  // 2. Structural change (`isolate`) must restart the inner fiber.
  wr(
    &cfg_path,
    "- id: stateful\n  name: demo:stateful\n  isolate:\n    foo: true\n  config:\n    rev: 3\n- id: grp\n  name: \"@cordisjs/group\"\n  config:\n    - id: child1\n      name: demo:stateful\n      config:\n        rev: 20\n",
  );
  inc.refresh().await.unwrap();
  inc.settle().await.unwrap();
  assert_eq!(starts.load(Ordering::SeqCst), 3, "structural change (isolate) must restart the plugin inner fiber");
  assert_ne!(fiber_ids.lock().unwrap()[2], initial_fids[0], "restarted inner fiber must have a new fiber ID");

  inc.dispose().await.unwrap();
}

#[cfg(feature = "builder")]
#[tokio::test]
async fn include_initial_persistence_crud_commit_and_builtin_nested_include() {
  let dir = TestProject::new("include-writeback-nested");
  let missing_cfg = dir.join("nested/initial.yml");
  let fs = Fs::new();
  let _m = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let ctx = Context::new();
  let initial_decl = cordis_cli::parse_yaml("- id: alpha\n  name: demo:noop\n  config:\n    level: 1\n").value;
  let initial_items = initial_decl.as_array().unwrap().to_vec();
  let components = ComponentMap::new();
  components.register("demo:noop", Component::new(|_| Ok(EffectOutput::None)));
  let inc =
    Include::start(ctx, fs, IncludeConfig { path: url::Url::from_file_path(&missing_cfg).unwrap().to_string(), initial: Some(initial_items), ..IncludeConfig::default() }, components).await.unwrap();

  // 1. Initial config must be persisted to disk when file was missing.
  assert!(missing_cfg.is_file(), "initial config should be created on disk");
  let on_disk = rd(&missing_cfg);
  assert!(on_disk.contains("alpha") && on_disk.contains("demo:noop"), "persisted initial YAML missing alpha: {on_disk}");

  // 2. Runtime CRUD (`create`, `resolve`, `update`, `remove`) + `commit` write-back.
  let created_id = inc.create(cordis_cli::parse_yaml("id: beta\nname: demo:noop\nconfig:\n  k: v\n").value, None, None).await.unwrap();
  assert_eq!(created_id, "beta");
  assert!(inc.resolve("beta").is_some());
  let beta_disk = rd(&missing_cfg);
  assert!(beta_disk.contains("beta"), "create must commit to disk: {beta_disk}");

  inc.update("beta", cordis_cli::parse_yaml("config:\n  k: v2\n").value, None, None).await.unwrap();
  let updated_disk = rd(&missing_cfg);
  assert!(updated_disk.contains("v2"), "update must commit to disk: {updated_disk}");

  inc.remove("beta").await.unwrap();
  assert!(inc.resolve("beta").is_none());
  let removed_disk = rd(&missing_cfg);
  assert!(!removed_disk.contains("beta") && removed_disk.contains("alpha"), "remove must commit to disk: {removed_disk}");
  inc.dispose().await.unwrap();

  // 3. Declarative nested `@cordisjs/include` inside `NativeRuntime::boot`.
  let child_cfg = dir.write_file("child.yml", "- id: nested-env\n  name: \"@cordisjs/env\"\n  config:\n    values:\n      NESTED_KEY: from-child\n");
  let root_cfg = dir.write_file("root.yml", format!("- id: inc-child\n  name: \"@cordisjs/include\"\n  config:\n    path: \"{}\"\n", child_cfg.file_name().unwrap().to_str().unwrap()));
  let rt = boot_rt(&base_worker_config(root_cfg), &BTreeMap::new()).await;
  assert!(rt.include().children().iter().any(|(id, _)| id == "inc-child"), "root include should mount @cordisjs/include child");
  rt.shutdown().await;
}

#[cfg(feature = "builder")]
#[tokio::test]
async fn runtime_boot_wires_sql_store_onto_wasm_loader() {
  let dir = TestProject::new("runtime-sql-store");
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  let rt = boot_rt(&base_worker_config(cfg_path), &BTreeMap::new()).await;
  let sql_store = rt.wasm_loader().sql_store().expect("NativeRuntime::boot must wire SqlStore onto WasmPluginLoader").clone();
  let conn = sql_store.open("app").await.unwrap();
  let rows = sql_store.query(&conn, "SELECT 1", &[]).await.unwrap();
  assert_eq!(rows.rows, vec![vec![cordis_package_wasm::SqlValue::S64(1)]]);
  sql_store.execute(&conn, "CREATE TABLE items (name TEXT)", &[]).await.unwrap();
  let ins = sql_store.execute(&conn, "INSERT INTO items VALUES ($1)", &[cordis_package_wasm::SqlValue::Text("hello".into())]).await.unwrap();
  assert_eq!(ins.rows_affected, 1);
  let selected = sql_store.query(&conn, "SELECT * FROM items", &[]).await.unwrap();
  assert_eq!(selected.rows, vec![vec![cordis_package_wasm::SqlValue::Text("hello".into())]]);
  let tx = sql_store.begin(&conn).await.unwrap();
  sql_store.tx_execute(&tx, "INSERT INTO items VALUES ($1)", &[cordis_package_wasm::SqlValue::Text("tx-row".into())]).await.unwrap();
  sql_store.commit(&tx).await.unwrap();
  let after_commit = sql_store.query(&conn, "SELECT * FROM items", &[]).await.unwrap();
  assert_eq!(after_commit.rows.len(), 2);
  sql_store.close_connection(&conn).await.unwrap();
  rt.shutdown().await;
}

#[cfg(feature = "builder")]
#[tokio::test]
async fn in_memory_sql_backend_transactional_delete_read_your_own_writes_and_where_filtering() {
  use cordis_package_wasm::SqlValue;
  let dir = TestProject::new("runtime-sql-tx-where");
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  let rt = boot_rt(&base_worker_config(cfg_path), &BTreeMap::new()).await;
  let sql_store = rt.wasm_loader().sql_store().expect("SqlStore wired").clone();
  let conn = sql_store.open("app").await.unwrap();

  sql_store.execute(&conn, "CREATE TABLE users (id INT, name TEXT, note TEXT)", &[]).await.unwrap();
  sql_store.execute(&conn, "INSERT INTO users VALUES ($1, $2, $3)", &[SqlValue::S64(1), SqlValue::Text("alice".into()), SqlValue::Text("admin".into())]).await.unwrap();
  sql_store.execute(&conn, "INSERT INTO users VALUES ($1, $2, $3)", &[SqlValue::S64(2), SqlValue::Text("bob".into()), SqlValue::Null]).await.unwrap();
  sql_store.execute(&conn, "INSERT INTO users VALUES ($1, $2, $3)", &[SqlValue::S64(3), SqlValue::Text("carol".into()), SqlValue::Text("member".into())]).await.unwrap();

  // WHERE filtering on SELECT: parameter, literal, IS NULL, IS NOT NULL, AND.
  let by_name = sql_store.query(&conn, "SELECT * FROM users WHERE name = $1", &[SqlValue::Text("bob".into())]).await.unwrap();
  assert_eq!(by_name.rows.len(), 1);
  assert_eq!(by_name.rows[0][0], SqlValue::S64(2));

  let null_notes = sql_store.query(&conn, "SELECT * FROM users WHERE note IS NULL", &[]).await.unwrap();
  assert_eq!(null_notes.rows.len(), 1);
  assert_eq!(null_notes.rows[0][1], SqlValue::Text("bob".into()));

  let non_null = sql_store.query(&conn, "SELECT * FROM users WHERE note IS NOT NULL", &[]).await.unwrap();
  assert_eq!(non_null.rows.len(), 2);

  let compound = sql_store.query(&conn, "SELECT * FROM users WHERE id = 3 AND name = 'carol'", &[]).await.unwrap();
  assert_eq!(compound.rows.len(), 1);

  // Transaction: read-your-own-writes for INSERT and DELETE + isolation + rollback.
  let tx1 = sql_store.begin(&conn).await.unwrap();
  sql_store.tx_execute(&tx1, "INSERT INTO users VALUES ($1, $2, $3)", &[SqlValue::S64(4), SqlValue::Text("dave".into()), SqlValue::Null]).await.unwrap();
  let del1 = sql_store.tx_execute(&tx1, "DELETE FROM users WHERE name = $1", &[SqlValue::Text("alice".into())]).await.unwrap();
  assert_eq!(del1.rows_affected, 1);

  let in_tx1 = sql_store.tx_query(&tx1, "SELECT * FROM users", &[]).await.unwrap();
  let tx1_names: Vec<&str> = in_tx1
    .rows
    .iter()
    .filter_map(|r| match &r[1] {
      SqlValue::Text(s) => Some(s.as_str()),
      _ => None,
    })
    .collect();
  assert_eq!(tx1_names, vec!["bob", "carol", "dave"]);

  let outside_before = sql_store.query(&conn, "SELECT * FROM users", &[]).await.unwrap();
  assert_eq!(outside_before.rows.len(), 3, "uncommitted tx writes must not leak outside tx");

  sql_store.rollback(&tx1).await.unwrap();
  let after_rb = sql_store.query(&conn, "SELECT * FROM users", &[]).await.unwrap();
  assert_eq!(after_rb.rows.len(), 3, "rolled-back tx must leave committed state unchanged");

  // Transaction: commit must apply both staged INSERT and staged DELETE.
  let tx2 = sql_store.begin(&conn).await.unwrap();
  sql_store.tx_execute(&tx2, "DELETE FROM users WHERE name = $1", &[SqlValue::Text("alice".into())]).await.unwrap();
  sql_store.tx_execute(&tx2, "INSERT INTO users VALUES ($1, $2, $3)", &[SqlValue::S64(5), SqlValue::Text("eve".into()), SqlValue::Text("ops".into())]).await.unwrap();
  sql_store.commit(&tx2).await.unwrap();

  let after_commit = sql_store.query(&conn, "SELECT * FROM users", &[]).await.unwrap();
  let committed_names: Vec<&str> = after_commit
    .rows
    .iter()
    .filter_map(|r| match &r[1] {
      SqlValue::Text(s) => Some(s.as_str()),
      _ => None,
    })
    .collect();
  assert_eq!(committed_names, vec!["bob", "carol", "eve"]);

  // Auto-commit DELETE with WHERE.
  let del_auto = sql_store.execute(&conn, "DELETE FROM users WHERE id = 2", &[]).await.unwrap();
  assert_eq!(del_auto.rows_affected, 1);
  assert_eq!(sql_store.query(&conn, "SELECT * FROM users", &[]).await.unwrap().rows.len(), 2);

  sql_store.close_connection(&conn).await.unwrap();
  rt.shutdown().await;
}

#[tokio::test]
async fn include_crud_concurrency_rollback_and_same_parent_reorder() {
  let dir = TestProject::new("include-crud-concurrency-rollback-reorder");
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  let fs = Fs::new();
  let _mount = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let components = ComponentMap::new();
  components.register("demo:noop", Component::new(|_| Ok(EffectOutput::None)));
  let inc = Include::start(Context::new(), fs.clone(), IncludeConfig { path: url::Url::from_file_path(&cfg_path).unwrap().to_string(), ..IncludeConfig::default() }, components.clone()).await.unwrap();

  // 1. 64 concurrent creates must serialize cleanly with zero lost writes.
  let futs = (0..64).map(|i| {
    let inc = inc.clone();
    async move { inc.create(cordis_cli::parse_yaml(&format!("id: item-{i:02}\nname: demo:noop\n")).value, None, None).await }
  });
  let results = futures_util::future::join_all(futs).await;
  for (i, res) in results.into_iter().enumerate() {
    assert_eq!(res.unwrap(), format!("item-{i:02}"));
  }
  assert_eq!(inc.children().len(), 64);
  let persisted = cordis_cli::parse_yaml(&rd(&cfg_path)).value;
  assert_eq!(persisted.as_array().unwrap().len(), 64, "all 64 concurrent creates must be persisted on disk");
  inc.dispose().await.unwrap();

  // 2. Same-parent reorder (`parent: None, position: Some(pos)`) for root and nested group items.
  let reorder_cfg = dir.write_file(
    "reorder.yml",
    "- id: a\n  name: demo:noop\n- id: b\n  name: demo:noop\n- id: c\n  name: demo:noop\n- id: grp\n  name: \"@cordisjs/group\"\n  config:\n    - id: x\n      name: demo:noop\n    - id: y\n      name: demo:noop\n    - id: z\n      name: demo:noop\n",
  );
  let inc_r =
    Include::start(Context::new(), fs.clone(), IncludeConfig { path: url::Url::from_file_path(&reorder_cfg).unwrap().to_string(), ..IncludeConfig::default() }, components.clone()).await.unwrap();
  inc_r.update("c", cordis_spec::value::ConfigValue::Object(Default::default()), None, Some(0)).await.unwrap();
  inc_r.update("z", cordis_spec::value::ConfigValue::Object(Default::default()), None, Some(0)).await.unwrap();
  let reordered = cordis_cli::parse_yaml(&rd(&reorder_cfg)).value;
  let root_ids: Vec<&str> = reordered.as_array().unwrap().iter().filter_map(|v| v.spec_id()).collect();
  assert_eq!(root_ids, vec!["c", "a", "b", "grp"]);
  let grp_members: Vec<&str> = reordered.as_array().unwrap()[3].get("config").unwrap().as_array().unwrap().iter().filter_map(|v| v.spec_id()).collect();
  assert_eq!(grp_members, vec!["z", "x", "y"], "nested item must reorder within its current group when parent is None");
  inc_r.dispose().await.unwrap();

  // 3. Rollback in-memory and reconciled state when disk flush fails.
  let fail_cfg = dir.write_file("rollback.yml", "- id: keep\n  name: demo:noop\n");
  let inc_f = Include::start(Context::new(), fs, IncludeConfig { path: url::Url::from_file_path(&fail_cfg).unwrap().to_string(), ..IncludeConfig::default() }, components).await.unwrap();
  // Replace the target file with a non-empty directory so atomic rename fails deterministically even as root.
  std::fs::remove_file(&fail_cfg).unwrap();
  std::fs::create_dir_all(fail_cfg.join("blocker")).unwrap();
  let err = inc_f.create(cordis_cli::parse_yaml("id: transient\nname: demo:noop\n").value, None, None).await.unwrap_err();
  assert!(!err.to_string().is_empty());
  assert!(inc_f.resolve("transient").is_none(), "failed create must roll back in-memory state");
  assert!(inc_f.resolve("keep").is_some(), "existing item must remain intact after rollback");
  assert_eq!(inc_f.children().len(), 1, "reconciled children must roll back after flush failure");
  inc_f.dispose().await.unwrap();
}

#[cfg(feature = "builder")]
#[tokio::test]
async fn runtime_boot_wires_otlp_exporter_from_worker_config() {
  let dir = TestProject::new("runtime-otlp-wiring");
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  let mut wcfg = base_worker_config(cfg_path);
  wcfg.otlp_endpoint = Some("http://127.0.0.1:4318".into());
  wcfg.otlp_service_name = Some("cordis-test-svc".into());
  wcfg.otlp_headers = vec![("x-test".into(), "1".into())];
  let rt = boot_rt(&wcfg, &BTreeMap::new()).await;
  assert!(rt.otlp_exporter().is_some(), "NativeRuntime::boot must start OtlpExporterHandle when otlp_endpoint is configured");
  rt.shutdown().await;
}

#[cfg(feature = "builder")]
#[tokio::test]
async fn in_memory_sql_backend_error_safety_atomic_commit_and_insert_parsing() {
  use cordis_package_wasm::SqlValue;
  let dir = TestProject::new("in-memory-sql-hardening");
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  let wcfg = base_worker_config(cfg_path);
  let rt = boot_rt(&wcfg, &BTreeMap::new()).await;
  let sql_store = rt.wasm_loader().sql_store().expect("SqlStore wired").clone();
  let conn = sql_store.open("hardening").await.unwrap();

  sql_store.execute(&conn, "CREATE TABLE items (id INTEGER, title TEXT, note TEXT)", &[]).await.unwrap();

  // 1. Explicit column list (reordered + omitted column defaults to NULL) and quote-aware VALUES with commas & escaped quotes.
  sql_store.execute(&conn, "INSERT INTO items (title, id) VALUES ('hello, ''world''', 1)", &[]).await.unwrap();
  sql_store.execute(&conn, "INSERT INTO items (id, note, title) VALUES ($1, ?, 'pinned')", &[SqlValue::S64(2), SqlValue::Text("a, b".into())]).await.unwrap();

  let rows = sql_store.query(&conn, "SELECT * FROM items", &[]).await.unwrap().rows;
  assert_eq!(rows.len(), 2);
  assert_eq!(rows[0], vec![SqlValue::S64(1), SqlValue::Text("hello, 'world'".into()), SqlValue::Null]);
  assert_eq!(rows[1], vec![SqlValue::S64(2), SqlValue::Text("pinned".into()), SqlValue::Text("a, b".into())]);

  // 2. Reject unknown columns and value-count mismatches on INSERT.
  let err_unknown_col = sql_store.execute(&conn, "INSERT INTO items (id, bogus) VALUES (3, 'x')", &[]).await.unwrap_err();
  assert!(err_unknown_col.to_string().contains("bogus"), "expected unknown column error: {err_unknown_col}");
  let err_count = sql_store.execute(&conn, "INSERT INTO items (id, title) VALUES (3)", &[]).await.unwrap_err();
  assert!(err_count.to_string().contains("match") || err_count.to_string().contains("column") || err_count.to_string().contains("value"), "expected count mismatch error: {err_count}");

  // 3. Failed DELETE with unknown WHERE column must NOT wipe live rows.
  let err_del = sql_store.execute(&conn, "DELETE FROM items WHERE nonexistent = 1", &[]).await.unwrap_err();
  assert!(err_del.to_string().contains("nonexistent"), "expected unknown column error: {err_del}");
  assert_eq!(sql_store.query(&conn, "SELECT * FROM items", &[]).await.unwrap().rows.len(), 2, "failed DELETE must leave live table rows intact");

  // 4. Atomic commit: if a second staged op fails at commit time (e.g. concurrent CREATE TABLE with incompatible schema), first op must NOT partially apply.
  let tx = sql_store.begin(&conn).await.unwrap();
  sql_store.tx_execute(&tx, "INSERT INTO items (id, title) VALUES (99, 'atomic-test')", &[]).await.unwrap();
  sql_store.tx_execute(&tx, "INSERT INTO other (k) VALUES (1)", &[]).await.unwrap();
  // Create `other` with an incompatible schema outside the transaction so the second staged op fails during commit.
  sql_store.execute(&conn, "CREATE TABLE other (different_col INTEGER)", &[]).await.unwrap();
  let commit_err = sql_store.commit(&tx).await.unwrap_err();
  assert!(commit_err.to_string().contains("unknown column `k`"), "expected unknown column error on commit: {commit_err}");
  // `items` must still have only the original 2 rows (row 99 must NOT have been committed).
  assert_eq!(sql_store.query(&conn, "SELECT * FROM items", &[]).await.unwrap().rows.len(), 2, "failed commit must not partially mutate earlier tables");

  sql_store.close_connection(&conn).await.unwrap();
  rt.shutdown().await;
}

#[test]
fn build_logger_json_format_is_feature_aware_and_fallible() {
  let dir = TestProject::new("logger-json-feature");
  let log_path = dir.join("should-not-exist.log");

  let cfg_console = WorkerConfig { log_format: Some(OutputFormat::Json), ..Default::default() };
  let cfg_with_file = WorkerConfig { log_format: Some(OutputFormat::Json), log_file: Some(ps(&log_path)), ..Default::default() };

  #[cfg(not(feature = "json"))]
  {
    assert!(build_logger(&cfg_console).is_err(), "build_logger with Json format must return Err without `json` feature");
    assert!(build_logger(&cfg_with_file).is_err(), "build_logger with Json format + log_file must return Err without `json` feature");
    assert!(!log_path.exists(), "console exporter validation failure must not create log file on disk");
  }
  #[cfg(feature = "json")]
  {
    assert!(build_logger(&cfg_console).is_ok(), "build_logger with Json format must succeed with `json` feature");
    assert!(build_logger(&cfg_with_file).is_ok(), "build_logger with Json format + log_file must succeed with `json` feature");
  }
}
