#[cfg(feature = "builder")]
mod runtime_and_dev {
  use crate::common;

  use std::collections::{BTreeMap, HashMap};
  use std::path::PathBuf;
  use std::sync::Arc;
  use std::time::Duration;

  use cordis_cli::EnvLoadOptions;
  #[cfg(feature = "hmr")]
  use cordis_cli::builder::hmr::{HMR_CLIENT_ROUTE, WasmHmr};
  use cordis_cli::builder::run_dev_with_shutdown;
  use cordis_cli::cli::DevOptions;
  use cordis_cli::runtime::config::BuildRunOptions;
  use cordis_cli::runtime::worker::{NativeRuntime, build_logger};
  #[cfg(feature = "hmr")]
  use cordis_integrity::MlDsa65Keypair;
  use cordis_logger::{LogValue, OutputFormat};
  #[cfg(feature = "hmr")]
  use cordis_package_wasm::{WasmPluginManifest, WasmTrustPolicy, encode_wasm_envelope, sign_wasm_artifact};
  #[cfg(feature = "hmr")]
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::sync::Notify;

  use common::{TempDir, base_worker_config, build_static_plugin_wasm, subscribe_service_notify, wait_notified};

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
    let hmr = rt
      .ctx()
      .get_named::<WasmHmr>("std:hmr")
      .or_else(|| rt.include().children().into_iter().find_map(|(_, f)| f.ctx().get_named::<WasmHmr>("std:hmr")))
      .expect("@cordisjs/hmr should register std:hmr");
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
      .watch_with(dir_url, cordis_fs::WatchOptions { debounce_ms: Some(100), filter: Some(cordis_fs::WatchFilter::Predicate(Arc::new(|rel: &str, _| rel.replace('\\', "/").ends_with("cordis.yml")))) })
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
    let code =
      tokio::time::timeout(Duration::from_secs(5), fail_handle).await.expect("deferred dev shutdown timed out").unwrap().expect("run_dev should return Ok(1) on shutdown before build succeeds");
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
      .watch_with(dir_url, cordis_fs::WatchOptions { debounce_ms: Some(10), filter: Some(cordis_fs::WatchFilter::Predicate(Arc::new(|rel: &str, _| rel.replace('\\', "/").ends_with("builds.log")))) })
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

    let wasm_v1 = build_static_plugin_wasm(b"v1", &[]);
    let wasm_v2 = build_static_plugin_wasm(b"v2", &[]);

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
    let js_resp = common::send_raw_http_request(port, &format!("GET {HMR_CLIENT_ROUTE} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")).await;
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
    let reload_resp = common::send_raw_http_request(
      port,
      &format!("POST /hmr/reload HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {cookie_val}\r\nContent-Type: application/x-postcard\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
    )
    .await;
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
    common::wasm_helpers::build_guest_component_wasm(
      common::wasm_helpers::HostImports { call: false, provide: false, emit: false, log: true },
      1,
      4096,
      r#"    (func (export "apply") (param $ptr i32) (param $len i32) (result i32)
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
      (func (export "dispose"))"#,
    )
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
      .watch_with(
        dir_url,
        cordis_fs::WatchOptions { debounce_ms: Some(10), filter: Some(cordis_fs::WatchFilter::Predicate(Arc::new(move |rel: &str, _| rel.replace('\\', "/").ends_with(&file_name)))) },
      )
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
}

#[cfg(unix)]
mod supervisor_heartbeat_signal {
  use std::os::unix::fs::PermissionsExt;
  use std::path::{Path, PathBuf};
  use std::time::Duration;

  use cordis_cli::WorkerConfig;
  use cordis_cli::run_supervised_worker;
  use cordis_cli::runtime::config::{DaemonConfig, EXIT_CODE_FATAL, EXIT_CODE_RELOAD, SignalKind};
  use cordis_cli::runtime::worker::supervisor::bind_unix_listener;
  use cordis_cli::runtime::worker::supervisor::ipc::async_io::{read_frame, write_frame};
  use cordis_cli::runtime::worker::supervisor::ipc::{ConfigBootstrap, DEFAULT_MAX_FRAME_SIZE, ExitPayload, HeartbeatPayload, IpcMessage, SharedState, StartPayload, encode_frame};
  use cordis_cli::{Supervisor, WorkerLaunchSpec};
  use tokio::io::AsyncWriteExt;
  use tokio::net::UnixStream;

  use crate::common::TempDir;

  /// Build a `WorkerLaunchSpec` that invokes `supervisor_worker_helper` in this test binary
  /// via a POSIX wrapper script that translates `--worker-ipc <sock>` into an env var so
  /// libtest's CLI parser does not reject `--worker-ipc`.
  fn worker_launch_spec(dir: &Path, mode: &str) -> WorkerLaunchSpec {
    let exe = std::env::current_exe().expect("current_exe");
    let wrapper = dir.join(format!("worker-wrapper-{mode}.sh"));
    let script = format!(
      "#!/bin/sh\nif [ \"$1\" = \"--worker-ipc\" ]; then\n  export CORDIS_TEST_WORKER_IPC=\"$2\"\nfi\nexec '{}' --exact runtime_and_supervisor_tests::supervisor_heartbeat_signal::supervisor_worker_helper --ignored --nocapture\n",
      exe.display()
    );
    std::fs::write(&wrapper, script).expect("write wrapper script");
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).expect("chmod wrapper script");

    WorkerLaunchSpec { program: wrapper, pre_args: Vec::new(), extra_env: vec![("CORDIS_TEST_WORKER_MODE".into(), mode.into())] }
  }

  #[tokio::test]
  #[ignore]
  async fn supervisor_worker_helper() {
    let sock_path = match std::env::var("CORDIS_TEST_WORKER_IPC") {
      Ok(p) if !p.is_empty() => PathBuf::from(p),
      _ => return,
    };
    let mode = std::env::var("CORDIS_TEST_WORKER_MODE").unwrap_or_default();

    let mut stream = UnixStream::connect(&sock_path).await.expect("connect to supervisor socket");
    let bootstrap = match read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE).await.expect("read ConfigBootstrap") {
      Some(IpcMessage::ConfigBootstrap(b)) => b,
      other => panic!("expected ConfigBootstrap, got {other:?}"),
    };

    write_frame(&mut stream, &IpcMessage::Start(StartPayload { daemon: bootstrap.config.daemon.clone() }), DEFAULT_MAX_FRAME_SIZE).await.expect("send Start");

    match mode.as_str() {
      "heartbeat_keepalive" => {
        // Heartbeat timeout is 320ms; periodic ticker sends 5 heartbeats 80ms apart (400ms > 320ms).
        let mut tick = tokio::time::interval(Duration::from_millis(80));
        tick.tick().await;
        for i in 1..=5u64 {
          tick.tick().await;
          write_frame(&mut stream, &IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: i * 80 }), DEFAULT_MAX_FRAME_SIZE).await.expect("send Heartbeat");
        }
        write_frame(&mut stream, &IpcMessage::Exit(ExitPayload { signal: None, reason: Some("keepalive complete".into()) }), DEFAULT_MAX_FRAME_SIZE).await.expect("send Exit");
      }
      "heartbeat_stall" => {
        // Never send a heartbeat; stall indefinitely until supervisor sends SIGKILL.
        std::future::pending::<()>().await;
      }
      "self_sigterm" => {
        // Unix stream FIFO guarantees Supervisor reads Start before EOF on exit.
        let pid = std::process::id().to_string();
        let _ = std::process::Command::new("kill").args(["-TERM", &pid]).status();
        std::future::pending::<()>().await;
      }
      "self_sigabrt" => {
        let pid = std::process::id().to_string();
        let _ = std::process::Command::new("kill").args(["-ABRT", &pid]).status();
        std::future::pending::<()>().await;
      }
      "exit_stall" => {
        write_frame(&mut stream, &IpcMessage::Exit(ExitPayload { signal: None, reason: Some("stalling during shutdown".into()) }), DEFAULT_MAX_FRAME_SIZE).await.expect("send Exit");
        // Refuse to exit after announcing graceful shutdown until supervisor enforces exit_timeout_ms.
        std::future::pending::<()>().await;
      }
      "ipc_truncated_crash" => {
        // Write a truncated 2-byte header, close stream, and exit with a distinct non-zero exit code.
        stream.write_all(&[0x00, 0x01]).await.expect("write truncated hdr");
        stream.flush().await.expect("flush truncated hdr");
        drop(stream);
        std::process::exit(42);
      }
      "ipc_oversized_frame" => {
        // Write an oversized frame length header (u32::MAX) and exit with code 1.
        stream.write_all(&u32::MAX.to_be_bytes()).await.expect("write oversized hdr");
        stream.flush().await.expect("flush oversized hdr");
        drop(stream);
        std::process::exit(1);
      }
      "ipc_corrupt_stall" => {
        // Write an invalid postcard payload (length 3, invalid enum discriminant 0xff) and stall forever.
        stream.write_all(&3u32.to_be_bytes()).await.expect("write corrupt hdr");
        stream.write_all(&[0xff, 0xff, 0xff]).await.expect("write corrupt body");
        stream.flush().await.expect("flush corrupt frame");
        std::future::pending::<()>().await;
      }
      "shared_reload" => {
        if bootstrap.shared.entries.get("generation").map(Vec::as_slice) == Some(b"1".as_slice()) {
          assert!(bootstrap.shared.start_time_ms > 0, "shared start_time_ms must be preserved");
          write_frame(&mut stream, &IpcMessage::Exit(ExitPayload { signal: None, reason: Some("shared state verified".into()) }), DEFAULT_MAX_FRAME_SIZE).await.expect("send Exit");
        } else {
          let mut next = bootstrap.shared.clone();
          next.entries.insert("generation".into(), b"1".to_vec());
          write_frame(&mut stream, &IpcMessage::Shared(next), DEFAULT_MAX_FRAME_SIZE).await.expect("send Shared");
          drop(stream);
          std::process::exit(EXIT_CODE_RELOAD);
        }
      }
      "fatal_exit" => {
        drop(stream);
        std::process::exit(EXIT_CODE_FATAL);
      }
      "crash_once_for_backoff" => {
        if let Ok(marker) = std::env::var("CORDIS_TEST_BACKOFF_PID_FILE") {
          std::fs::write(marker, std::process::id().to_string()).expect("write worker pid");
        }
        drop(stream);
        std::process::exit(1);
      }
      other => panic!("unknown CORDIS_TEST_WORKER_MODE: {other:?}"),
    }
  }

  #[tokio::test]
  async fn supervisor_heartbeat_keepalive_prevents_timeout_and_allows_clean_exit() {
    let dir = TempDir::new("keepalive");
    let config = WorkerConfig {
      daemon: DaemonConfig { enabled: true, auto_restart: true, heartbeat_timeout_ms: Some(320), restart_delay_ms: 10, max_restarts: 2, ..DaemonConfig::default() },
      ..WorkerConfig::default()
    };

    let outcome = tokio::time::timeout(Duration::from_secs(10), Supervisor::new(config, worker_launch_spec(dir.path(), "heartbeat_keepalive")).run())
      .await
      .expect("supervisor timed out")
      .expect("supervisor run failed");

    assert_eq!(outcome.exit_code, 0, "outcome: {outcome:?}");
    assert_eq!(outcome.restarts, 0, "outcome: {outcome:?}");
    assert!(outcome.stop_reason.contains("graceful shutdown") || outcome.stop_reason.contains("cleanly"), "unexpected stop_reason: {}", outcome.stop_reason);
  }

  #[tokio::test]
  async fn supervisor_heartbeat_timeout_restarts_and_hits_max_restarts_preserving_crash_history() {
    let dir = TempDir::new("timeout-restart");
    let config = WorkerConfig {
      daemon: DaemonConfig {
        enabled: true,
        auto_restart: true,
        heartbeat_timeout_ms: Some(120),
        restart_delay_ms: 10,
        max_restart_delay_ms: 20,
        max_restarts: 2,
        crash_window_ms: 60_000,
        stability_threshold_ms: 60_000,
        ..DaemonConfig::default()
      },
      ..WorkerConfig::default()
    };

    let outcome = tokio::time::timeout(Duration::from_secs(15), Supervisor::new(config, worker_launch_spec(dir.path(), "heartbeat_stall")).run())
      .await
      .expect("supervisor timed out")
      .expect("supervisor run failed");

    assert_eq!(outcome.restarts, 2, "outcome: {outcome:?}");
    assert_ne!(outcome.exit_code, 0, "outcome: {outcome:?}");
    assert!(
      outcome.stop_reason.contains("crashed 3 times") && outcome.stop_reason.contains("limit: 2"),
      "expected crash-limit stop reason proving crash history was preserved across Start, got: {}",
      outcome.stop_reason
    );
  }

  #[tokio::test]
  async fn supervisor_heartbeat_timeout_with_auto_restart_disabled_stops_on_sigkill() {
    let dir = TempDir::new("timeout-no-restart");
    let config = WorkerConfig { daemon: DaemonConfig { enabled: true, auto_restart: false, heartbeat_timeout_ms: Some(120), max_restarts: 5, ..DaemonConfig::default() }, ..WorkerConfig::default() };

    let outcome = tokio::time::timeout(Duration::from_secs(10), Supervisor::new(config, worker_launch_spec(dir.path(), "heartbeat_stall")).run())
      .await
      .expect("supervisor timed out")
      .expect("supervisor run failed");

    assert_eq!(outcome.restarts, 0, "outcome: {outcome:?}");
    assert_eq!(outcome.exit_code, 137, "expected 128+9, got: {outcome:?}");
    assert!(outcome.stop_reason.contains("SIGKILL"), "expected SIGKILL stop reason, got: {}", outcome.stop_reason);
  }

  #[tokio::test]
  async fn supervisor_external_sigterm_stops_cleanly_without_restarting() {
    let dir = TempDir::new("sigterm");
    let config = WorkerConfig { daemon: DaemonConfig { enabled: true, auto_restart: true, heartbeat_timeout_ms: None, max_restarts: 5, ..DaemonConfig::default() }, ..WorkerConfig::default() };

    let outcome =
      tokio::time::timeout(Duration::from_secs(10), Supervisor::new(config, worker_launch_spec(dir.path(), "self_sigterm")).run()).await.expect("supervisor timed out").expect("supervisor run failed");

    assert_eq!(outcome.restarts, 0, "outcome: {outcome:?}");
    assert_eq!(outcome.exit_code, 143, "expected 128+15, got: {outcome:?}");
    assert!(outcome.stop_reason.contains("SIGTERM"), "expected SIGTERM stop reason, got: {}", outcome.stop_reason);
  }

  #[tokio::test]
  async fn supervisor_exit_timeout_force_kills_unresponsive_worker_without_heartbeat_timeout() {
    let dir = TempDir::new("exit-timeout");
    let config = WorkerConfig {
      daemon: DaemonConfig { enabled: true, auto_restart: true, heartbeat_timeout_ms: None, exit_timeout_ms: 150, max_restarts: 5, ..DaemonConfig::default() },
      ..WorkerConfig::default()
    };

    let outcome = tokio::time::timeout(Duration::from_secs(5), Supervisor::new(config, worker_launch_spec(dir.path(), "exit_stall")).run())
      .await
      .expect("supervisor must force-kill unresponsive child after exit_timeout_ms")
      .expect("supervisor run failed");

    assert_eq!(outcome.restarts, 0, "outcome: {outcome:?}");
    assert_eq!(outcome.exit_code, 137, "expected SIGKILL (128+9), got: {outcome:?}");
    assert!(outcome.stop_reason.contains("graceful shutdown"), "unexpected stop_reason: {}", outcome.stop_reason);
  }

  #[tokio::test]
  async fn supervised_worker_emits_heartbeats_for_explicit_and_derived_intervals_and_none_when_disabled() {
    async fn run_case(tag: &str, heartbeat_interval_ms: Option<u64>, heartbeat_timeout_ms: Option<u64>, expect_heartbeats: usize) {
      let dir = TempDir::new(tag);
      std::fs::write(dir.path().join("cordis.yml"), "[]\n").expect("write cordis.yml");
      let sock_path = dir.path().join("worker.sock");
      let listener = bind_unix_listener(&sock_path).expect("bind socket");

      let base_url = dir.path().to_string_lossy().into_owned();
      let config = WorkerConfig {
        base_url: Some(base_url),
        path: "cordis.yml".into(),
        daemon: DaemonConfig { enabled: true, auto_restart: false, heartbeat_interval_ms, heartbeat_timeout_ms, ..DaemonConfig::default() },
        ..WorkerConfig::default()
      };

      let sock_for_worker = sock_path.clone();
      let worker_task = tokio::spawn(async move { run_supervised_worker(&sock_for_worker).await });

      let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.expect("accept timeout").expect("accept failed");

      write_frame(&mut stream, &IpcMessage::ConfigBootstrap(ConfigBootstrap { config, shared: SharedState { start_time_ms: 1, entries: Default::default() } }), DEFAULT_MAX_FRAME_SIZE)
        .await
        .expect("send bootstrap");

      let start = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.expect("start timeout").expect("read start");
      assert!(matches!(start, Some(IpcMessage::Start(_))), "expected Start frame, got: {start:?}");

      if expect_heartbeats > 0 {
        let timeout = Duration::from_millis(heartbeat_timeout_ms.unwrap_or(240));
        let mut seen = 0usize;
        while seen < expect_heartbeats {
          let frame =
            tokio::time::timeout(timeout, read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.expect("worker must emit heartbeat before heartbeat_timeout_ms expires").expect("read heartbeat");
          match frame {
            Some(IpcMessage::Heartbeat(hb)) => {
              assert!(hb.timestamp_ms > 0, "heartbeat timestamp must be set");
              seen += 1;
            }
            other => panic!("expected Heartbeat frame, got: {other:?}"),
          }
        }
      } else {
        let maybe = tokio::time::timeout(Duration::from_millis(120), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await;
        assert!(maybe.is_err(), "expected no heartbeat frames when interval and timeout are unset/0, got: {maybe:?}");
      }

      write_frame(&mut stream, &IpcMessage::Exit(ExitPayload { signal: None, reason: Some("test complete".into()) }), DEFAULT_MAX_FRAME_SIZE).await.expect("send exit");

      let code = tokio::time::timeout(Duration::from_secs(5), worker_task).await.expect("worker shutdown timeout").expect("worker join").expect("worker ok");
      assert_eq!(code, 0);
    }

    // 1. Derived interval (timeout / 3) keeps worker alive past heartbeat_timeout_ms (4 ticks > 1 timeout window).
    run_case("worker-hb-derived", None, Some(180), 4).await;
    // 2. Explicit heartbeat_interval_ms emits periodic heartbeats.
    run_case("worker-hb-explicit", Some(40), Some(240), 3).await;
    // 3. Both unset / zero disables the heartbeat timer.
    run_case("worker-hb-disabled", Some(0), Some(0), 0).await;
  }

  #[tokio::test]
  async fn supervised_worker_preserves_split_ipc_frames_across_heartbeat_ticks() {
    let dir = TempDir::new("split-frame");
    std::fs::write(dir.path().join("cordis.yml"), "[]\n").expect("write cordis.yml");
    let sock_path = dir.path().join("worker.sock");
    let listener = bind_unix_listener(&sock_path).expect("bind socket");

    let config = WorkerConfig {
      base_url: Some(dir.path().to_string_lossy().into_owned()),
      path: "cordis.yml".into(),
      daemon: DaemonConfig { enabled: true, auto_restart: false, heartbeat_interval_ms: Some(30), heartbeat_timeout_ms: Some(300), ..DaemonConfig::default() },
      ..WorkerConfig::default()
    };

    let sock_for_worker = sock_path.clone();
    let worker_task = tokio::spawn(async move { run_supervised_worker(&sock_for_worker).await });

    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.expect("accept timeout").expect("accept failed");
    write_frame(&mut stream, &IpcMessage::ConfigBootstrap(ConfigBootstrap { config, shared: SharedState { start_time_ms: 1, entries: Default::default() } }), DEFAULT_MAX_FRAME_SIZE)
      .await
      .expect("send bootstrap");

    let start = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.expect("start timeout").expect("read start");
    assert!(matches!(start, Some(IpcMessage::Start(_))));

    let exit_bytes = encode_frame(&IpcMessage::Exit(ExitPayload { signal: Some(SignalKind::SigTerm), reason: Some("split-frame-test".into()) }), DEFAULT_MAX_FRAME_SIZE).expect("encode exit");
    assert!(exit_bytes.len() > 6, "exit frame should be large enough to split header and payload");

    // Chunk 1: first 2 bytes of the 4-byte length header.
    stream.write_all(&exit_bytes[..2]).await.expect("write hdr part 1");
    stream.flush().await.expect("flush hdr part 1");
    let hb1 = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.expect("hb1 timeout").expect("read hb1");
    assert!(matches!(hb1, Some(IpcMessage::Heartbeat(_))), "expected Heartbeat while header is split, got: {hb1:?}");

    // Chunk 2: remaining 2 bytes of header + first 2 bytes of payload.
    stream.write_all(&exit_bytes[2..6]).await.expect("write hdr part 2 + payload part 1");
    stream.flush().await.expect("flush part 2");
    let hb2 = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.expect("hb2 timeout").expect("read hb2");
    assert!(matches!(hb2, Some(IpcMessage::Heartbeat(_))), "expected Heartbeat while payload is split, got: {hb2:?}");

    // Chunk 3: remainder of payload.
    stream.write_all(&exit_bytes[6..]).await.expect("write payload rest");
    stream.flush().await.expect("flush payload rest");

    let code = tokio::time::timeout(Duration::from_secs(5), worker_task).await.expect("worker exit timeout").expect("worker join").expect("worker ok");
    assert_eq!(code, 0, "worker must decode split Exit frame cleanly across heartbeat ticks");
  }

  #[tokio::test]
  async fn supervisor_fatal_sigabrt_stops_immediately_with_zero_restarts() {
    let dir = TempDir::new("sigabrt");
    let config = WorkerConfig { daemon: DaemonConfig { enabled: true, auto_restart: true, heartbeat_timeout_ms: None, max_restarts: 5, ..DaemonConfig::default() }, ..WorkerConfig::default() };

    let outcome =
      tokio::time::timeout(Duration::from_secs(10), Supervisor::new(config, worker_launch_spec(dir.path(), "self_sigabrt")).run()).await.expect("supervisor timed out").expect("supervisor run failed");

    assert_eq!(outcome.restarts, 0, "fatal SIGABRT must not restart, outcome: {outcome:?}");
    assert_eq!(outcome.exit_code, 134, "expected 128+6 (SIGABRT), got: {outcome:?}");
    assert!(outcome.stop_reason.contains("SIGABRT"), "expected SIGABRT stop reason, got: {}", outcome.stop_reason);
  }

  #[cfg(feature = "builder")]
  #[tokio::test]
  async fn supervised_worker_sends_exit_ipc_on_sigterm_and_supervisor_cleans_sock_dir_on_sigterm() {
    let dir = TempDir::new("sigterm-e2e");
    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(&cfg_path, "[]\n").expect("write cordis.yml");

    // 1. Spawn real `cordis --worker-ipc <sock>` and send SIGTERM directly to the worker.
    let sock_path = dir.path().join("direct-worker.sock");
    let listener = bind_unix_listener(&sock_path).expect("bind socket");
    let mut worker_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_cordis")).args(["--worker-ipc", sock_path.to_str().unwrap()]).spawn().expect("spawn cordis worker");

    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.expect("accept worker").expect("accept ok");
    let config = WorkerConfig {
      base_url: Some(dir.path().to_string_lossy().into_owned()),
      path: "cordis.yml".into(),
      daemon: DaemonConfig { enabled: true, auto_restart: false, ..DaemonConfig::default() },
      ..WorkerConfig::default()
    };
    write_frame(&mut stream, &IpcMessage::ConfigBootstrap(ConfigBootstrap { config, shared: SharedState { start_time_ms: 1, entries: Default::default() } }), DEFAULT_MAX_FRAME_SIZE)
      .await
      .expect("send bootstrap");
    let start = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.expect("read start").expect("start ok");
    assert!(matches!(start, Some(IpcMessage::Start(_))));

    let wpid = worker_child.id().expect("worker pid").to_string();
    let status = std::process::Command::new("kill").args(["-TERM", &wpid]).status().expect("send SIGTERM to worker");
    assert!(status.success());

    let exit_frame = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.expect("read worker exit").expect("exit ok");
    assert!(
      matches!(exit_frame, Some(IpcMessage::Exit(ExitPayload { signal: Some(SignalKind::SigTerm), .. }))),
      "supervised worker must send IpcMessage::Exit(SigTerm) on SIGTERM, got: {exit_frame:?}"
    );
    let wstatus = tokio::time::timeout(Duration::from_secs(5), worker_child.wait()).await.expect("worker exit wait").expect("wait ok");
    assert!(wstatus.success(), "worker should exit 0 cleanly on SIGTERM, got: {wstatus:?}");

    // 2. Spawn supervised `cordis run` in a private TMPDIR, send SIGTERM, verify clean exit & sock_dir cleanup.
    let tmp_dir = dir.path().join("tmp");
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let mut sup_child =
      tokio::process::Command::new(env!("CARGO_BIN_EXE_cordis")).env("TMPDIR", &tmp_dir).args(["run", "--no-env", cfg_path.to_str().unwrap()]).spawn().expect("spawn supervised cordis run");

    // Wait until the supervisor child process creates its cordis-ipc-* directory in tmp_dir.
    let created = tokio::time::timeout(Duration::from_secs(5), async {
      let mut tick = tokio::time::interval(Duration::from_millis(10));
      tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
      loop {
        tick.tick().await;
        if std::fs::read_dir(&tmp_dir).is_ok_and(|rd| rd.filter_map(Result::ok).any(|e| e.file_name().to_string_lossy().starts_with("cordis-ipc-"))) {
          return true;
        }
      }
    })
    .await
    .unwrap_or(false);
    assert!(created, "supervisor must create cordis-ipc-* socket dir in TMPDIR");

    let spid = sup_child.id().expect("supervisor pid").to_string();
    let kstatus = std::process::Command::new("kill").args(["-TERM", &spid]).status().expect("send SIGTERM to supervisor");
    assert!(kstatus.success());

    let sup_status = tokio::time::timeout(Duration::from_secs(5), sup_child.wait()).await.expect("supervisor must exit on SIGTERM").expect("wait supervisor");
    assert!(sup_status.code().is_some(), "supervisor should exit cleanly instead of dying to unhandled SIGTERM: {sup_status:?}");

    let leftovers: Vec<_> = std::fs::read_dir(&tmp_dir).unwrap().filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().starts_with("cordis-ipc-")).collect();
    assert!(leftovers.is_empty(), "supervisor RAII guard must remove sock_dir on SIGTERM, leftovers: {leftovers:?}");
  }

  #[tokio::test]
  async fn supervisor_reaps_and_preserves_exit_code_on_mid_frame_disconnect() {
    let dir = TempDir::new("ipc-truncated");
    let config = WorkerConfig { daemon: DaemonConfig { enabled: true, auto_restart: false, max_restarts: 3, ..DaemonConfig::default() }, ..WorkerConfig::default() };

    let outcome = tokio::time::timeout(Duration::from_secs(10), Supervisor::new(config, worker_launch_spec(dir.path(), "ipc_truncated_crash")).run())
      .await
      .expect("supervisor timed out")
      .expect("supervisor must handle TruncatedFrame without returning Err");

    assert_eq!(outcome.restarts, 0, "outcome: {outcome:?}");
    assert_eq!(outcome.exit_code, 42, "must preserve worker real exit code 42, got: {outcome:?}");
  }

  #[tokio::test]
  async fn supervisor_reaps_and_applies_restart_policy_on_oversized_ipc_frame() {
    let dir = TempDir::new("ipc-oversized");
    let config = WorkerConfig {
      daemon: DaemonConfig {
        enabled: true,
        auto_restart: true,
        restart_delay_ms: 10,
        max_restart_delay_ms: 20,
        max_restarts: 2,
        crash_window_ms: 60_000,
        stability_threshold_ms: 60_000,
        ..DaemonConfig::default()
      },
      ..WorkerConfig::default()
    };

    let outcome = tokio::time::timeout(Duration::from_secs(15), Supervisor::new(config, worker_launch_spec(dir.path(), "ipc_oversized_frame")).run())
      .await
      .expect("supervisor timed out")
      .expect("supervisor must handle FrameTooLarge without returning Err");

    assert_eq!(outcome.restarts, 2, "must apply restart policy up to max_restarts, outcome: {outcome:?}");
    assert_ne!(outcome.exit_code, 0, "outcome: {outcome:?}");
    assert!(outcome.stop_reason.contains("crashed 3 times") && outcome.stop_reason.contains("limit: 2"), "unexpected stop_reason: {}", outcome.stop_reason);
  }

  #[tokio::test]
  async fn supervisor_kills_reaps_and_restarts_stalled_worker_after_corrupt_ipc_frame() {
    let dir = TempDir::new("ipc-corrupt-stall");
    let config = WorkerConfig {
      daemon: DaemonConfig {
        enabled: true,
        auto_restart: true,
        restart_delay_ms: 10,
        max_restart_delay_ms: 20,
        max_restarts: 1,
        crash_window_ms: 60_000,
        stability_threshold_ms: 60_000,
        ..DaemonConfig::default()
      },
      ..WorkerConfig::default()
    };

    let outcome = tokio::time::timeout(Duration::from_secs(15), Supervisor::new(config, worker_launch_spec(dir.path(), "ipc_corrupt_stall")).run())
      .await
      .expect("supervisor must bound-wait, kill, and reap stalled worker")
      .expect("supervisor must handle Decode error without returning Err");

    assert_eq!(outcome.restarts, 1, "must restart stalled worker once before hitting max_restarts=1, outcome: {outcome:?}");
    assert_eq!(outcome.exit_code, 137, "expected SIGKILL exit code 137 after forced kill, outcome: {outcome:?}");
    assert!(outcome.stop_reason.contains("crashed 2 times") && outcome.stop_reason.contains("limit: 1"), "unexpected stop_reason: {}", outcome.stop_reason);
  }

  #[tokio::test]
  async fn supervised_worker_shuts_down_runtime_cleanly_on_ipc_error() {
    let dir = TempDir::new("worker-ipc-err");
    let cfg_path = dir.path().join("cordis.yml");
    let ledger_path = dir.path().join("integrity.ledger");
    std::fs::write(&cfg_path, "[]\n").expect("write cordis.yml");
    let sock_path = dir.path().join("worker.sock");
    let listener = bind_unix_listener(&sock_path).expect("bind socket");

    let config = WorkerConfig {
      base_url: Some(dir.path().to_string_lossy().into_owned()),
      path: "cordis.yml".into(),
      ledger_out: Some(ledger_path.to_string_lossy().into_owned()),
      daemon: DaemonConfig { enabled: true, auto_restart: false, ..DaemonConfig::default() },
      ..WorkerConfig::default()
    };

    let sock_for_worker = sock_path.clone();
    let worker_task = tokio::spawn(async move { run_supervised_worker(&sock_for_worker).await });

    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.expect("accept timeout").expect("accept failed");
    write_frame(&mut stream, &IpcMessage::ConfigBootstrap(ConfigBootstrap { config, shared: SharedState { start_time_ms: 1, entries: Default::default() } }), DEFAULT_MAX_FRAME_SIZE)
      .await
      .expect("send bootstrap");

    let start = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.expect("start timeout").expect("read start");
    assert!(matches!(start, Some(IpcMessage::Start(_))));

    // Send an oversized frame length header to trigger FrameTooLarge inside run_supervised_worker.
    stream.write_all(&u32::MAX.to_be_bytes()).await.expect("write oversized hdr");
    stream.flush().await.expect("flush oversized hdr");

    let code = tokio::time::timeout(Duration::from_secs(5), worker_task)
      .await
      .expect("worker must exit promptly on IPC error")
      .expect("worker join")
      .expect("worker must return Ok(1) after clean shutdown instead of Err(IpcError)");
    assert_eq!(code, 1, "worker must return non-zero exit code 1 on IPC error");
    assert!(ledger_path.is_file(), "rt.shutdown(None) must flush the integrity ledger to {} before exiting", ledger_path.display());
  }

  #[tokio::test]
  async fn supervisor_persists_shared_state_across_reload_restarts_and_stops_on_fatal() {
    let dir = TempDir::new("shared-reload-fatal");

    // 1. IpcMessage::Shared persists across EXIT_CODE_RELOAD restart.
    let reload_cfg = WorkerConfig { daemon: DaemonConfig { enabled: true, auto_restart: false, max_restarts: 0, ..DaemonConfig::default() }, ..WorkerConfig::default() };
    let reload_outcome = tokio::time::timeout(Duration::from_secs(10), Supervisor::new(reload_cfg, worker_launch_spec(dir.path(), "shared_reload")).run())
      .await
      .expect("shared_reload supervisor timed out")
      .expect("shared_reload supervisor failed");
    assert_eq!(reload_outcome.exit_code, 0, "outcome: {reload_outcome:?}");
    assert_eq!(reload_outcome.restarts, 1, "expected 1 reload restart: {reload_outcome:?}");

    // 2. EXIT_CODE_FATAL stops immediately with 0 restarts even when auto_restart=true.
    let fatal_cfg = WorkerConfig { daemon: DaemonConfig { enabled: true, auto_restart: true, max_restarts: 5, restart_delay_ms: 10, ..DaemonConfig::default() }, ..WorkerConfig::default() };
    let fatal_outcome = tokio::time::timeout(Duration::from_secs(10), Supervisor::new(fatal_cfg, worker_launch_spec(dir.path(), "fatal_exit")).run())
      .await
      .expect("fatal_exit supervisor timed out")
      .expect("fatal_exit supervisor failed");
    assert_eq!(fatal_outcome.restarts, 0, "EXIT_CODE_FATAL must not restart: {fatal_outcome:?}");
    assert_eq!(fatal_outcome.exit_code, EXIT_CODE_FATAL, "outcome: {fatal_outcome:?}");
    assert!(fatal_outcome.stop_reason.contains("fatal"), "unexpected stop_reason: {}", fatal_outcome.stop_reason);
  }

  #[tokio::test]
  #[ignore]
  async fn supervisor_signal_driver_helper() {
    let Ok(phase) = std::env::var("CORDIS_TEST_SIGNAL_PHASE") else {
      return;
    };
    let work_dir = PathBuf::from(std::env::var("CORDIS_TEST_SIGNAL_DIR").expect("CORDIS_TEST_SIGNAL_DIR"));
    let outcome_file = PathBuf::from(std::env::var("CORDIS_TEST_OUTCOME_FILE").expect("CORDIS_TEST_OUTCOME_FILE"));

    let (config, spec) = match phase.as_str() {
      "startup" => {
        let marker = work_dir.join("startup.ready");
        let wrapper = work_dir.join("startup-block.sh");
        std::fs::write(&wrapper, format!("#!/bin/sh\ntouch '{}'\nexec sleep 30\n", marker.display())).expect("write startup blocker");
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).expect("chmod startup blocker");
        (
          WorkerConfig { daemon: DaemonConfig { enabled: true, auto_restart: true, max_restarts: 3, ..DaemonConfig::default() }, ..WorkerConfig::default() },
          WorkerLaunchSpec { program: wrapper, pre_args: Vec::new(), extra_env: Vec::new() },
        )
      }
      "backoff" => {
        let pid_file = work_dir.join("worker.pid");
        let mut spec = worker_launch_spec(&work_dir, "crash_once_for_backoff");
        spec.extra_env.push(("CORDIS_TEST_BACKOFF_PID_FILE".into(), pid_file.to_string_lossy().into_owned()));
        (
          WorkerConfig {
            daemon: DaemonConfig { enabled: true, auto_restart: true, max_restarts: 3, restart_delay_ms: 5_000, max_restart_delay_ms: 5_000, ..DaemonConfig::default() },
            ..WorkerConfig::default()
          },
          spec,
        )
      }
      other => panic!("unknown CORDIS_TEST_SIGNAL_PHASE: {other:?}"),
    };

    let outcome = Supervisor::new(config, spec).run().await.expect("supervisor driver run");
    std::fs::write(&outcome_file, format!("{}|{}|{}", outcome.exit_code, outcome.restarts, outcome.stop_reason)).expect("write outcome");
  }

  #[tokio::test]
  async fn supervisor_handles_sigterm_sigint_sighup_during_startup_and_restart_backoff() {
    let exe = std::env::current_exe().expect("current_exe");

    for (sig_flag, sig_kind) in [("-TERM", SignalKind::SigTerm), ("-INT", SignalKind::SigInt), ("-HUP", SignalKind::SigHup)] {
      for phase in ["startup", "backoff"] {
        let dir = TempDir::new(&format!("sup-sig-{phase}-{}", sig_kind.as_str()));
        let outcome_file = dir.path().join("outcome.txt");

        let mut child = tokio::process::Command::new(&exe)
          .args(["--exact", "runtime_and_supervisor_tests::supervisor_heartbeat_signal::supervisor_signal_driver_helper", "--ignored", "--nocapture"])
          .env("CORDIS_TEST_SIGNAL_PHASE", phase)
          .env("CORDIS_TEST_SIGNAL_DIR", dir.path())
          .env("CORDIS_TEST_OUTCOME_FILE", &outcome_file)
          .stderr(std::process::Stdio::piped())
          .spawn()
          .expect("spawn supervisor signal driver");

        // Wait deterministically for the supervisor to reach the target phase.
        let ready = if phase == "startup" {
          tokio::time::timeout(Duration::from_secs(5), async {
            let mut tick = tokio::time::interval(Duration::from_millis(10));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
              tick.tick().await;
              if dir.path().join("startup.ready").is_file() {
                return true;
              }
            }
          })
          .await
          .unwrap_or(false)
        } else {
          let stderr = child.stderr.take().expect("piped stderr for backoff phase");
          tokio::time::timeout(Duration::from_secs(5), async move {
            use tokio::io::{AsyncBufReadExt, BufReader};
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
              if line.contains("restarting worker in ") {
                return true;
              }
            }
            false
          })
          .await
          .unwrap_or(false)
        };
        assert!(ready, "timed out waiting for supervisor {phase} phase ({sig_kind})");

        let spid = child.id().expect("driver pid").to_string();
        let kstatus = std::process::Command::new("kill").args([sig_flag, &spid]).status().expect("send signal");
        assert!(kstatus.success(), "kill {sig_flag} failed");

        let status = tokio::time::timeout(Duration::from_secs(5), child.wait()).await.expect("driver exit timeout").expect("driver wait");
        assert!(status.success(), "supervisor driver should exit 0 after recording outcome ({phase}/{sig_kind}): {status:?}");

        let recorded = std::fs::read_to_string(&outcome_file).expect("read recorded outcome");
        let parts: Vec<&str> = recorded.splitn(3, '|').collect();
        assert_eq!(parts.len(), 3, "malformed outcome: {recorded}");
        assert_eq!(parts[0].parse::<i32>().unwrap(), sig_kind.exit_code(), "{phase}/{sig_kind} exit_code mismatch: {recorded}");
        let expected_restarts = if phase == "startup" { 0 } else { 1 };
        assert_eq!(parts[1].parse::<usize>().unwrap(), expected_restarts, "{phase}/{sig_kind} restarts mismatch: {recorded}");
        let expected_phrase = if phase == "startup" { "during startup" } else { "during restart backoff" };
        assert!(parts[2].contains(expected_phrase) && parts[2].contains(sig_kind.as_str()), "unexpected stop_reason for {phase}/{sig_kind}: {}", parts[2]);
      }
    }
  }
}

mod consolidation {
  //! Regression and parity tests for the `cordis-cli` module consolidation.

  use std::collections::{BTreeMap, HashMap};
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::time::Duration;

  use cordis_cli::EnvLoadOptions;
  use cordis_cli::cli::env::loader::load_cli_env_for_config_with_process_env;
  use cordis_cli::runtime::config::validate_log_rotate_spec;
  use cordis_cli::runtime::diagnostics::export_config_json_schema;
  use cordis_cli::runtime::include::{ComponentMap, Include, IncludeConfig, lookup_config_key, resolve_config_sync};
  use cordis_cli::runtime::worker::debouncer::{WatchBatch, WatchDebouncer, run_debounced_channel_loop};
  use cordis_core::{Component, Context, EffectOutput};
  use cordis_fs::{Fs, LocalFs};
  use cordis_spec::ConfigValue;
  use tokio::sync::mpsc;

  use crate::common::TempDir;

  #[test]
  fn validate_log_rotate_spec_delegates_to_rotation_policy() {
    for (raw, expected) in [
      ("none", "none"),
      ("  NONE ", "none"),
      ("daily", "daily"),
      ("DAILY", "daily"),
      ("size:1", "size:1b"),
      ("size:10b", "size:10b"),
      ("size:10kb", "size:10kb"),
      ("SIZE:50 MB", "size:50mb"),
      ("size:2gb", "size:2gb"),
      ("daily-or-size:100mb", "daily-or-size:100mb"),
    ] {
      let parsed = validate_log_rotate_spec(raw).unwrap_or_else(|e| panic!("expected valid spec `{raw}`: {e}"));
      assert_eq!(parsed, expected);
      assert_eq!(parsed, raw.parse::<cordis_logger::RotationPolicy>().unwrap().to_string());
    }
    for invalid in ["", "hourly", "weekly", "size:", "size:0", "size:0mb", "daily-or-size:0", "size:abc", "size:10k", "size:10x", "size:18446744073709551615kb", "daily-or-size:20000000000gb"] {
      assert!(validate_log_rotate_spec(invalid).is_err(), "expected invalid spec `{invalid}`");
      assert!(invalid.parse::<cordis_logger::RotationPolicy>().is_err(), "RotationPolicy must also reject `{invalid}`");
    }
  }

  #[test]
  fn export_config_json_schema_preserves_all_service_schemas() {
    let root: serde_json::Value = serde_json::from_str(&export_config_json_schema(None).expect("root schema")).expect("valid json");
    assert_eq!(root["title"], "cordis.yml");
    assert_eq!(root["$schema"], "https://json-schema.org/draft/2020-12/schema");
    assert!(root["properties"]["plugins"]["items"]["properties"]["inject"]["anyOf"].is_array());
    assert!(root["properties"]["builds"]["items"]["properties"]["toolchain"]["enum"].is_array());

    for (arg, title, key) in [
      ("server", "@cordisjs/server", "port"),
      ("@cordisjs/server", "@cordisjs/server", "max_header_bytes"),
      ("http", "@cordisjs/http", "block_private_ips"),
      ("@cordisjs/http", "@cordisjs/http", "max_sse_event_bytes"),
      ("env", "@cordisjs/env", "env_prefix"),
      ("template", "@cordisjs/template", "max_fuel"),
    ] {
      let val: serde_json::Value = serde_json::from_str(&export_config_json_schema(Some(arg)).expect("service schema")).expect("valid json");
      assert_eq!(val["title"], title);
      assert!(val["properties"][key].is_object(), "missing property `{key}` in `{title}`");
    }

    assert!(export_config_json_schema(Some("unknown-service")).is_err());
  }

  #[test]
  fn canonical_module_paths_remain_accessible() {
    assert!(!cordis_cli::runtime::diagnostics::integrity::DEFAULT_WIT_VERSION.is_empty());
    assert!(std::any::type_name::<cordis_cli::runtime::worker::supervisor::ipc::IpcMessage>().ends_with("IpcMessage"));
    const { assert!(cordis_cli::cli::env::parser::MAX_EXPANSION_DEPTH > 0) };
    assert!(std::any::type_name::<cordis_cli::CliEnvResult>().ends_with("CliEnvResult"));
    assert!(std::any::type_name::<cordis_cli::runtime::worker::debouncer::WatchDebouncer<String>>().contains("WatchDebouncer"));

    let map = ComponentMap::new();
    let logger_svc = cordis_logger::LoggerService::new();
    cordis_cli::runtime::worker::builtin_registry::register_builtin_components_with_wasm_loader(
      &map,
      Fs::new(),
      logger_svc.logger("test"),
      None,
      None,
      cordis_cli::wasm_bridges::ServerRouteRegistry::new(),
      false,
      None,
      None,
      #[cfg(feature = "template")]
      None,
      #[cfg(feature = "http")]
      None,
    );
    assert!(map.get("@cordisjs/env").is_some(), "register_builtin_components_with_wasm_loader must register @cordisjs/env");
  }

  #[tokio::test]
  async fn run_debounced_channel_loop_coalesces_batches_and_handles_overflow() {
    let (tx, rx) = mpsc::channel::<u32>(8);
    let overflow = Arc::new(AtomicBool::new(false));
    let batches = Arc::new(std::sync::Mutex::new(Vec::<(Vec<u32>, bool)>::new()));
    let batches_cb = Arc::clone(&batches);
    let count = Arc::new(AtomicUsize::new(0));
    let count_cb = Arc::clone(&count);
    let batch_notify = Arc::new(tokio::sync::Notify::new());
    let batch_notify_cb = Arc::clone(&batch_notify);

    let debouncer = WatchDebouncer::with_limits(Duration::from_millis(25), Duration::from_millis(200), 64);
    let ov = Arc::clone(&overflow);
    let handle = tokio::spawn(async move {
      run_debounced_channel_loop(rx, ov, debouncer, |mut batch: WatchBatch<u32>| {
        let batches_cb = Arc::clone(&batches_cb);
        let count_cb = Arc::clone(&count_cb);
        let batch_notify_cb = Arc::clone(&batch_notify_cb);
        async move {
          batch.items.sort_unstable();
          batches_cb.lock().expect("lock").push((batch.items, batch.overflowed));
          count_cb.fetch_add(1, Ordering::SeqCst);
          batch_notify_cb.notify_one();
          true
        }
      })
      .await;
    });

    tx.send(1).await.unwrap();
    tx.send(2).await.unwrap();
    tx.send(1).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), batch_notify.notified()).await.expect("first batch timed out");

    overflow.store(true, Ordering::SeqCst);
    tx.send(9).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), batch_notify.notified()).await.expect("second batch timed out");
    drop(tx);
    handle.await.unwrap();

    let recorded = batches.lock().expect("lock").clone();
    assert_eq!(count.load(Ordering::SeqCst), recorded.len());
    assert_eq!(recorded.len(), 2, "expected 2 batches, got {recorded:?}");
    assert_eq!(recorded[0], (vec![1, 2], false));
    assert_eq!(recorded[1], (vec![9], true));
  }

  #[tokio::test]
  async fn sync_resolver_and_async_include_reach_parity_on_overlays_env_and_overrides() {
    let dir = TempDir::new("parity");
    let base_path = dir.join("cordis.yml");
    let local_path = dir.join("cordis.local.yml");
    let prod_path = dir.join("cordis.production.yml");

    std::fs::write(&base_path, "- id: srv\n  name: test:svc\n  config:\n    host: \"${HOST:-127.0.0.1}\"\n    port: 3000\n    nested:\n      a: 1\n      b: 2\n").unwrap();
    std::fs::write(&local_path, "- id: srv\n  name: test:svc\n  config:\n    nested:\n      b: 20\n").unwrap();
    std::fs::write(&prod_path, "- id: srv\n  name: test:svc\n  config:\n    port: 8080\n").unwrap();

    let mut env_bt = BTreeMap::new();
    env_bt.insert("HOST".to_owned(), "0.0.0.0".to_owned());
    env_bt.insert("APP__SRV__NESTED__A".to_owned(), "99".to_owned());
    let env_hm: HashMap<String, String> = env_bt.iter().map(|(k, v)| (k.clone(), v.clone())).collect();

    let env_opts = EnvLoadOptions { mode: Some("production".to_owned()), ..Default::default() };
    let cli_env = load_cli_env_for_config_with_process_env(&base_path.to_string_lossy(), &env_opts, &env_bt).expect("load env");
    let overrides = vec![("srv.port".to_owned(), "9090".to_owned())];

    let sync_res = resolve_config_sync(&base_path, &cli_env, Some("APP"), &overrides).expect("sync resolve");

    let components = ComponentMap::new();
    components.register("test:svc", Component::new(|_| Ok(EffectOutput::None)));
    let fs = Fs::new();
    let _mount = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
    let ctx = Context::new();
    let inc = Include::start(
      ctx,
      fs,
      IncludeConfig {
        path: format!("file://{}", base_path.display()),
        mode: Some("production".to_owned()),
        env: Some(Arc::new(env_hm)),
        env_prefix: Some("APP".to_owned()),
        cli_overrides: overrides,
        ..Default::default()
      },
      components,
    )
    .await
    .expect("async include start");
    let async_val = ConfigValue::Array(inc.effective_tree());
    inc.dispose().await.unwrap();

    assert_eq!(sync_res.value, async_val);
    assert_eq!(lookup_config_key(&sync_res.value, "srv.host").and_then(ConfigValue::as_str), Some("0.0.0.0"));
    assert_eq!(lookup_config_key(&sync_res.value, "srv.port"), Some(&ConfigValue::Int(9090)));
    assert_eq!(lookup_config_key(&sync_res.value, "srv.nested.a"), Some(&ConfigValue::Int(99)));
    assert_eq!(lookup_config_key(&sync_res.value, "srv.nested.b"), Some(&ConfigValue::Int(20)));
  }

  #[cfg(feature = "hmr")]
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn hmr_cookie_auth_enforces_4096_byte_and_64_pair_dos_bounds() {
    use cordis_cli::builder::hmr::{HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_SESSION_COOKIE_NAME, HmrHttpControl, WasmHmr};
    use cordis_package_wasm::{WasmPluginLoader, WasmResourceProfile};

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).unwrap();
    let hmr = WasmHmr::with_defaults(ctx, loader);
    let token = "secret-token-value".to_owned();
    let ctrl = HmrHttpControl::with_token(hmr, token.clone());
    let client = crate::common::HmrTestClient::new(&ctrl);

    // Mint read-only events cookie via GET /hmr/client.js; it must differ from auth_token.
    let resp_js = client.send("GET", HMR_CLIENT_ROUTE, &[("host", "127.0.0.1:3000")], &[]).await;
    assert_eq!(resp_js.status, 200);
    let cookie_token = resp_js.headers.get("set-cookie").unwrap().split(';').next().unwrap().trim().strip_prefix(&format!("{HMR_SESSION_COOKIE_NAME}=")).unwrap().to_owned();
    assert_ne!(cookie_token, token);

    // Sending reload auth_token as session cookie must be rejected -> 401 Unauthorized
    let bearer_cookie = format!("{HMR_SESSION_COOKIE_NAME}={token}");
    assert_eq!(client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &bearer_cookie)], &[]).await.status, 401);

    // Valid minted events cookie within bounds -> 200 OK
    let valid_cookie = format!("{HMR_SESSION_COOKIE_NAME}={cookie_token}");
    let resp_ok = client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &valid_cookie)], &[]).await;
    assert_eq!(resp_ok.status, 200);

    // Oversized cookie header (> 4096 bytes) -> 401 Unauthorized
    let pad = "a".repeat(4096);
    let big_cookie = format!("pad={pad}; {HMR_SESSION_COOKIE_NAME}={cookie_token}");
    let resp_big = client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &big_cookie)], &[]).await;
    assert_eq!(resp_big.status, 401);

    // Too many cookie pairs (> 64 pairs, auth cookie at position 65) -> 401 Unauthorized
    let mut pairs: Vec<String> = (0..64).map(|i| format!("k{i}=v{i}")).collect();
    pairs.push(format!("{HMR_SESSION_COOKIE_NAME}={cookie_token}"));
    let many_cookie = pairs.join("; ");
    let resp_many = client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &many_cookie)], &[]).await;
    assert_eq!(resp_many.status, 401);
  }

  #[cfg(feature = "hmr")]
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn hmr_reload_enforces_path_count_and_path_length_caps() {
    use cordis_cli::builder::hmr::{HMR_RELOAD_ROUTE, HmrHttpControl, HmrReloadRequest, MAX_HMR_RELOAD_PATH_LEN, MAX_HMR_RELOAD_PATHS, WasmHmr};
    use cordis_package_wasm::{WasmPluginLoader, WasmResourceProfile};

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).unwrap();
    let hmr = WasmHmr::with_defaults(ctx, loader);
    let token = "reload-cap-test-token".to_owned();
    let auth = format!("Bearer {token}");
    let ctrl = HmrHttpControl::with_token(hmr, token);
    let client = crate::common::HmrTestClient::new(&ctrl);

    let too_many_paths: Vec<String> = (0..=MAX_HMR_RELOAD_PATHS).map(|i| format!("p{i}.wasm")).collect();
    let body_many = postcard::to_allocvec(&HmrReloadRequest { paths: too_many_paths }).expect("encode postcard");
    let resp_many = client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &auth), ("content-type", "application/x-postcard")], &body_many).await;
    assert_eq!(resp_many.status, 400, "expected 400 for > MAX_HMR_RELOAD_PATHS, got {}", resp_many.status);

    let long_path = "a".repeat(MAX_HMR_RELOAD_PATH_LEN + 1);
    let body_long = postcard::to_allocvec(&HmrReloadRequest { paths: vec![long_path] }).expect("encode postcard");
    let resp_long = client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &auth), ("content-type", "application/x-postcard")], &body_long).await;
    assert_eq!(resp_long.status, 400, "expected 400 for path > MAX_HMR_RELOAD_PATH_LEN, got {}", resp_long.status);
  }

  #[cfg(feature = "hmr")]
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn hmr_server_handle_serves_client_js_and_events_over_loopback() {
    use cordis_cli::builder::hmr::{HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_SESSION_COOKIE_NAME, HmrHttpControl, HmrServerHandle, WasmHmr};
    use cordis_package_wasm::{WasmPluginLoader, WasmResourceProfile};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).unwrap();
    let hmr = WasmHmr::with_defaults(ctx, loader);
    let ctrl = HmrHttpControl::with_token(hmr, "loopback-hmr-token".to_owned());
    let handle = HmrServerHandle::start(0, ctrl).await.expect("start HmrServerHandle on ephemeral port");
    let port = handle.addr().port();
    assert_ne!(port, 0);

    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.expect("connect loopback");
    let req = format!("GET {HMR_CLIENT_ROUTE} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "unexpected client.js status: {resp}");
    let cookie_line = resp.lines().find(|l| l.to_ascii_lowercase().starts_with("set-cookie:")).expect("missing Set-Cookie header");
    let cookie_pair = cookie_line.split_once(':').unwrap().1.trim().split(';').next().unwrap().trim().to_owned();
    assert!(cookie_pair.starts_with(&format!("{HMR_SESSION_COOKIE_NAME}=")), "unexpected cookie: {cookie_pair}");

    let mut sse = TcpStream::connect(("127.0.0.1", port)).await.expect("connect loopback for SSE");
    let sse_req = format!("GET {HMR_EVENTS_ROUTE} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\n\r\n");
    sse.write_all(sse_req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(2), sse.read(&mut buf)).await.expect("SSE header timeout").expect("SSE read");
    let head = String::from_utf8_lossy(&buf[..n]);
    assert!(head.starts_with("HTTP/1.1 200"), "unexpected SSE status: {head}");
    assert!(head.to_ascii_lowercase().contains("text/event-stream"), "missing SSE content-type: {head}");
    drop(sse);

    handle.shutdown().await;
  }

  #[cfg(feature = "runtime")]
  #[test]
  fn resolve_worker_wasm_capabilities_registers_signed_sidecar_under_both_decl_key_and_sidecar_name() {
    use cordis_cli::runtime::decl_support::decl::resolve_worker_wasm_capabilities;
    use cordis_integrity::MlDsa65Keypair;
    use cordis_package_wasm::{WasmPluginManifest, sign_wasm_artifact};

    let kp = MlDsa65Keypair::generate().expect("generate keypair");
    let mut sidecar = WasmPluginManifest::new("sidecar-canonical-name");
    sidecar.allowed_events.insert("safe:event".into());
    sidecar.signature = Some(sign_wasm_artifact(kp.secret_key(), b"\0asm\x01\0\0\0", Some(sidecar.name.clone()), Some(&sidecar)).expect("sign sidecar"));

    let policy = resolve_worker_wasm_capabilities(&["cli-injected-svc".to_owned()], &[], &[], &HashMap::new(), &[(Some("decl-alias".to_owned()), sidecar)]).expect("resolve capabilities");
    let ceilings = policy.per_plugin_ceilings().expect("per-plugin ceilings");

    for key in ["decl-alias", "sidecar-canonical-name"] {
      let caps = ceilings.get(key).unwrap_or_else(|| panic!("missing ceiling for `{key}`"));
      assert!(caps.allowed_events().contains("safe:event"), "ceiling for `{key}` must include signed event");
      assert!(!caps.allowed_inject().contains("cli-injected-svc"), "signed sidecar `{key}` must not absorb CLI --wasm-inject");
    }
  }

  #[cfg(unix)]
  #[tokio::test]
  async fn run_command_bounded_kills_hung_child_on_timeout_and_caps_output() {
    use cordis_cli::builder::run_command_bounded;

    let mut sleep_cmd = tokio::process::Command::new("sh");
    sleep_cmd.args(["-c", "sleep 30"]);
    let started = std::time::Instant::now();
    let err = run_command_bounded(&mut sleep_cmd, "sh", Duration::from_millis(120), 4096).await.expect_err("expected timeout");
    assert!(started.elapsed() < Duration::from_secs(3), "timeout took too long: {:?}", started.elapsed());
    assert!(err.to_string().contains("timed out"), "unexpected error: {err}");

    let mut loud_cmd = tokio::process::Command::new("sh");
    loud_cmd.args(["-c", "head -c 2048 /dev/zero | tr '\\0' 'x'"]);
    let (status, out, _err) = run_command_bounded(&mut loud_cmd, "sh", Duration::from_secs(5), 256).await.expect("bounded output");
    assert!(status.success());
    assert!(out.len() <= 256, "stdout exceeded cap: {} bytes", out.len());
    assert!(!out.is_empty());
  }

  #[cfg(unix)]
  #[tokio::test]
  async fn supervisor_startup_timeout_kills_stalled_worker_before_start_frame() {
    use std::os::unix::fs::PermissionsExt;

    use cordis_cli::runtime::config::DaemonConfig;
    use cordis_cli::{Supervisor, WorkerConfig, WorkerLaunchSpec};

    let dir = TempDir::new("sup-startup-timeout");
    let script = dir.join("hang-worker.sh");
    std::fs::write(&script, "#!/bin/sh\nsleep 30\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let spec = WorkerLaunchSpec { program: script, pre_args: Vec::new(), extra_env: Vec::new() };
    let cfg = WorkerConfig { daemon: DaemonConfig { auto_restart: false, exit_timeout_ms: 150, ..DaemonConfig::default() }, ..WorkerConfig::default() };
    let supervisor = Supervisor::new(cfg, spec).with_startup_timeout(Duration::from_millis(150)).with_ipc_write_timeout(Duration::from_millis(200));

    let started = std::time::Instant::now();
    let result = supervisor.run().await.expect("supervisor run");
    assert!(started.elapsed() < Duration::from_secs(4), "supervisor startup timeout did not bound hang: {:?}", started.elapsed());
    assert_ne!(result.exit_code, 0, "stalled worker must not exit 0");
  }

  #[cfg(feature = "builder")]
  mod bounded_io_and_lookup {
    use std::collections::BTreeMap;
    use std::fs::File;
    use std::path::Path;

    use cordis_cli::builder::validate_rust_plugin_source;
    use cordis_cli::cli::env::io::{
      MAX_CONFIG_FILE_BYTES, MAX_KEY_FILE_BYTES, MAX_LEDGER_FILE_BYTES, MAX_MANIFEST_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_WASM_FILE_BYTES, read_bounded_string_async,
    };
    use cordis_cli::cli::env::loader::load_cli_env_for_config_with_process_env;
    use cordis_cli::cli::{KeygenOptions, SignLedgerOptions, SignWasmOptions, VerifyLedgerOptions, VerifyWasmOptions, find_command};
    use cordis_cli::runtime::config::load_wasm_manifest_file;
    use cordis_cli::runtime::diagnostics::integrity::{load_secret_key, load_secret_key_async};
    use cordis_cli::runtime::diagnostics::{CheckStatus, build_dependency_graph_from_value, run_check_with_env, run_doctor_with_env};
    use cordis_cli::runtime::include::{lookup_config_key, lookup_config_key_with_paths, resolve_config_sync};
    use cordis_cli::runtime::worker::{NativeRuntime, build_logger};
    use cordis_cli::{CliAction, parse_args};
    use cordis_cli::{EnvLoadOptions, WorkerConfig};
    use cordis_cli::{run_keygen, run_sign_ledger, run_sign_wasm, run_verify_ledger, run_verify_wasm};
    use cordis_integrity::IntegrityLedger;
    use cordis_package_wasm::WasmPluginManifest;
    use cordis_spec::ConfigValue;

    use crate::common::TempDir;

    const VALID_COMPONENT_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];

    fn create_sparse_file(path: &Path, len: u64) {
      let f = File::create(path).expect("create sparse file");
      f.set_len(len).expect("set_len sparse file");
    }

    #[cfg(unix)]
    fn create_fifo(path: &Path) {
      let status = std::process::Command::new("mkfifo").arg(path).status().expect("run mkfifo");
      assert!(status.success(), "mkfifo failed for {}", path.display());
    }

    #[cfg(unix)]
    fn chmod_600(path: &Path) {
      use std::os::unix::fs::PermissionsExt;
      std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
    }

    #[test]
    fn diagnostics_rejects_oversized_and_non_regular_files() {
      let dir = TempDir::new("diag");
      let env_opts = EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() };
      let penv = BTreeMap::new();

      // 1. Directory as config file
      let cfg_dir = dir.path().join("cfg_dir.yml");
      std::fs::create_dir(&cfg_dir).unwrap();
      let rep_dir = run_check_with_env(&cfg_dir, &[], &env_opts, &penv);
      assert!(!rep_dir.is_ok(), "directory config must fail check");
      assert!(rep_dir.diagnostics.iter().any(|d| d.message.contains("not a regular file")), "got: {:?}", rep_dir.diagnostics);

      // 2. Oversized config file
      let big_cfg = dir.path().join("big.yml");
      create_sparse_file(&big_cfg, (MAX_CONFIG_FILE_BYTES + 1) as u64);
      let rep_big = run_check_with_env(&big_cfg, &[], &env_opts, &penv);
      assert!(!rep_big.is_ok(), "oversized config must fail check");
      assert!(rep_big.diagnostics.iter().any(|d| d.message.contains("exceeds maximum allowed size")), "got: {:?}", rep_big.diagnostics);

      // 3. Doctor rejects oversized WASM and directory WASM
      let ok_cfg = dir.path().join("cordis.yml");
      std::fs::write(&ok_cfg, "[]\n").unwrap();
      let big_wasm = dir.path().join("big.wasm");
      create_sparse_file(&big_wasm, (MAX_WASM_FILE_BYTES + 1) as u64);
      let wasm_dir = dir.path().join("dir.wasm");
      std::fs::create_dir(&wasm_dir).unwrap();

      let doc = run_doctor_with_env(&ok_cfg, &env_opts, &penv, &[big_wasm.to_string_lossy().into_owned(), wasm_dir.to_string_lossy().into_owned()], &[], true, dir.path());
      assert!(doc.has_failures(), "doctor must fail on oversized and directory wasm");
      assert!(doc.checks.iter().any(|c| c.status == CheckStatus::Fail && c.message.contains("exceeds maximum allowed size")), "got: {:?}", doc.checks);
      assert!(doc.checks.iter().any(|c| c.status == CheckStatus::Fail && c.message.contains("not a regular file")), "got: {:?}", doc.checks);

      // 4. Doctor rejects oversized signature sidecar
      let sk = dir.path().join("k.sk");
      let pk = dir.path().join("k.pk");
      run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), force: true }).unwrap();
      let valid_wasm = dir.path().join("ok.wasm");
      std::fs::write(&valid_wasm, VALID_COMPONENT_WASM).unwrap();
      let sidecar = cordis_package_wasm::wasm_signature_sidecar_path(&valid_wasm);
      create_sparse_file(&sidecar, (MAX_SIGNATURE_FILE_BYTES + 1) as u64);

      let doc_sig = run_doctor_with_env(&ok_cfg, &env_opts, &penv, &[valid_wasm.to_string_lossy().into_owned()], &[pk.to_string_lossy().into_owned()], false, dir.path());
      assert!(doc_sig.has_failures());
      assert!(doc_sig.checks.iter().any(|c| c.status == CheckStatus::Fail && c.message.contains("exceeds maximum allowed size")), "got: {:?}", doc_sig.checks);
    }

    #[tokio::test]
    async fn integrity_rejects_oversized_and_non_regular_files() {
      let dir = TempDir::new("integ");

      // 1. Secret key: directory and oversized (sync + async)
      let sk_dir = dir.path().join("sk_dir");
      std::fs::create_dir(&sk_dir).unwrap();
      assert!(load_secret_key(&sk_dir).unwrap_err().contains("not a regular file"));
      assert!(load_secret_key_async(&sk_dir).await.unwrap_err().contains("not a regular file"));

      let big_sk = dir.path().join("big.sk");
      create_sparse_file(&big_sk, (MAX_KEY_FILE_BYTES + 1) as u64);
      #[cfg(unix)]
      chmod_600(&big_sk);
      assert!(load_secret_key(&big_sk).unwrap_err().contains("exceeds maximum allowed size"));
      assert!(load_secret_key_async(&big_sk).await.unwrap_err().contains("exceeds maximum allowed size"));

      // 2. Valid keypair for sign/verify checks
      let sk = dir.path().join("dev.sk");
      let pk = dir.path().join("dev.pk");
      run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), force: true }).unwrap();

      // 3. Sign/verify WASM: oversized WASM, directory WASM, oversized signature sidecar
      let big_wasm = dir.path().join("big.wasm");
      create_sparse_file(&big_wasm, (MAX_WASM_FILE_BYTES + 1) as u64);
      let err_sign_wasm =
        run_sign_wasm(&SignWasmOptions { wasm_path: big_wasm.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None, plugin_name: Some("p".into()) }).unwrap_err();
      assert!(err_sign_wasm.contains("exceeds maximum allowed size"), "got: {err_sign_wasm}");

      let ok_wasm = dir.path().join("ok.wasm");
      std::fs::write(&ok_wasm, VALID_COMPONENT_WASM).unwrap();
      let big_sig = dir.path().join("big.sig");
      create_sparse_file(&big_sig, (MAX_SIGNATURE_FILE_BYTES + 1) as u64);
      let err_verify_sig = run_verify_wasm(&VerifyWasmOptions {
        wasm_path: ok_wasm.to_string_lossy().into(),
        sig_path: Some(big_sig.to_string_lossy().into()),
        trust_keys: vec![pk.to_string_lossy().into()],
        plugin_name: None,
      })
      .unwrap_err();
      assert!(err_verify_sig.contains("exceeds maximum allowed size"), "got: {err_verify_sig}");

      // 4. Ledger: oversized ledger and oversized checkpoint
      let big_ledger = dir.path().join("big.ledger");
      create_sparse_file(&big_ledger, (MAX_LEDGER_FILE_BYTES + 1) as u64);
      let err_sign_ledger = run_sign_ledger(&SignLedgerOptions { ledger_path: big_ledger.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None }).unwrap_err();
      assert!(err_sign_ledger.contains("exceeds maximum allowed size"), "got: {err_sign_ledger}");

      let err_verify_ledger = run_verify_ledger(&VerifyLedgerOptions { ledger_path: big_ledger.to_string_lossy().into(), sig_path: None, trust_keys: vec![] }).unwrap_err();
      assert!(err_verify_ledger.contains("exceeds maximum allowed size"), "got: {err_verify_ledger}");

      let valid_ledger = dir.path().join("ok.ledger");
      std::fs::write(&valid_ledger, IntegrityLedger::new().to_postcard().unwrap()).unwrap();
      let err_verify_cp =
        run_verify_ledger(&VerifyLedgerOptions { ledger_path: valid_ledger.to_string_lossy().into(), sig_path: Some(big_sig.to_string_lossy().into()), trust_keys: vec![pk.to_string_lossy().into()] })
          .unwrap_err();
      assert!(err_verify_cp.contains("exceeds maximum allowed size"), "got: {err_verify_cp}");

      // 5. Async bounded string reader verifies valid, oversized, and directory paths
      let txt = dir.path().join("note.txt");
      std::fs::write(&txt, "hello bounded async").unwrap();
      assert_eq!(read_bounded_string_async(&txt, 64).await.unwrap(), "hello bounded async");
      assert!(read_bounded_string_async(&txt, 5).await.unwrap_err().to_string().contains("exceeds maximum allowed size"));
      assert!(read_bounded_string_async(&sk_dir, 64).await.unwrap_err().to_string().contains("not a regular file"));
    }

    #[test]
    fn provenance_builder_and_manifest_reject_oversized_and_non_regular_files() {
      let dir = TempDir::new("prov-bld-man");
      let env_opts = EnvLoadOptions { no_env: true, mode: Some("production".into()), ..EnvLoadOptions::default() };
      let penv = BTreeMap::new();

      // 1. Provenance: oversized base config and oversized overlay
      let base_cfg = dir.path().join("cordis.yml");
      create_sparse_file(&base_cfg, (MAX_CONFIG_FILE_BYTES + 1) as u64);
      let env_res = load_cli_env_for_config_with_process_env(&base_cfg.to_string_lossy(), &env_opts, &penv).unwrap();
      let err_base = resolve_config_sync(&base_cfg, &env_res, None, &[]).err().expect("oversized base config must fail");
      assert!(err_base.contains("exceeds maximum allowed size"), "got: {err_base}");

      std::fs::write(&base_cfg, "port: 8080\n").unwrap();
      let overlay = dir.path().join("cordis.production.yml");
      create_sparse_file(&overlay, (MAX_CONFIG_FILE_BYTES + 1) as u64);
      let err_ov = resolve_config_sync(&base_cfg, &env_res, None, &[]).err().expect("oversized overlay must fail");
      assert!(err_ov.contains("exceeds maximum allowed size"), "got: {err_ov}");

      // Directory overlay
      std::fs::remove_file(&overlay).unwrap();
      std::fs::create_dir(&overlay).unwrap();
      let err_ov_dir = resolve_config_sync(&base_cfg, &env_res, None, &[]).err().expect("directory overlay must fail");
      assert!(err_ov_dir.contains("not a regular file"), "got: {err_ov_dir}");

      // 2. Builder: oversized Cargo.toml and directory Cargo.toml
      let crate_big = dir.path().join("crate_big");
      std::fs::create_dir(&crate_big).unwrap();
      create_sparse_file(&crate_big.join("Cargo.toml"), (MAX_CONFIG_FILE_BYTES + 1) as u64);
      let err_bld_big = validate_rust_plugin_source(&crate_big, "big").unwrap_err().to_string();
      assert!(err_bld_big.contains("exceeds maximum allowed size"), "got: {err_bld_big}");

      let crate_dir = dir.path().join("crate_dir");
      std::fs::create_dir_all(crate_dir.join("Cargo.toml")).unwrap();
      let err_bld_dir = validate_rust_plugin_source(&crate_dir, "dir").unwrap_err().to_string();
      assert!(err_bld_dir.contains("not a regular file"), "got: {err_bld_dir}");

      // 3. Manifest loader: oversized and directory
      let big_man = dir.path().join("big.manifest.json");
      create_sparse_file(&big_man, (MAX_MANIFEST_FILE_BYTES + 1) as u64);
      assert!(load_wasm_manifest_file(&big_man).unwrap_err().contains("exceeds maximum allowed size"));

      let dir_man = dir.path().join("dir.manifest.json");
      std::fs::create_dir(&dir_man).unwrap();
      assert!(load_wasm_manifest_file(&dir_man).unwrap_err().contains("not a regular file"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_fifos_are_rejected_without_blocking_across_all_loaders() {
      let dir = TempDir::new("fifo");
      let env_opts = EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() };
      let penv = BTreeMap::new();

      let fifo_cfg = dir.path().join("cordis.yml");
      create_fifo(&fifo_cfg);
      let fifo_key = dir.path().join("secret.sk");
      create_fifo(&fifo_key);
      let fifo_man = dir.path().join("plug.manifest.json");
      create_fifo(&fifo_man);

      let crate_fifo = dir.path().join("crate_fifo");
      std::fs::create_dir(&crate_fifo).unwrap();
      create_fifo(&crate_fifo.join("Cargo.toml"));

      // None of these may block waiting for a FIFO writer!
      let rep = run_check_with_env(&fifo_cfg, &[], &env_opts, &penv);
      assert!(!rep.is_ok());
      assert!(rep.diagnostics.iter().any(|d| d.message.contains("not a regular file")));

      let env_res = load_cli_env_for_config_with_process_env(&fifo_cfg.to_string_lossy(), &env_opts, &penv).unwrap();
      assert!(resolve_config_sync(&fifo_cfg, &env_res, None, &[]).err().expect("fifo config must fail").contains("not a regular file"));
      assert!(load_secret_key(&fifo_key).unwrap_err().contains("not a regular file"));
      assert!(load_secret_key_async(&fifo_key).await.unwrap_err().contains("not a regular file"));
      assert!(load_wasm_manifest_file(&fifo_man).unwrap_err().contains("not a regular file"));
      assert!(validate_rust_plugin_source(&crate_fifo, "fifo").unwrap_err().to_string().contains("not a regular file"));
      assert!(read_bounded_string_async(&fifo_cfg, 1024).await.unwrap_err().to_string().contains("not a regular file"));
    }

    #[test]
    fn o1_graph_deduplication_and_large_config_object_key_lookup() {
      // 1. Dependency graph deduplication with duplicates and nested groups
      let mut items = Vec::new();
      for i in 0..100 {
        let id = format!("plug-{}", i % 25); // 4x duplicates of 25 unique plugin ids
        items.push(ConfigValue::object(vec![("id".to_owned(), ConfigValue::String(id)), ("name".to_owned(), ConfigValue::String("@cordisjs/logger".to_owned()))]));
      }
      let doc = ConfigValue::Array(items);
      let snap = build_dependency_graph_from_value(&doc);
      assert_eq!(snap.nodes.len(), 26, "root + 25 unique deduplicated nodes");
      assert_eq!(snap.nodes[0], "root");
      assert_eq!(snap.nodes[1], "plug-0");
      assert_eq!(snap.nodes[25], "plug-24");
      assert_eq!(snap.edges.len(), 100);

      // 2. Large ConfigObject (> OBJECT_INDEX_THRESHOLD = 8) key lookup + nested plugin config fallback
      let mut entries: Vec<(String, ConfigValue)> = (0..64).map(|i| (format!("k{i}"), ConfigValue::Int(i))).collect();
      entries.push((
        "svc".to_owned(),
        ConfigValue::object(vec![
          ("name".to_owned(), ConfigValue::String("@cordisjs/server".to_owned())),
          ("config".to_owned(), ConfigValue::object((0..32).map(|i| (format!("opt_{i}"), ConfigValue::String(format!("val_{i}")))).collect::<Vec<_>>())),
        ]),
      ));
      let big_obj = ConfigValue::object(entries);

      assert_eq!(lookup_config_key(&big_obj, "k0"), Some(&ConfigValue::Int(0)));
      assert_eq!(lookup_config_key(&big_obj, "k63"), Some(&ConfigValue::Int(63)));
      assert_eq!(lookup_config_key(&big_obj, "missing"), None);

      // Nested fallback through plugin's `config` object
      let (val, sem, _) = lookup_config_key_with_paths(&big_obj, "svc.opt_31").expect("lookup through plugin config");
      assert_eq!(val, &ConfigValue::String("val_31".into()));
      assert_eq!(sem, "svc.config.opt_31");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn o1_manifest_matching_in_worker_and_cli_option_dispatch() {
      // 1. CLI command & alias lookup + long/short/clustered option dispatch
      assert_eq!(find_command("run").unwrap().name, "run");
      assert_eq!(find_command("start").unwrap().name, "run");
      assert_eq!(find_command("validate").unwrap().name, "check");
      assert_eq!(find_command("completion").unwrap().name, "completions");
      assert!(find_command("nonexistent-cmd").is_none());

      let sv = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
      match parse_args(&sv(&["keygen", "-f", "-s", "a.sk", "--out-public=a.pk"]), WorkerConfig::default()).unwrap() {
        CliAction::Keygen(o) => {
          assert!(o.force);
          assert_eq!(o.out_secret, "a.sk");
          assert_eq!(o.out_public, "a.pk");
        }
        other => panic!("unexpected action: {other:?}"),
      }
      let bad = parse_args(&sv(&["check", "--jso"]), WorkerConfig::default()).unwrap_err();
      assert!(bad.to_string().contains("did you mean `--json`?"), "got: {bad}");

      // 2. Worker manifest matching by stem (O(1) HashMap) when plugin count exceeds manifest count
      let dir = TempDir::new("worker-man");
      let cfg_path = dir.path().join("cordis.yml");
      std::fs::write(&cfg_path, "[]\n").unwrap();

      let man_alpha = WasmPluginManifest::new("alpha");
      let man_alpha_path = dir.path().join("alpha.manifest.json");
      std::fs::write(&man_alpha_path, serde_json::to_vec(&man_alpha).unwrap()).unwrap();

      // Boot a runtime with a valid manifest and no broken wasm plugin: verifies manifest loading path
      let mut wcfg = WorkerConfig {
        path: cfg_path.to_string_lossy().into_owned(),
        base_url: Some(dir.path().to_string_lossy().into_owned()),
        wasm_manifests: vec![man_alpha_path.to_string_lossy().into_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
      };
      wcfg.env.no_env = true;
      let svc = build_logger(&wcfg).unwrap();
      let penv = BTreeMap::new();
      let rt = NativeRuntime::boot_with_env(&wcfg, &svc.logger("test"), Some(&penv)).await.expect("boot runtime with manifest");
      rt.shutdown().await;
    }
  }

  mod atomic_keys_ipc_template {
    use cordis_cli::cli::KeygenOptions;
    use cordis_cli::cli::scaffold::{BuiltinTemplate, CreateArgs};
    use cordis_cli::run_keygen;
    use cordis_cli::runtime::config::{DaemonConfig, EXIT_CODE_FATAL, EXIT_CODE_RELOAD, SignalKind};
    use cordis_cli::runtime::diagnostics::integrity::load_secret_key;
    use cordis_cli::runtime::worker::supervisor::ipc::async_io::{read_frame, write_frame};
    use cordis_cli::runtime::worker::supervisor::ipc::{
      DEFAULT_MAX_FRAME_SIZE, ExitDecision, FRAME_HEADER_LEN, HeartbeatPayload, IpcError, IpcMessage, SupervisorPolicy, WorkerExitStatus, decode_frame, encode_frame,
    };
    #[cfg(unix)]
    use cordis_cli::runtime::worker::supervisor::{bind_unix_listener, create_private_socket_dir};
    use cordis_cli::{ScaffoldOptions, run_scaffold_with_args};

    use crate::common::TempDir;

    #[test]
    fn atomic_0o600_secret_key_generation_cleans_up_temp_files_and_rejects_symlinks() {
      let dir = TempDir::new("keygen");
      let sk = dir.path().join("atomic.ml-dsa-65.sk");
      let pk = dir.path().join("atomic.ml-dsa-65.pk");

      // 1. Fresh generation (force = false) creates valid key with 0o600 permissions and no leftover temp files.
      let out = run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into_owned(), out_public: pk.to_string_lossy().into_owned(), force: false }).expect("initial keygen should succeed");
      assert_eq!(out.secret_key_path, sk);
      assert_eq!(out.public_key_path, pk);
      assert!(load_secret_key(&sk).is_ok());

      let leftovers: Vec<_> = std::fs::read_dir(dir.path()).unwrap().filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().contains(".tmp.")).collect();
      assert!(leftovers.is_empty(), "unexpected leftover temp files after keygen: {leftovers:?}");

      #[cfg(unix)]
      {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let meta_initial = std::fs::symlink_metadata(&sk).unwrap();
        assert_eq!(meta_initial.permissions().mode() & 0o777, 0o600);
        let initial_ino = meta_initial.ino();

        // 2. Overwriting with force = true atomically swaps in a new 0o600 inode.
        run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into_owned(), out_public: pk.to_string_lossy().into_owned(), force: true })
          .expect("forced keygen should atomically replace existing key");
        let meta_replaced = std::fs::symlink_metadata(&sk).unwrap();
        assert_eq!(meta_replaced.permissions().mode() & 0o777, 0o600);
        assert_ne!(initial_ino, meta_replaced.ino());
        assert!(load_secret_key(&sk).is_ok());

        // 3. Reject both live and dangling symlink destinations without following or leaving temp files.
        let target_file = dir.path().join("protected.txt");
        std::fs::write(&target_file, "do-not-overwrite").unwrap();

        let live_link = dir.path().join("live-link.sk");
        std::os::unix::fs::symlink(&target_file, &live_link).unwrap();

        let dangling_target = dir.path().join("nonexistent-target.sk");
        let dangling_link = dir.path().join("dangling-link.sk");
        std::os::unix::fs::symlink(&dangling_target, &dangling_link).unwrap();

        for (label, link) in [("live", &live_link), ("dangling", &dangling_link)] {
          for force in [false, true] {
            let err = run_keygen(&KeygenOptions { out_secret: link.to_string_lossy().into_owned(), out_public: dir.path().join(format!("{label}-{force}.pk")).to_string_lossy().into_owned(), force })
              .expect_err("symlink destination must be rejected");
            assert!(err.contains("symlink"), "expected symlink error for {label} (force={force}), got: {err}");
          }
        }

        assert_eq!(std::fs::read_to_string(&target_file).unwrap(), "do-not-overwrite");
        assert!(!dangling_target.exists(), "dangling symlink target must not be created");
        let leftovers_after: Vec<_> = std::fs::read_dir(dir.path()).unwrap().filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().contains(".tmp.")).collect();
        assert!(leftovers_after.is_empty(), "unexpected leftover temp files after symlink rejection: {leftovers_after:?}");
      }
    }

    #[tokio::test]
    async fn strict_postcard_ipc_decoding_rejects_trailing_bytes() {
      let msg = IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: 1_700_000_000_000 });
      let valid_frame = encode_frame(&msg, DEFAULT_MAX_FRAME_SIZE).expect("encode valid frame");

      // Sanity check: valid frame decodes cleanly via both sync and async paths.
      let (decoded, consumed) = decode_frame(&valid_frame, DEFAULT_MAX_FRAME_SIZE).expect("decode valid sync frame");
      assert_eq!(decoded, msg);
      assert_eq!(consumed, valid_frame.len());

      let mut async_buf = Vec::new();
      write_frame(&mut async_buf, &msg, DEFAULT_MAX_FRAME_SIZE).await.expect("write async frame");
      let mut cursor = std::io::Cursor::new(async_buf);
      let async_decoded = read_frame(&mut cursor, DEFAULT_MAX_FRAME_SIZE).await.expect("read async frame").expect("expected Some(message)");
      assert_eq!(async_decoded, msg);

      // Construct a frame whose declared payload length includes extra trailing bytes.
      let mut polluted_payload = valid_frame[FRAME_HEADER_LEN..].to_vec();
      polluted_payload.extend_from_slice(&[0xde, 0xad]);
      let mut polluted_frame = Vec::with_capacity(FRAME_HEADER_LEN + polluted_payload.len());
      polluted_frame.extend_from_slice(&(polluted_payload.len() as u32).to_be_bytes());
      polluted_frame.extend_from_slice(&polluted_payload);

      let sync_err = decode_frame(&polluted_frame, DEFAULT_MAX_FRAME_SIZE).expect_err("sync decode_frame must reject trailing bytes");
      assert!(matches!(sync_err, IpcError::Decode(_)), "expected IpcError::Decode from decode_frame, got: {sync_err:?}");

      let mut polluted_cursor = std::io::Cursor::new(polluted_frame);
      let async_err = read_frame(&mut polluted_cursor, DEFAULT_MAX_FRAME_SIZE).await.expect_err("async read_frame must reject trailing bytes");
      assert!(matches!(async_err, IpcError::Decode(_)), "expected IpcError::Decode from read_frame, got: {async_err:?}");
    }

    #[test]
    fn rust_app_template_has_no_inline_cfg_test_and_scaffolds_tests_file() {
      let files = BuiltinTemplate::RustApp.files();

      let main_rs = files.iter().find(|f| f.path == "src/main.rs").expect("rust-app template must embed src/main.rs").contents;
      assert!(!main_rs.contains("#[cfg(test)]"), "rust-app src/main.rs must not contain inline #[cfg(test)]");

      let lib_rs = files.iter().find(|f| f.path == "src/lib.rs").expect("rust-app template must embed src/lib.rs").contents;
      assert!(!lib_rs.contains("#[cfg(test)]"), "rust-app src/lib.rs must not contain inline #[cfg(test)]");

      let test_file = files.iter().find(|f| f.path == "tests/health_tests.rs").expect("rust-app template must embed tests/health_tests.rs").contents;
      assert!(test_file.contains("#[test]"));
      assert!(test_file.contains("#[tokio::test]"));

      // Scaffold a rust-app project and verify files on disk and placeholder substitution.
      let dir = TempDir::new("scaffold-rust-app");
      let code = run_scaffold_with_args(
        ScaffoldOptions::default(),
        CreateArgs { template: Some("rust-app".to_string()), project: Some("my-demo-app".to_string()), yes: true, ..Default::default() },
        dir.path(),
      );
      assert_eq!(code, 0, "scaffolding rust-app should succeed");

      let proj = dir.path().join("my-demo-app");
      let disk_main = std::fs::read_to_string(proj.join("src/main.rs")).unwrap();
      let disk_lib = std::fs::read_to_string(proj.join("src/lib.rs")).unwrap();
      let disk_tests = std::fs::read_to_string(proj.join("tests/health_tests.rs")).unwrap();

      assert!(!disk_main.contains("#[cfg(test)]"));
      assert!(disk_main.contains("my_demo_app::mount_routes"));
      assert!(!disk_lib.contains("#[cfg(test)]"));
      assert!(disk_lib.contains("my-demo-app"));
      assert!(disk_tests.contains("use my_demo_app::{"));
      assert!(disk_tests.contains("\"my-demo-app\""));
      assert!(!disk_tests.contains("{{crate_name}}"));
      assert!(!disk_tests.contains("{{project_name}}"));
    }

    #[test]
    fn supervisor_policy_evaluate_exit_transitions_and_backoff_boundaries() {
      let base_cfg = DaemonConfig {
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

      let mut policy = SupervisorPolicy::new(base_cfg.clone());

      // 1. !started stops immediately.
      let d = policy.evaluate_exit(WorkerExitStatus { code: Some(1), signal: None, started: false, uptime_ms: None, exiting: false, heartbeat_timed_out: false }, 1_000);
      assert!(matches!(d, ExitDecision::Stop { exit_code: 1, ref reason } if reason.contains("before sending Start")), "got: {d:?}");

      // 2. exiting stops immediately.
      let d = policy.evaluate_exit(WorkerExitStatus { code: Some(0), signal: None, started: true, uptime_ms: Some(100), exiting: true, heartbeat_timed_out: false }, 1_000);
      assert!(matches!(d, ExitDecision::Stop { exit_code: 0, ref reason } if reason.contains("graceful shutdown")), "got: {d:?}");

      // 3. Clean exit code 0 stops immediately.
      let d = policy.evaluate_exit(WorkerExitStatus { code: Some(0), signal: None, started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false }, 1_000);
      assert!(matches!(d, ExitDecision::Stop { exit_code: 0, .. }), "got: {d:?}");

      // 4. EXIT_CODE_FATAL stops immediately.
      let d = policy.evaluate_exit(WorkerExitStatus { code: Some(EXIT_CODE_FATAL), signal: None, started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false }, 1_000);
      assert!(matches!(d, ExitDecision::Stop { exit_code: EXIT_CODE_FATAL, .. }), "got: {d:?}");

      // 5. Signal terminations (including fatal crash signals) stop immediately without restart.
      for sig in [SignalKind::SigTerm, SignalKind::SigAbrt, SignalKind::SigBus, SignalKind::SigFpe, SignalKind::SigIll, SignalKind::SigSegv, SignalKind::SigStop] {
        let d = policy.evaluate_exit(WorkerExitStatus { code: None, signal: Some(sig), started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false }, 1_000);
        assert!(matches!(d, ExitDecision::Stop { exit_code, .. } if exit_code == sig.exit_code()), "signal {sig} should stop: {d:?}");
      }

      // 6. EXIT_CODE_RELOAD always restarts immediately without incrementing crash count.
      let d = policy.evaluate_exit(WorkerExitStatus { code: Some(EXIT_CODE_RELOAD), signal: None, started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false }, 1_000);
      assert_eq!(d, ExitDecision::RestartImmediate);
      assert_eq!(policy.crash_count(), 0);

      // 7. Heartbeat-timeout SigKill restarts when auto_restart=true, stops when auto_restart=false.
      let d = policy.evaluate_exit(WorkerExitStatus { code: None, signal: Some(SignalKind::SigKill), started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: true }, 1_000);
      assert_eq!(d, ExitDecision::RestartAfter { delay_ms: 100 });
      assert_eq!(policy.crash_count(), 1);

      let mut no_auto = SupervisorPolicy::new(DaemonConfig { auto_restart: false, ..base_cfg.clone() });
      let d_no_auto = no_auto.evaluate_exit(WorkerExitStatus { code: None, signal: Some(SignalKind::SigKill), started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: true }, 1_000);
      assert!(matches!(d_no_auto, ExitDecision::Stop { exit_code, .. } if exit_code == SignalKind::SigKill.exit_code()), "got: {d_no_auto:?}");

      // 8. Exponential backoff clamps to max_restart_delay_ms, then exceeds max_restarts with non-zero exit code.
      let crash = WorkerExitStatus { code: Some(1), signal: None, started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false };
      assert_eq!(policy.evaluate_exit(crash, 1_500), ExitDecision::RestartAfter { delay_ms: 200 }); // 2nd crash: 100 * 2^1
      assert_eq!(policy.evaluate_exit(crash, 2_000), ExitDecision::RestartAfter { delay_ms: 250 }); // 3rd crash: 100 * 2^2 = 400 -> clamped to 250
      let limit_stop = policy.evaluate_exit(WorkerExitStatus { code: None, signal: None, started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false }, 2_500);
      assert!(matches!(limit_stop, ExitDecision::Stop { exit_code: 1, ref reason } if reason.contains("limit: 3")), "got: {limit_stop:?}");

      // 9. stability_threshold_ms resets crash window.
      let mut stable_policy = SupervisorPolicy::new(base_cfg.clone());
      assert_eq!(stable_policy.evaluate_exit(crash, 1_000), ExitDecision::RestartAfter { delay_ms: 100 });
      assert_eq!(stable_policy.evaluate_exit(crash, 2_000), ExitDecision::RestartAfter { delay_ms: 200 });
      assert_eq!(stable_policy.crash_count(), 2);
      let stable_crash = WorkerExitStatus { uptime_ms: Some(5_000), ..crash };
      assert_eq!(stable_policy.evaluate_exit(stable_crash, 7_000), ExitDecision::RestartAfter { delay_ms: 100 });
      assert_eq!(stable_policy.crash_count(), 1);

      // 10. crash_window_ms expiry evicts old crashes.
      let mut window_policy = SupervisorPolicy::new(base_cfg.clone());
      assert_eq!(window_policy.evaluate_exit(crash, 1_000), ExitDecision::RestartAfter { delay_ms: 100 });
      assert_eq!(window_policy.evaluate_exit(crash, 2_000), ExitDecision::RestartAfter { delay_ms: 200 });
      // After > 10_000ms from 2_000, both previous crashes expire.
      assert_eq!(window_policy.evaluate_exit(crash, 20_000), ExitDecision::RestartAfter { delay_ms: 100 });
      assert_eq!(window_policy.crash_count(), 1);

      // 11. Zero restart_delay_ms yields RestartImmediate.
      let mut zero_delay = SupervisorPolicy::new(DaemonConfig { restart_delay_ms: 0, max_restart_delay_ms: 0, ..base_cfg });
      assert_eq!(zero_delay.evaluate_exit(crash, 1_000), ExitDecision::RestartImmediate);
    }

    #[tokio::test]
    async fn ipc_sync_and_async_error_boundaries() {
      let msg = IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: 42 });
      let frame = encode_frame(&msg, DEFAULT_MAX_FRAME_SIZE).expect("encode valid frame");
      let payload_len = frame.len() - FRAME_HEADER_LEN;

      // Exact max boundary succeeds; max - 1 fails with FrameTooLarge.
      let exact = encode_frame(&msg, payload_len).expect("exact payload_len max must succeed");
      assert_eq!(decode_frame(&exact, payload_len).expect("decode exact max").0, msg);
      assert!(matches!(encode_frame(&msg, payload_len - 1), Err(IpcError::FrameTooLarge { len, max }) if len == payload_len && max == payload_len - 1));
      assert!(matches!(decode_frame(&exact, payload_len - 1), Err(IpcError::FrameTooLarge { len, max }) if len == payload_len && max == payload_len - 1));

      // EmptyFrame (length prefix == 0).
      let zero_hdr = 0u32.to_be_bytes();
      assert!(matches!(decode_frame(&zero_hdr, DEFAULT_MAX_FRAME_SIZE), Err(IpcError::EmptyFrame)));
      let mut zero_cursor = std::io::Cursor::new(zero_hdr.to_vec());
      assert!(matches!(read_frame(&mut zero_cursor, DEFAULT_MAX_FRAME_SIZE).await, Err(IpcError::EmptyFrame)));

      // TruncatedFrame: short header (< 4 bytes).
      assert!(matches!(decode_frame(&[0x00, 0x01], DEFAULT_MAX_FRAME_SIZE), Err(IpcError::TruncatedFrame { expected: 4, actual: 2 })));
      let mut short_hdr_cursor = std::io::Cursor::new(vec![0x00, 0x01]);
      assert!(matches!(read_frame(&mut short_hdr_cursor, DEFAULT_MAX_FRAME_SIZE).await, Err(IpcError::TruncatedFrame { expected: 4, actual: 2 })));

      // TruncatedFrame: valid header but truncated payload.
      let truncated = &frame[..frame.len() - 1];
      assert!(matches!(decode_frame(truncated, DEFAULT_MAX_FRAME_SIZE), Err(IpcError::TruncatedFrame { .. })));
      let mut trunc_cursor = std::io::Cursor::new(truncated.to_vec());
      assert!(matches!(read_frame(&mut trunc_cursor, DEFAULT_MAX_FRAME_SIZE).await, Err(IpcError::TruncatedFrame { .. })));

      // Async FrameTooLarge.
      let mut too_large_cursor = std::io::Cursor::new(frame.clone());
      assert!(matches!(read_frame(&mut too_large_cursor, payload_len - 1).await, Err(IpcError::FrameTooLarge { .. })));

      // Async clean EOF returns Ok(None).
      let mut empty_cursor = std::io::Cursor::new(Vec::<u8>::new());
      assert_eq!(read_frame(&mut empty_cursor, DEFAULT_MAX_FRAME_SIZE).await.expect("clean EOF"), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn private_socket_dir_and_unix_listener_enforce_restrictive_permissions() {
      use std::os::unix::fs::PermissionsExt;

      let sock_dir = TempDir::from_existing(create_private_socket_dir().expect("create_private_socket_dir"));
      let dir_mode = std::fs::symlink_metadata(sock_dir.path()).expect("stat socket dir").permissions().mode() & 0o777;
      assert_eq!(dir_mode, 0o700, "private socket dir must have 0o700 permissions");

      let sock_path = sock_dir.path().join("supervisor.sock");
      let listener = bind_unix_listener(&sock_path).expect("bind_unix_listener");
      let sock_mode = std::fs::symlink_metadata(&sock_path).expect("stat unix socket").permissions().mode() & 0o777;
      assert_eq!(sock_mode, 0o600, "unix socket must have 0o600 permissions");

      drop(listener);
    }

    #[cfg(feature = "builder")]
    #[test]
    fn atomic_write_wasm_writes_valid_components_cleans_temp_files_and_preserves_existing_on_invalid_header() {
      use cordis_cli::builder::atomic_write_wasm;

      let dir = TempDir::new("atomic-wasm");
      let dest = dir.path().join("plugin.wasm");

      let v1 = [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0x01, 0x02];
      let v2 = [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0x03, 0x04, 0x05];

      // 1. Valid component write succeeds with no leftover temp files.
      atomic_write_wasm(&dest, &v1).expect("valid component write must succeed");
      assert_eq!(std::fs::read(&dest).unwrap(), v1);
      let leftovers = || -> Vec<_> { std::fs::read_dir(dir.path()).unwrap().filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().contains(".tmp.")).collect() };
      assert!(leftovers().is_empty(), "no leftover temp files after initial write");

      // 2. Atomic overwrite replaces content cleanly.
      atomic_write_wasm(&dest, &v2).expect("valid component overwrite must succeed");
      assert_eq!(std::fs::read(&dest).unwrap(), v2);
      assert!(leftovers().is_empty(), "no leftover temp files after overwrite");

      // 3. Invalid headers (empty, garbage, core module v1) are rejected without corrupting existing file or leaving temp files.
      let core_module = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
      for (label, bad_bytes) in [("empty", &[][..]), ("garbage", &b"not-a-wasm-file"[..]), ("core-module", &core_module[..])] {
        let err = atomic_write_wasm(&dest, bad_bytes).expect_err(&format!("{label} header must be rejected"));
        assert!(err.to_string().contains("invalid WASM component"), "unexpected error for {label}: {err}");
        assert_eq!(std::fs::read(&dest).unwrap(), v2, "existing valid .wasm must remain intact after rejecting {label}");
        assert!(leftovers().is_empty(), "no leftover temp files after rejecting {label}");
      }
    }
  }
}
