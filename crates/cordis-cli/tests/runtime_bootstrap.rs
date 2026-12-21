#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use cordis_cli::{
    DaemonConfig, NativeRuntime, SignalKind, Supervisor, WorkerConfig, WorkerLaunchSpec,
};
use cordis_config_core::ConfigValue;
use cordis_core::FiberState;
use cordis_logger::LoggerService;
use cordis_wasm_host::encode_postcard;
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tokio::sync::mpsc;

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(prefix: &str) -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("cordis-cli-rt-{prefix}-{pid}-{id}"));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp workspace");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn escape_wat_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "\\{b:02x}");
    }
    out
}

/// Builds a Component Model `.wasm` binary whose `lifecycle.init(config)` echoes the raw
/// `WasmPluginConfig` (`postcard`) bytes back to the host.
fn build_config_echo_wasm() -> Vec<u8> {
    let wat = r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get $cfg_ptr))
      (i32.store (i32.const 264) (local.get $cfg_len))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get $payload_ptr))
      (i32.store (i32.const 264) (local.get $payload_len))
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#;
    wat::parse_str(wat).expect("valid config-echo component WAT")
}

/// Builds a Component Model `.wasm` binary whose `lifecycle.init` returns `init_bytes`.
fn build_static_wasm(init_bytes: &[u8]) -> Vec<u8> {
    let init_hex = escape_wat_bytes(init_bytes);
    let init_len = init_bytes.len();
    let wat = format!(
        r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )

    (data (i32.const 512) "{init_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 512))
      (i32.store (i32.const 264) (i32.const {init_len}))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get $payload_ptr))
      (i32.store (i32.const 264) (local.get $payload_len))
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#
    );
    wat::parse_str(&wat).expect("valid static component WAT")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BuildMeta {
    tag: String,
    rev: u32,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_boots_declarative_and_preloaded_wasm_and_drops_stores_on_shutdown() {
    let ws = TempWorkspace::new("boot-wasm");
    let echo_path = ws.path().join("echo.wasm");
    let preload_path = ws.path().join("preload.wasm");
    let config_path = ws.path().join("cordis.yml");

    let preload_meta = BuildMeta {
        tag: "preloaded".to_owned(),
        rev: 1,
    };
    std::fs::write(&echo_path, build_config_echo_wasm()).unwrap();
    std::fs::write(
        &preload_path,
        build_static_wasm(&encode_postcard(&preload_meta).unwrap()),
    )
    .unwrap();
    std::fs::write(
        &config_path,
        "- id: echo\n  name: ./echo.wasm\n  config:\n    greeting: hello-cli\n    count: 7\n",
    )
    .unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test");

    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: false,
        wasm_plugins: vec!["./preload.wasm".to_owned()],
        ..WorkerConfig::default()
    };

    let runtime = NativeRuntime::boot(&config, &logger)
        .await
        .expect("runtime should boot cleanly");

    // Verify declarative `.wasm` plugin reached Active and received postcard config bytes.
    let children = runtime.include().children();
    assert_eq!(children.len(), 1);
    assert_eq!(children[0].0, "echo");
    assert_eq!(children[0].1.state(), FiberState::Active);

    let canonical_echo = std::fs::canonicalize(&echo_path).unwrap();
    let decl_active = runtime
        .include()
        .wasm_plugins()
        .get(&canonical_echo)
        .expect("declarative wasm plugin recorded");
    let decl_cfg: ConfigValue = decl_active
        .observer
        .latest_handle()
        .expect("declarative wasm handle")
        .decode_init_output()
        .expect("decode postcard ConfigValue");
    assert_eq!(
        decl_cfg.get("greeting").and_then(ConfigValue::as_str),
        Some("hello-cli")
    );
    assert_eq!(decl_cfg.get("count"), Some(&ConfigValue::Int(7)));

    // Verify explicitly preloaded `--wasm` plugin reached Active.
    assert_eq!(runtime.preloaded_plugins().len(), 1);
    let preloaded = &runtime.preloaded_plugins()[0];
    assert_eq!(preloaded.fiber.state(), FiberState::Active);
    let preloaded_out: BuildMeta = preloaded
        .observer
        .latest_handle()
        .expect("preloaded wasm handle")
        .decode_init_output()
        .expect("decode preloaded BuildMeta");
    assert_eq!(preloaded_out, preload_meta);

    let decl_tracker = decl_active.observer.drop_tracker().clone();
    let preload_tracker = preloaded.observer.drop_tracker().clone();

    runtime.shutdown().await;
    assert!(
        decl_tracker.all_dropped(),
        "declarative Wasmtime Store should drop cleanly on shutdown"
    );
    assert!(
        preload_tracker.all_dropped(),
        "preloaded Wasmtime Store should drop cleanly on shutdown"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_fast_on_missing_invalid_config_and_forbidden_native_addons() {
    let ws = TempWorkspace::new("fail-fast");
    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test");

    // 1. Missing config file fails fast.
    let missing_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./missing.yml".to_owned(),
        ..WorkerConfig::default()
    };
    let err = NativeRuntime::boot(&missing_cfg, &logger)
        .await
        .err()
        .expect("missing config must fail");
    assert!(
        err.to_string().contains("not found") || err.to_string().contains("missing.yml"),
        "unexpected missing-config error: {err}"
    );

    // 2. Invalid YAML syntax fails fast.
    let broken_path = ws.path().join("broken.yml");
    std::fs::write(&broken_path, "- id: [unclosed\n").unwrap();
    let invalid_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./broken.yml".to_owned(),
        ..WorkerConfig::default()
    };
    assert!(
        NativeRuntime::boot(&invalid_cfg, &logger).await.is_err(),
        "invalid YAML must fail fast"
    );

    // 3. Forbidden native addons declared in cordis.yml fail fast.
    for ext in [".node", ".so", ".dylib", ".dll", ".pyd", ".sl"] {
        let native_cfg_path = ws.path().join(format!("native-{}.yml", &ext[1..]));
        std::fs::write(
            &native_cfg_path,
            format!("- id: bad\n  name: ./plugin{ext}\n"),
        )
        .unwrap();
        let cfg = WorkerConfig {
            base_url: Some(ws.path().to_string_lossy().into_owned()),
            path: native_cfg_path.to_string_lossy().into_owned(),
            ..WorkerConfig::default()
        };
        let err = NativeRuntime::boot(&cfg, &logger)
            .await
            .err()
            .expect("forbidden native addon in config must fail");
        assert!(
            err.to_string().contains("NATIVE_MODULE_REJECTED")
                || err.to_string().contains("forbidden"),
            "unexpected native-addon error for {ext}: {err}"
        );
    }

    // 4. Forbidden native addons in WorkerConfig.wasm_plugins fail fast.
    let valid_path = ws.path().join("empty.yml");
    std::fs::write(&valid_path, "[]\n").unwrap();
    for ext in [".node", ".so", ".dylib", ".dll", ".pyd", ".sl"] {
        let cfg = WorkerConfig {
            base_url: Some(ws.path().to_string_lossy().into_owned()),
            path: "./empty.yml".to_owned(),
            wasm_plugins: vec![format!("./bad{ext}")],
            ..WorkerConfig::default()
        };
        let err = NativeRuntime::boot(&cfg, &logger)
            .await
            .err()
            .expect("forbidden native addon in wasm_plugins must fail");
        assert!(
            err.to_string().contains("forbidden"),
            "unexpected wasm_plugins error for {ext}: {err}"
        );
    }

    // 5. Real binary in `--in-process` mode fails fast with non-zero exit on missing config.
    let bin = env!("CARGO_BIN_EXE_cordis");
    let output = Command::new(bin)
        .args([
            "run",
            &ws.path().join("does-not-exist.yml").to_string_lossy(),
            "--in-process",
        ])
        .output()
        .await
        .expect("run cordis --in-process");
    assert!(
        !output.status.success(),
        "missing config must exit non-zero in --in-process mode"
    );

    // 6. Real binary in supervised mode fails fast BEFORE emitting Start, so Supervisor does not loop.
    let sup_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./does-not-exist.yml".to_owned(),
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: true,
            max_restarts: 3,
            restart_delay_ms: 10,
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };
    let outcome = Supervisor::new(sup_cfg, WorkerLaunchSpec::new(bin))
        .run()
        .await
        .expect("supervisor run");
    assert_ne!(outcome.exit_code, 0);
    assert_eq!(
        outcome.spawns, 1,
        "worker must fail before Start so supervisor does not restart-loop"
    );
    assert_eq!(outcome.restarts, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_mode_reloads_wasm_modules_and_config_edits_with_clean_store_drop() {
    let ws = TempWorkspace::new("watch-hmr");
    let plugin_path = ws.path().join("greeter.wasm");
    let second_path = ws.path().join("second.wasm");
    let config_path = ws.path().join("cordis.yml");

    let v1 = BuildMeta {
        tag: "v1".to_owned(),
        rev: 1,
    };
    let v2 = BuildMeta {
        tag: "v2".to_owned(),
        rev: 2,
    };

    std::fs::write(
        &plugin_path,
        build_static_wasm(&encode_postcard(&v1).unwrap()),
    )
    .unwrap();
    std::fs::write(&second_path, build_config_echo_wasm()).unwrap();
    std::fs::write(&config_path, "- id: greeter\n  name: ./greeter.wasm\n").unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test");

    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        ..WorkerConfig::default()
    };

    let mut runtime = NativeRuntime::boot(&config, &logger)
        .await
        .expect("runtime with watch should boot");

    let canonical_plugin = std::fs::canonicalize(&plugin_path).unwrap();
    let v1_observer = runtime
        .latest_wasm_observer(&canonical_plugin)
        .expect("v1 observer registered");
    assert_eq!(
        v1_observer
            .latest_handle()
            .unwrap()
            .decode_init_output::<BuildMeta>()
            .unwrap(),
        v1
    );

    // Replace greeter.wasm with v2 and drive runtime watch events until hot reload completes.
    let v2_bytes = build_static_wasm(&encode_postcard(&v2).unwrap());
    let tmp_wasm = ws.path().join(".greeter.wasm.tmp");
    std::fs::write(&tmp_wasm, &v2_bytes).unwrap();
    std::fs::rename(&tmp_wasm, &plugin_path).unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        while runtime.wasm_reload_count() < 1 {
            runtime.next_watch_event(&logger).await;
        }
    })
    .await
    .expect("timed out waiting for WASM hot reload");

    assert!(
        v1_observer.drop_tracker().all_dropped(),
        "v1 Wasmtime Store must drop cleanly after hot reload"
    );
    let v2_observer = runtime
        .latest_wasm_observer(&canonical_plugin)
        .expect("v2 observer registered");
    assert_eq!(
        v2_observer
            .latest_handle()
            .unwrap()
            .decode_init_output::<BuildMeta>()
            .unwrap(),
        v2
    );

    // Edit cordis.yml to add a second declarative `.wasm` plugin and drive runtime watch events.
    std::fs::write(
        &config_path,
        "- id: greeter\n  name: ./greeter.wasm\n- id: second\n  name: ./second.wasm\n  config:\n    mode: hot\n",
    )
    .unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        while runtime.include().children().len() < 2 {
            runtime.next_watch_event(&logger).await;
        }
    })
    .await
    .expect("timed out waiting for cordis.yml watch reload");

    let children = runtime.include().children();
    assert_eq!(children.len(), 2);
    assert!(children
        .iter()
        .all(|(_, f)| f.state() == FiberState::Active));
    assert_eq!(runtime.watched_wasm_count(), 2);

    let canonical_second = std::fs::canonicalize(&second_path).unwrap();
    let second_tracker = runtime
        .include()
        .wasm_plugins()
        .get(&canonical_second)
        .expect("second wasm plugin recorded")
        .observer
        .drop_tracker()
        .clone();
    let v2_tracker = v2_observer.drop_tracker().clone();

    runtime.shutdown().await;
    assert!(
        v2_tracker.all_dropped(),
        "v2 Wasmtime Store must drop on shutdown"
    );
    assert!(
        second_tracker.all_dropped(),
        "second Wasmtime Store must drop on shutdown"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn supervised_binary_boots_wasm_plugins_and_shuts_down_cleanly_on_signal() {
    let ws = TempWorkspace::new("supervised-wasm");
    let echo_path = ws.path().join("echo.wasm");
    let preload_path = ws.path().join("preload.wasm");
    let config_path = ws.path().join("cordis.yml");

    std::fs::write(&echo_path, build_config_echo_wasm()).unwrap();
    std::fs::write(
        &preload_path,
        build_static_wasm(
            &encode_postcard(&BuildMeta {
                tag: "cli".to_owned(),
                rev: 1,
            })
            .unwrap(),
        ),
    )
    .unwrap();
    std::fs::write(
        &config_path,
        "- id: echo\n  name: ./echo.wasm\n  config:\n    ok: true\n",
    )
    .unwrap();

    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let _ = tx.send(SignalKind::SigTerm);
    });

    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        wasm_plugins: vec!["./preload.wasm".to_owned()],
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: false,
            heartbeat_interval_ms: Some(50),
            heartbeat_timeout_ms: Some(500),
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let bin = env!("CARGO_BIN_EXE_cordis");
    let outcome = Supervisor::new(config, WorkerLaunchSpec::new(bin))
        .with_signal_receiver(rx)
        .run()
        .await
        .expect("supervised binary with wasm plugins");
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(outcome.spawns, 1);
    assert_eq!(outcome.heartbeat_timeouts, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn supervised_worker_receives_extra_env_from_dotenv_cascade_and_log_filter() {
    let ws = TempWorkspace::new("supervised-env");
    let config_path = ws.path().join("cordis.yml");
    let echo_wasm = ws.path().join("echo.wasm");

    std::fs::write(&echo_wasm, build_config_echo_wasm()).unwrap();
    std::fs::write(ws.path().join(".env"), "CORDIS_SUPERVISED_TAG=from-base\n").unwrap();
    std::fs::write(
        ws.path().join(".env.staging"),
        "CORDIS_SUPERVISED_TAG=from-staging\n",
    )
    .unwrap();
    std::fs::write(
        &config_path,
        "- id: echo\n  name: ./echo.wasm\n  config:\n    tag: ${CORDIS_SUPERVISED_TAG}\n",
    )
    .unwrap();

    let env_res = cordis_cli::load_cli_env_for_config(
        config_path.to_str().unwrap(),
        &cordis_cli::EnvLoadOptions {
            mode: Some("staging".to_string()),
            env_files: Vec::new(),
            no_env: false,
        },
    )
    .expect("load .env cascade");
    let pairs = cordis_cli::extra_env_pairs(&env_res.loaded);
    assert!(pairs
        .iter()
        .any(|(k, v)| k == "CORDIS_SUPERVISED_TAG" && v == "from-staging"));

    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let _ = tx.send(SignalKind::SigTerm);
    });

    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        log_level: Some("info,worker=debug,http:client=warn".to_owned()),
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: false,
            heartbeat_interval_ms: Some(50),
            heartbeat_timeout_ms: Some(500),
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let bin = env!("CARGO_BIN_EXE_cordis");
    let mut spec = WorkerLaunchSpec::new(bin);
    spec.extra_env.extend(pairs);

    let outcome = Supervisor::new(config, spec)
        .with_signal_receiver(rx)
        .run()
        .await
        .expect("supervised worker with extra_env and log_level filter");
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(outcome.spawns, 1);
    assert_eq!(outcome.heartbeat_timeouts, 0);
}
