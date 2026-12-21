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
        allow_unsigned_wasm: true,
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
        allow_unsigned_wasm: true,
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
    assert!(
        children
            .iter()
            .all(|(_, f)| f.state() == FiberState::Active)
    );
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
        allow_unsigned_wasm: true,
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
    assert!(
        pairs
            .iter()
            .any(|(k, v)| k == "CORDIS_SUPERVISED_TAG" && v == "from-staging")
    );

    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let _ = tx.send(SignalKind::SigTerm);
    });

    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        log_level: Some("info,worker=debug,http:client=warn".to_owned()),
        allow_unsigned_wasm: true,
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

/// Builds a Component Model `.wasm` binary whose `lifecycle.init` traps with `unreachable`.
fn build_trapping_init_wasm() -> Vec<u8> {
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
      unreachable
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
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
    wat::parse_str(wat).expect("valid trapping component WAT")
}

/// Builds a Component Model `.wasm` binary whose `lifecycle.init` calls host
/// `cordis:plugin/service@0.1.0#call(service_name, method_name, payload)` with static postcard
/// payload bytes and returns the host service's `result<list<u8>, string>` directly.
fn build_static_rpc_calling_wasm(
    service_name: &str,
    method_name: &str,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let svc_hex = escape_wat_bytes(service_name.as_bytes());
    let svc_len = service_name.len();
    let meth_hex = escape_wat_bytes(method_name.as_bytes());
    let meth_len = method_name.len();
    let payload_hex = escape_wat_bytes(payload_bytes);
    let payload_len = payload_bytes.len();

    let wat = format!(
        r#"
(component
  (import "cordis:plugin/service@0.1.0" (instance $svc
    (export "call" (func (param "service-name" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
    (export "has-service" (func (param "service-name" string) (result bool)))
  ))

  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $svc "call" (func $svc_call))
  (core func $core_svc_call (canon lower (func $svc_call) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "svc_call" (func $svc_call (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 64) "{svc_hex}")
    (data (i32.const 192) "{meth_hex}")
    (data (i32.const 512) "{payload_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (call $svc_call
        (i32.const 64) (i32.const {svc_len})
        (i32.const 192) (i32.const {meth_len})
        (i32.const 512) (i32.const {payload_len})
        (i32.const 256)
      )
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

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "svc_call" (func $core_svc_call))
    ))
  ))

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
    wat::parse_str(&wat).expect("valid RPC-calling component WAT")
}

#[cfg(feature = "server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_resolves_builtin_server_and_rejects_unknown_specifier() {
    let ws = TempWorkspace::new("builtin-server");
    let config_path = ws.path().join("cordis.yml");
    std::fs::write(
        &config_path,
        concat!(
            "- id: server\n",
            "  name: \"@cordisjs/server\"\n",
            "  config:\n",
            "    host: 127.0.0.1\n",
            "    port: 0\n",
            "- id: env\n",
            "  name: \"@cordisjs/env\"\n",
            "- id: logger\n",
            "  name: \"@cordisjs/logger\"\n",
        ),
    )
    .unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test");

    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        ..WorkerConfig::default()
    };

    let runtime = NativeRuntime::boot(&config, &logger)
        .await
        .expect("built-in @cordisjs/server, @cordisjs/env, @cordisjs/logger should boot");

    let children = runtime.include().children();
    assert_eq!(children.len(), 3);
    for (_, fiber) in &children {
        assert_eq!(fiber.state(), FiberState::Active);
    }
    assert!(
        runtime
            .ctx()
            .get_service::<cordis_server::Server>()
            .is_some(),
        "expected @cordisjs/server to provide cordis_server::Server on Context"
    );

    runtime.shutdown().await;

    // Unknown non-`.wasm` specifier must still fail with MODULE_NOT_FOUND.
    let bad_ws = TempWorkspace::new("unknown-spec");
    std::fs::write(
        bad_ws.path().join("cordis.yml"),
        "- id: bogus\n  name: \"@cordisjs/nonexistent-plugin\"\n",
    )
    .unwrap();
    let bad_config = WorkerConfig {
        base_url: Some(bad_ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        ..WorkerConfig::default()
    };
    let err = match NativeRuntime::boot(&bad_config, &logger).await {
        Ok(rt) => {
            rt.shutdown().await;
            panic!("unknown non-.wasm specifier must fail boot");
        }
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("MODULE_NOT_FOUND"),
        "expected MODULE_NOT_FOUND error, got: {err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_rpc_bridges_enforce_capabilities_env_allowlist_and_preserve_inject_on_reload() {
    let ws = TempWorkspace::new("rpc-bridges");
    let config_path = ws.path().join("cordis.yml");
    let log_plugin = ws.path().join("logger_caller.wasm");
    let env_plugin = ws.path().join("env_caller.wasm");

    std::fs::write(&config_path, "[]\n").unwrap();

    // 1. Plugin calling `logger#log` over postcard.
    let v1_log_req = cordis_wasm_host::LogRpcRequest {
        level: cordis_wasm_host::LogRpcLevel::Info,
        target: "wasm-test".to_owned(),
        message: "hello-from-wasm-v1".to_owned(),
        fields: Vec::new(),
    };
    std::fs::write(
        &log_plugin,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_LOGGER,
            "log",
            &encode_postcard(&v1_log_req).unwrap(),
        ),
    )
    .unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test");

    // Without `--wasm-inject logger`, calling `logger#log` must be denied.
    let denied_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./logger_caller.wasm".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let denied_err = match NativeRuntime::boot(&denied_cfg, &logger).await {
        Ok(rt) => {
            rt.shutdown().await;
            panic!("calling ungranted logger RPC service must fail");
        }
        Err(err) => err,
    };
    assert!(
        !denied_err.to_string().is_empty(),
        "expected non-empty capability denial error"
    );

    // 2. Plugin calling `env#get` for `PATH` (always present in process env):
    //    empty `env_allow` must deny access (return None), while explicit `env_allow` permits it.
    let env_req = cordis_wasm_host::EnvGetRequest {
        key: "PATH".to_owned(),
    };
    std::fs::write(
        &env_plugin,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_ENV,
            "get",
            &encode_postcard(&env_req).unwrap(),
        ),
    )
    .unwrap();

    let blocked_env_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./env_caller.wasm".to_owned()],
        wasm_inject: vec!["env".to_owned()],
        allow_unsigned_wasm: true,
        env_allow: Vec::new(),
        ..WorkerConfig::default()
    };
    let blocked_err = match NativeRuntime::boot(&blocked_env_cfg, &logger).await {
        Ok(rt) => {
            rt.shutdown().await;
            panic!("unallowlisted host env key must be denied by env RPC bridge");
        }
        Err(err) => err,
    };
    assert!(
        blocked_err.to_string().contains("not allowlisted"),
        "expected env allowlist denial error, got: {blocked_err}"
    );

    let allowed_env_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./env_caller.wasm".to_owned()],
        wasm_inject: vec!["env".to_owned()],
        allow_unsigned_wasm: true,
        env_allow: vec!["PATH".to_owned()],
        ..WorkerConfig::default()
    };
    let rt_allowed = NativeRuntime::boot(&allowed_env_cfg, &logger)
        .await
        .expect("env caller should boot with explicit env_allow");
    let allowed_resp: cordis_wasm_host::EnvGetResponse = rt_allowed.preloaded_plugins()[0]
        .observer
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert!(
        allowed_resp.value.is_some(),
        "allowlisted host env key PATH should be readable via env RPC bridge"
    );
    rt_allowed.shutdown().await;

    // 3. With `--watch` and `--wasm-inject logger`, hot-reloading must preserve `Inject`.
    let watch_logger_svc = LoggerService::new();
    let watch_logger = watch_logger_svc.logger("test");
    let watch_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        wasm_plugins: vec!["./logger_caller.wasm".to_owned()],
        wasm_inject: vec!["logger".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let mut rt_watch = NativeRuntime::boot(&watch_cfg, &watch_logger)
        .await
        .expect("logger caller should boot with inject=[logger]");

    assert!(
        watch_logger_svc
            .buffer_snapshot()
            .iter()
            .any(|r| format!("{:?}", r.args).contains("hello-from-wasm-v1")),
        "expected initial WASM logger RPC message in buffer"
    );

    tokio::time::sleep(Duration::from_millis(80)).await;
    let v2_log_req = cordis_wasm_host::LogRpcRequest {
        level: cordis_wasm_host::LogRpcLevel::Info,
        target: "wasm-test".to_owned(),
        message: "hello-from-wasm-v2-reloaded".to_owned(),
        fields: Vec::new(),
    };
    std::fs::write(
        &log_plugin,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_LOGGER,
            "log",
            &encode_postcard(&v2_log_req).unwrap(),
        ),
    )
    .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while rt_watch.wasm_reload_count() < 1 {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::timeout(remaining, rt_watch.next_watch_event(&watch_logger))
            .await
            .expect("timed out waiting for WASM RPC reload");
    }

    assert!(
        watch_logger_svc
            .buffer_snapshot()
            .iter()
            .any(|r| format!("{:?}", r.args).contains("hello-from-wasm-v2-reloaded")),
        "expected hot-reloaded WASM plugin to retain logger capability"
    );

    rt_watch.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failing_wasm_hot_reload_rolls_back_keeps_reload_count_and_logs_warning() {
    let ws = TempWorkspace::new("rollback-watch");
    let config_path = ws.path().join("cordis.yml");
    let plugin_path = ws.path().join("plugin.wasm");

    let v1_meta = BuildMeta {
        tag: "v1-stable".to_owned(),
        rev: 1,
    };
    std::fs::write(&config_path, "[]\n").unwrap();
    std::fs::write(
        &plugin_path,
        build_static_wasm(&encode_postcard(&v1_meta).unwrap()),
    )
    .unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test");

    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        wasm_plugins: vec!["./plugin.wasm".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let mut runtime = NativeRuntime::boot(&config, &logger)
        .await
        .expect("runtime should boot v1");
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Overwrite with a trapping binary.
    std::fs::write(&plugin_path, build_trapping_init_wasm()).unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let has_warn = logger_service.buffer_snapshot().iter().any(|r| {
            r.kind == cordis_logger::LoggerType::Warn
                && format!("{:?}", r.args).contains("failed to hot-reload")
        });
        if has_warn {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::timeout(remaining, runtime.next_watch_event(&logger))
            .await
            .expect("timed out waiting for failed reload warning");
    }

    assert_eq!(
        runtime.wasm_reload_count(),
        0,
        "failed hot reload must NOT increment wasm_reload_count"
    );
    let restored: BuildMeta = runtime
        .latest_wasm_observer(&plugin_path)
        .expect("rolled-back observer must remain present")
        .latest_handle()
        .expect("rolled-back handle must remain active")
        .decode_init_output()
        .unwrap();
    assert_eq!(restored, v1_meta);

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_declarative_wasm_plugin_disposes_watcher_and_single_debounced_config_reload() {
    let ws = TempWorkspace::new("prune-watcher");
    let config_path = ws.path().join("cordis.yml");
    let plugin_a = ws.path().join("alpha.wasm");
    let plugin_b = ws.path().join("beta.wasm");

    let meta_a = BuildMeta {
        tag: "alpha".to_owned(),
        rev: 1,
    };
    let meta_b = BuildMeta {
        tag: "beta".to_owned(),
        rev: 1,
    };
    std::fs::write(
        &plugin_a,
        build_static_wasm(&encode_postcard(&meta_a).unwrap()),
    )
    .unwrap();
    std::fs::write(
        &plugin_b,
        build_static_wasm(&encode_postcard(&meta_b).unwrap()),
    )
    .unwrap();
    std::fs::write(
        &config_path,
        "- id: alpha\n  name: ./alpha.wasm\n- id: beta\n  name: ./beta.wasm\n",
    )
    .unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test");

    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let mut runtime = NativeRuntime::boot(&config, &logger)
        .await
        .expect("runtime should boot with 2 declarative plugins");
    assert_eq!(runtime.watched_wasm_count(), 2);
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Remove alpha.wasm from cordis.yml in a single write.
    std::fs::write(&config_path, "- id: beta\n  name: ./beta.wasm\n").unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while runtime.watched_wasm_count() != 1 {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::timeout(remaining, runtime.next_watch_event(&logger))
            .await
            .expect("timed out waiting for declarative plugin removal");
    }

    assert_eq!(runtime.watched_wasm_count(), 1);
    assert_eq!(runtime.include().children().len(), 1);
    assert_eq!(runtime.include().children()[0].0, "beta");

    // Wait past another debounce window to verify there was NO duplicate config reload.
    let _ = tokio::time::timeout(
        Duration::from_millis(250),
        runtime.next_watch_event(&logger),
    )
    .await;
    let reload_logs = logger_service
        .buffer_snapshot()
        .iter()
        .filter(|r| format!("{:?}", r.args).contains("reloaded config"))
        .count();
    assert_eq!(
        reload_logs, 1,
        "saving cordis.yml once must trigger exactly one debounced config reload"
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_plugin_parallel_boot_preserves_order_and_disposes_on_failure() {
    let ws = TempWorkspace::new("parallel-boot");
    let config_path = ws.path().join("cordis.yml");
    std::fs::write(&config_path, "[]\n").unwrap();

    let mut specs = Vec::new();
    for idx in 0..4u32 {
        let filename = format!("mod_{idx}.wasm");
        let meta = BuildMeta {
            tag: format!("mod-{idx}"),
            rev: idx,
        };
        std::fs::write(
            ws.path().join(&filename),
            build_static_wasm(&encode_postcard(&meta).unwrap()),
        )
        .unwrap();
        specs.push(format!("./{filename}"));
    }

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test");

    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        wasm_plugins: specs,
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let runtime = NativeRuntime::boot(&config, &logger)
        .await
        .expect("parallel boot of 4 plugins should succeed");
    assert_eq!(runtime.watched_wasm_count(), 4);

    for idx in 0..4u32 {
        let p = ws.path().join(format!("mod_{idx}.wasm"));
        let decoded: BuildMeta = runtime
            .latest_wasm_observer(&p)
            .expect("observer present")
            .latest_handle()
            .expect("handle present")
            .decode_init_output()
            .unwrap();
        assert_eq!(
            decoded,
            BuildMeta {
                tag: format!("mod-{idx}"),
                rev: idx,
            }
        );
    }
    runtime.shutdown().await;

    // Now overwrite mod_1.wasm with a trapping binary; parallel boot must fail cleanly
    // and dispose already-spawned fibers.
    std::fs::write(ws.path().join("mod_1.wasm"), build_trapping_init_wasm()).unwrap();
    let fail_res = NativeRuntime::boot(&config, &logger).await;
    assert!(
        fail_res.is_err(),
        "parallel boot must fail when any preloaded plugin traps during init"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_loads_postcard_sidecar_and_json_manifests_and_preserves_manifest_across_watch_reload()
{
    let ws = TempWorkspace::new("manifest-sidecar-json");
    std::fs::create_dir_all(ws.path().join("sub-sidecar")).unwrap();
    std::fs::create_dir_all(ws.path().join("sub-json")).unwrap();
    std::fs::write(ws.path().join("cordis.yml"), "[]\n").unwrap();

    let v1_bytes = build_static_wasm(
        &encode_postcard(&BuildMeta {
            tag: "sidecar".to_owned(),
            rev: 1,
        })
        .unwrap(),
    );
    let v2_bytes = build_static_wasm(
        &encode_postcard(&BuildMeta {
            tag: "sidecar".to_owned(),
            rev: 2,
        })
        .unwrap(),
    );
    let json_wasm_bytes = build_static_wasm(
        &encode_postcard(&BuildMeta {
            tag: "explicit-json".to_owned(),
            rev: 1,
        })
        .unwrap(),
    );

    let sidecar_wasm_path = ws.path().join("sidecar.wasm");
    let sidecar_manifest_path = ws.path().join("sidecar.wasm.postcard");
    let json_wasm_path = ws.path().join("explicit.wasm");
    let json_manifest_path = ws.path().join("explicit.manifest.json");

    std::fs::write(&sidecar_wasm_path, &v1_bytes).unwrap();
    std::fs::write(&json_wasm_path, &json_wasm_bytes).unwrap();

    // 1. Binary postcard sidecar manifest (auto-discovered as `<plugin>.wasm.postcard`).
    let sidecar_manifest = cordis_wasm_host::WasmPluginManifest::new("sidecar")
        .with_inject(["logger"])
        .with_allowed_events(["sidecar:tick"])
        .with_fs_root("sub-sidecar")
        .with_limits(cordis_wasm_host::WasmManifestLimits {
            max_payload_bytes: Some(512),
            ..cordis_wasm_host::WasmManifestLimits::default()
        });
    std::fs::write(
        &sidecar_manifest_path,
        encode_postcard(&sidecar_manifest).unwrap(),
    )
    .unwrap();

    // 2. Explicit JSON manifest (parsed with sonic-rs) with SHA-256 pin.
    let json_hash = cordis_wasm_host::sha256_hex(&json_wasm_bytes);
    let json_manifest = format!(
        r#"{{
  "name": "explicit-json",
  "inject": ["logger"],
  "allowed_events": ["json:event"],
  "fs_root": "sub-json",
  "expected_sha256": "{json_hash}",
  "limits": {{ "max_subscriptions": 3 }}
}}"#
    );
    std::fs::write(&json_manifest_path, json_manifest).unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test-manifest");

    // Note: wasm_manifests[0] is empty so plugin 0 auto-discovers sidecar.wasm.postcard,
    // while wasm_manifests[1] points to explicit.manifest.json.
    // Even simpler: test sidecar auto-discovery in one boot and explicit JSON in the second.
    let config_sidecar = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        wasm_plugins: vec!["./sidecar.wasm".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let mut rt_sidecar = NativeRuntime::boot(&config_sidecar, &logger)
        .await
        .expect("boot with binary postcard sidecar manifest");
    let stored = rt_sidecar
        .watched_wasm_manifest(&sidecar_wasm_path)
        .expect("watched manifest recorded");
    assert!(stored.allowed_events.contains("sidecar:tick"));
    assert_eq!(stored.fs_root.as_deref(), Some("sub-sidecar"));
    assert_eq!(
        stored.limits.as_ref().and_then(|l| l.max_payload_bytes),
        Some(512)
    );

    // Hot-reload sidecar.wasm to v2 and verify manifest is preserved identically.
    std::fs::write(&sidecar_wasm_path, &v2_bytes).unwrap();
    assert!(
        rt_sidecar
            .reload_wasm_path(&sidecar_wasm_path, &logger)
            .await,
        "reload_wasm_path should succeed for unpinned v2"
    );
    assert_eq!(rt_sidecar.wasm_reload_count(), 1);
    let after_reload: BuildMeta = rt_sidecar
        .latest_wasm_observer(&sidecar_wasm_path)
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(after_reload.rev, 2);
    let stored_after = rt_sidecar
        .watched_wasm_manifest(&sidecar_wasm_path)
        .expect("manifest preserved after reload");
    assert_eq!(*stored_after, *stored);
    rt_sidecar.shutdown().await;

    // Now boot with explicit --wasm-manifest JSON file (with sha256 pin).
    let config_json = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        wasm_plugins: vec!["./explicit.wasm".to_owned()],
        wasm_manifests: vec!["./explicit.manifest.json".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let mut rt_json = NativeRuntime::boot(&config_json, &logger)
        .await
        .expect("boot with explicit JSON manifest");
    let stored_json = rt_json
        .watched_wasm_manifest(&json_wasm_path)
        .expect("json manifest recorded");
    assert!(stored_json.allowed_events.contains("json:event"));
    assert_eq!(stored_json.fs_root.as_deref(), Some("sub-json"));
    assert_eq!(
        stored_json
            .limits
            .as_ref()
            .and_then(|l| l.max_subscriptions),
        Some(3)
    );
    assert_eq!(
        stored_json.expected_sha256.as_deref(),
        Some(json_hash.as_str())
    );

    // Tamper explicit.wasm with different bytes -> SHA-256 mismatch rejects hot reload
    // and keeps the previous live v1 component running!
    std::fs::write(&json_wasm_path, &v2_bytes).unwrap();
    assert!(
        !rt_json.reload_wasm_path(&json_wasm_path, &logger).await,
        "hot reload with SHA-256 mismatch must be rejected"
    );
    assert_eq!(rt_json.wasm_reload_count(), 0);
    let still_v1: BuildMeta = rt_json
        .latest_wasm_observer(&json_wasm_path)
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(still_v1.tag, "explicit-json");
    assert_eq!(still_v1.rev, 1);

    rt_json.shutdown().await;
}
