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

    runtime.shutdown(None).await;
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

    runtime.shutdown(None).await;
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

    runtime.shutdown(None).await;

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
            rt.shutdown(None).await;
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
            rt.shutdown(None).await;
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
            rt.shutdown(None).await;
            panic!("unallowlisted host env key must be denied by env RPC bridge");
        }
        Err(err) => err,
    };
    let blocked_msg = blocked_err.to_string();
    assert!(
        blocked_msg.contains("capability denied") && blocked_msg.contains("allowed_env"),
        "expected per-plugin env capability denial error, got: {blocked_msg}"
    );

    // Even when host `env_allow` permits `PATH`, a plugin without `allowed_env: ["PATH"]`
    // in its manifest must still be denied (deny-by-default per-plugin policy).
    let host_only_env_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./env_caller.wasm".to_owned()],
        wasm_inject: vec!["env".to_owned()],
        allow_unsigned_wasm: true,
        env_allow: vec!["PATH".to_owned()],
        ..WorkerConfig::default()
    };
    let host_only_err = match NativeRuntime::boot(&host_only_env_cfg, &logger).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("plugin without manifest allowed_env must still be denied");
        }
        Err(err) => err,
    };
    assert!(
        host_only_err.to_string().contains("allowed_env"),
        "expected manifest allowed_env denial error, got: {host_only_err}"
    );

    // Providing BOTH manifest `allowed_env: ["PATH"]` AND host `env_allow: ["PATH"]` succeeds.
    let env_manifest = cordis_wasm_host::WasmPluginManifest::new("env-caller")
        .with_inject(vec!["env".to_owned()])
        .with_allowed_env(vec!["PATH".to_owned()]);
    let env_manifest_path = ws.path().join("env_caller.manifest.json");
    std::fs::write(
        &env_manifest_path,
        serde_json::to_string(&env_manifest).unwrap(),
    )
    .unwrap();

    let allowed_env_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./env_caller.wasm".to_owned()],
        wasm_manifests: vec!["./env_caller.manifest.json".to_owned()],
        wasm_inject: vec!["env".to_owned()],
        allow_unsigned_wasm: true,
        env_allow: vec!["PATH".to_owned()],
        ..WorkerConfig::default()
    };
    let rt_allowed = NativeRuntime::boot(&allowed_env_cfg, &logger)
        .await
        .expect("env caller should boot with explicit manifest allowed_env and host env_allow");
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
    rt_allowed.shutdown(None).await;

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

    rt_watch.shutdown(None).await;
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

    runtime.shutdown(None).await;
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

    runtime.shutdown(None).await;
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
    runtime.shutdown(None).await;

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
    rt_sidecar.shutdown(None).await;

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

    rt_json.shutdown(None).await;
}

#[test]
fn parse_server_config_supports_all_23_fields_in_snake_and_camel_case_including_pq_tls() {
    let ws = TempWorkspace::new("server-cfg-all23");
    let cert_rel = "certs/server.pem";
    let key_rel = "certs/server.key";
    let ca_rel = "certs/client-ca.pem";
    std::fs::create_dir_all(ws.path().join("certs")).unwrap();
    std::fs::write(
        ws.path().join(cert_rel),
        b"-----BEGIN CERTIFICATE-----\nCERT\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join(key_rel),
        b"-----BEGIN PRIVATE KEY-----\nKEY\n",
    )
    .unwrap();
    std::fs::write(ws.path().join(ca_rel), b"-----BEGIN CERTIFICATE-----\nCA\n").unwrap();

    // 1. snake_case with TLS file paths resolved relative to base_dir.
    let snake_yaml = r#"
host: "0.0.0.0"
port: 8443
max_port: 8500
public_url: "https://api.example.com"
body_limit: 2097152
force_close_connections: "force"
return_503_on_closing: false
close_timeout_ms: 5000
workers: 4
compression:
  enabled: true
  threshold: 512
  encodings: ["br", "gzip"]
  mime_types: ["text/*", "application/json"]
request_id_header: "x-trace-id"
max_payload: 524288
heartbeat_interval_ms: 15000
heartbeat_timeout_ms: 5000
keep_alive_ms: 20000
client_request_timeout_ms: 8000
request_timeout_ms: 45000
max_connections: 2048
max_header_bytes: 32768
security_headers:
  enabled: true
  x_content_type_options: "nosniff"
  x_frame_options: "SAMEORIGIN"
  referrer_policy: "strict-origin"
  custom:
    x-custom-sec: "1"
health:
  enabled: true
  liveness_path: "/live"
  readiness_path: "/ready"
  indicator_timeout_ms: 1500
error_format: "problem_details"
tls:
  cert_path: "certs/server.pem"
  key_path: "certs/server.key"
  client_ca_paths: ["certs/client-ca.pem"]
  require_client_cert: true
  alpn_protocols: ["h2", "http/1.1"]
  require_pq_kex: true
"#;
    let parsed_snake = cordis_config_core::parse_yaml(snake_yaml);
    assert!(parsed_snake.errors.is_empty(), "{:?}", parsed_snake.errors);
    let cfg = cordis_cli::builtin_registry::parse_server_config_value(
        &parsed_snake.value,
        Some(ws.path()),
    )
    .expect("snake_case server config should parse");

    assert_eq!(cfg.host, "0.0.0.0");
    assert_eq!(cfg.port, 8443);
    assert_eq!(cfg.max_port, Some(8500));
    assert_eq!(cfg.public_url.as_deref(), Some("https://api.example.com"));
    assert_eq!(cfg.body_limit, cordis_server::BodyLimit::Bytes(2_097_152));
    assert_eq!(
        cfg.force_close_connections,
        cordis_server::ForceCloseConnections::Force
    );
    assert!(!cfg.return_503_on_closing);
    assert_eq!(cfg.close_timeout_ms, Some(5000));
    assert_eq!(cfg.workers, Some(4));
    assert!(cfg.compression.enabled);
    assert_eq!(cfg.compression.threshold, 512);
    assert_eq!(
        cfg.compression.encodings,
        vec![
            cordis_server::CompressionEncoding::Br,
            cordis_server::CompressionEncoding::Gzip,
        ]
    );
    assert_eq!(
        cfg.compression.mime_types,
        Some(vec!["text/*".to_owned(), "application/json".to_owned()])
    );
    assert_eq!(cfg.request_id_header.as_deref(), Some("x-trace-id"));
    assert_eq!(cfg.max_payload, 524_288);
    assert_eq!(cfg.heartbeat_interval_ms, Some(15_000));
    assert_eq!(cfg.heartbeat_timeout_ms, Some(5_000));
    assert_eq!(cfg.keep_alive_ms, 20_000);
    assert_eq!(cfg.client_request_timeout_ms, 8_000);
    assert_eq!(cfg.request_timeout_ms, 45_000);
    assert_eq!(cfg.max_connections, 2048);
    assert_eq!(cfg.max_header_bytes, 32_768);
    assert!(cfg.security_headers.enabled);
    assert_eq!(
        cfg.security_headers.x_frame_options.as_deref(),
        Some("SAMEORIGIN")
    );
    assert_eq!(
        cfg.security_headers.referrer_policy.as_deref(),
        Some("strict-origin")
    );
    assert_eq!(
        cfg.security_headers.custom,
        vec![("x-custom-sec".to_owned(), "1".to_owned())]
    );
    assert_eq!(cfg.health.liveness_path, "/live");
    assert_eq!(cfg.health.readiness_path, "/ready");
    assert_eq!(cfg.health.indicator_timeout_ms, 1500);
    assert_eq!(cfg.error_format, cordis_server::ErrorFormat::ProblemDetails);
    let tls = cfg.tls.expect("tls should be populated");
    assert!(tls.require_pq_kex);
    assert!(tls.require_client_cert);
    assert_eq!(
        tls.cert_chain_pem.as_deref(),
        Some(b"-----BEGIN CERTIFICATE-----\nCERT\n".as_slice())
    );
    assert_eq!(
        tls.private_key_pem.as_deref(),
        Some(b"-----BEGIN PRIVATE KEY-----\nKEY\n".as_slice())
    );
    assert_eq!(tls.client_ca_pem.len(), 1);
    assert_eq!(
        tls.alpn_protocols,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    );

    // 2. camelCase with inline PEM and DER materials.
    let camel_yaml = r#"
host: "127.0.0.1"
port: 9443
maxPort: 9450
publicUrl: "https://camel.example.com"
bodyLimit: "unlimited"
forceCloseConnections: false
return503OnClosing: true
closeTimeoutMs: 2500
workers: 2
compression:
  enabled: false
  threshold: 2048
  encodings: ["deflate"]
  mimeTypes: ["application/octet-stream"]
requestIdHeader: false
maxPayload: 65536
heartbeatIntervalMs: 10000
heartbeatTimeoutMs: 3000
keepAliveMs: 12000
clientRequestTimeoutMs: 4000
requestTimeoutMs: 15000
maxConnections: 512
maxHeaderBytes: 8192
securityHeaders:
  enabled: true
  xContentTypeOptions: false
  xFrameOptions: "DENY"
  referrerPolicy: null
  custom:
    - ["x-a", "b"]
health:
  enabled: false
  livenessPath: "/h"
  readinessPath: "/r"
  indicatorTimeoutMs: 900
errorFormat: "rfc9457"
tls:
  certChainPem: "INLINE-CERT"
  privateKeyPem: "INLINE-KEY"
  clientCaPem: ["INLINE-CA"]
  requireClientCert: false
  alpnProtocols: ["http/1.1"]
  requirePqKex: true
"#;
    let parsed_camel = cordis_config_core::parse_yaml(camel_yaml);
    assert!(parsed_camel.errors.is_empty(), "{:?}", parsed_camel.errors);
    let cfg_camel =
        cordis_cli::builtin_registry::parse_server_config_value(&parsed_camel.value, None)
            .expect("camelCase server config should parse");
    assert_eq!(cfg_camel.port, 9443);
    assert_eq!(cfg_camel.max_port, Some(9450));
    assert_eq!(cfg_camel.body_limit, cordis_server::BodyLimit::Unlimited);
    assert_eq!(
        cfg_camel.force_close_connections,
        cordis_server::ForceCloseConnections::Wait
    );
    assert!(!cfg_camel.compression.enabled);
    assert_eq!(cfg_camel.request_id_header, None);
    assert_eq!(cfg_camel.security_headers.x_content_type_options, None);
    assert_eq!(cfg_camel.security_headers.referrer_policy, None);
    assert!(!cfg_camel.health.enabled);
    assert_eq!(
        cfg_camel.error_format,
        cordis_server::ErrorFormat::ProblemDetails
    );
    let tls_camel = cfg_camel.tls.expect("camel tls should be populated");
    assert!(tls_camel.require_pq_kex);
    assert_eq!(
        tls_camel.cert_chain_pem.as_deref(),
        Some(b"INLINE-CERT".as_slice())
    );
    assert_eq!(
        tls_camel.private_key_pem.as_deref(),
        Some(b"INLINE-KEY".as_slice())
    );
}

#[test]
fn parse_http_config_supports_headers_redirect_retry_and_validation() {
    let yaml = r#"
base_url: "https://api.example.com"
headers:
  x-single: "one"
  x-multi: ["a", "b"]
  x-drop: null
timeout: 5000
connect_timeout: 2000
headers_timeout: 3000
body_timeout: 4000
redirect: "manual"
max_redirects: 5
keep_alive: true
proxy_agent: "http://127.0.0.1:8080"
no_proxy: ["localhost", ".internal"]
retry:
  max_retries: 3
  delay: 100
  max_delay: 2000
  backoff_factor: 2.0
  jitter: false
  methods: ["GET", "HEAD"]
  status_codes: [502, 503]
"#;
    let parsed = cordis_config_core::parse_yaml(yaml);
    assert!(parsed.errors.is_empty(), "{:?}", parsed.errors);
    let cfg = cordis_cli::builtin_registry::parse_http_config_value(&parsed.value)
        .expect("valid http config should parse");
    assert_eq!(cfg.base_url.as_deref(), Some("https://api.example.com"));
    assert_eq!(cfg.redirect, Some(cordis_http::RedirectMode::Manual));
    assert_eq!(cfg.max_redirects, Some(5));
    let retry = cfg.retry.expect("retry config should be set");
    assert_eq!(retry.max_retries, Some(3));
    assert_eq!(retry.delay, Some(100));
    assert_eq!(retry.max_delay, Some(2000));
    assert_eq!(retry.jitter, Some(false));
    assert_eq!(retry.status_codes, Some(vec![502, 503]));

    // Invalid retry.backoff_factor (< 1.0) must fail validate_http_config.
    let bad_yaml = "retry:\n  backoffFactor: 0.5\n";
    let bad_parsed = cordis_config_core::parse_yaml(bad_yaml);
    let err = cordis_cli::builtin_registry::parse_http_config_value(&bad_parsed.value)
        .expect_err("backoffFactor < 1.0 must fail validate_http_config");
    assert!(
        err.to_string().contains("@cordisjs/http"),
        "expected @cordisjs/http validation error, got: {err}"
    );
}

/// Builds a WASM component that calls `server#register_route` during `init` and responds to
/// `on-event` with a `postcard`-encoded `HttpResponseEnvelope` (`200 OK`, `body_text`).
fn build_live_server_route_wasm(path: &str, event_name: &str, body_text: &str) -> Vec<u8> {
    let reg_req = cordis_wasm_host::RegisterRouteRequest {
        method: "GET".to_owned(),
        path: path.to_owned(),
        event_name: event_name.to_owned(),
    };
    let req_bytes = encode_postcard(&reg_req).unwrap();
    let http_resp = cordis_wasm_host::HttpResponseEnvelope::text(body_text);
    let resp_bytes = encode_postcard(&http_resp).unwrap();

    let svc = cordis_wasm_host::SERVICE_SERVER;
    let method = "register_route";
    let svc_hex = escape_wat_bytes(svc.as_bytes());
    let meth_hex = escape_wat_bytes(method.as_bytes());
    let req_hex = escape_wat_bytes(&req_bytes);
    let resp_hex = escape_wat_bytes(&resp_bytes);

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
    (data (i32.const 512) "{req_hex}")
    (data (i32.const 1024) "{resp_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (call $svc_call
        (i32.const 64) (i32.const {svc_len})
        (i32.const 192) (i32.const {meth_len})
        (i32.const 512) (i32.const {req_len})
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 1024))
      (i32.store (i32.const 264) (i32.const {resp_len}))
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
"#,
        svc_len = svc.len(),
        meth_len = method.len(),
        req_len = req_bytes.len(),
        resp_len = resp_bytes.len(),
    );
    wat::parse_str(&wat).expect("valid live server route component WAT")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_wasm_rpc_bridges_mount_server_routes_stream_http_and_call_ssr_and_pm() {
    let ws = TempWorkspace::new("live-rpc-bridges");
    let route_wasm = ws.path().join("route_plugin.wasm");
    let ssr_wasm = ws.path().join("ssr_plugin.wasm");
    let pm_wasm = ws.path().join("pm_plugin.wasm");

    std::fs::write(
        &route_wasm,
        build_live_server_route_wasm("/wasm-hello", "route:hello", "hello-from-live-wasm"),
    )
    .unwrap();

    let head_req = cordis_wasm_host::RegisterHeadHookRequest {
        event_name: "ssr:head".to_owned(),
        priority: 10,
    };
    std::fs::write(
        &ssr_wasm,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_SSR,
            "register_head_hook",
            &encode_postcard(&head_req).unwrap(),
        ),
    )
    .unwrap();

    std::fs::write(
        &pm_wasm,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_PACKAGE_MANAGER,
            "agent",
            &encode_postcard(&()).unwrap(),
        ),
    )
    .unwrap();

    // Create a minimal package.json so PackageManager detects workspace cleanly.
    std::fs::write(
        ws.path().join("package.json"),
        r#"{"name":"rpc-bridge-test","version":"0.1.0","packageManager":"pnpm@10.0.0"}"#,
    )
    .unwrap();

    let config_path = ws.path().join("cordis.yml");
    std::fs::write(
        &config_path,
        r#"
- id: srv
  name: '@cordisjs/server'
  config:
    host: 127.0.0.1
    port: 0
- id: http
  name: '@cordisjs/http'
  config:
    timeout: 5000
- id: ssr
  name: '@cordisjs/ssr'
- id: pm
  name: '@cordisjs/package-manager'
- id: route-plugin
  name: ./route_plugin.wasm
  inject: ["server"]
- id: ssr-plugin
  name: ./ssr_plugin.wasm
  inject: ["ssr"]
- id: pm-plugin
  name: ./pm_plugin.wasm
  inject: ["package_manager"]
"#,
    )
    .unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("live-rpc");
    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let runtime = NativeRuntime::boot(&cfg, &logger)
        .await
        .expect("runtime with live server/http/ssr/pm bridges should boot");

    // 1. Verify live HTTP 200 response from the WASM route mounted on the ntex Server.
    let server = runtime
        .ctx()
        .get_service::<cordis_server::Server>()
        .expect("@cordisjs/server should be active");
    let base_url = server.public_url();

    // Also add a native route that echoes duplicate headers & serves an oversized body for HTTP RPC test.
    let _echo_route = server
        .get(
            runtime.ctx(),
            "/echo-headers",
            std::sync::Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let vals: Vec<String> = req
                        .headers()
                        .iter()
                        .filter(|(k, _)| k.eq_ignore_ascii_case("x-dup"))
                        .map(|(_, v)| v.to_owned())
                        .collect();
                    Ok(Some(cordis_server::HttpResponseData::text(
                        200,
                        vals.join(","),
                    )))
                })
            }),
            cordis_server::RouteOptions::default(),
        )
        .unwrap();
    let _big_route = server
        .get(
            runtime.ctx(),
            "/big",
            std::sync::Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    // Deterministic low-compressibility 4096-byte ASCII payload so gzip
                    // compression stays well under the 100x expansion-ratio guard and
                    // `http_client_rpc_service` exercises its `max_payload_bytes` check.
                    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
                    let body: String = (0..4096)
                        .map(|_| {
                            state = state
                                .wrapping_mul(6_364_136_223_846_793_005)
                                .wrapping_add(1_442_695_040_888_963_407);
                            (b'!' + ((state >> 33) % 94) as u8) as char
                        })
                        .collect();
                    Ok(Some(cordis_server::HttpResponseData::text(200, body)))
                })
            }),
            cordis_server::RouteOptions::default(),
        )
        .unwrap();

    let http_client = runtime
        .ctx()
        .get_service::<cordis_http::Http>()
        .expect("@cordisjs/http should be active");
    let live_resp = http_client
        .request(
            &format!("{base_url}/wasm-hello"),
            cordis_http::RequestConfig::default(),
        )
        .await
        .expect("HTTP GET /wasm-hello should succeed");
    assert_eq!(live_resp.status, 200);
    assert_eq!(
        live_resp.text().await.unwrap(),
        "hello-from-live-wasm",
        "live ntex Server must serve response from WASM plugin registered via server#register_route"
    );

    // 2. Verify SSR head hook was registered on the live SsrBridge.
    let ssr_bridge = runtime
        .ctx()
        .get_named::<cordis_wasm_host::SsrBridge>(cordis_cli::builtin_registry::SSR_BRIDGE_SERVICE)
        .expect("@cordisjs/ssr should provide SsrBridge");
    assert!(
        !ssr_bridge.hooks().is_empty(),
        "ssr#register_head_hook RPC must register hook on live SsrBridge"
    );

    // 3. Verify bounded http_client_rpc_service preserves duplicate headers AND enforces max_payload_bytes.
    let http_dup_wasm = ws.path().join("http_dup.wasm");
    let dup_req = cordis_wasm_host::HttpRpcRequest {
        method: "GET".to_owned(),
        url: format!("{base_url}/echo-headers"),
        headers: vec![
            ("x-dup".to_owned(), "first".to_owned()),
            ("x-dup".to_owned(), "second".to_owned()),
        ],
        body: Vec::new(),
        timeout_ms: Some(5000),
    };
    std::fs::write(
        &http_dup_wasm,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_HTTP,
            "request",
            &encode_postcard(&dup_req).unwrap(),
        ),
    )
    .unwrap();

    let http_big_wasm = ws.path().join("http_big.wasm");
    let big_req = cordis_wasm_host::HttpRpcRequest {
        method: "GET".to_owned(),
        url: format!("{base_url}/big"),
        headers: Vec::new(),
        body: Vec::new(),
        timeout_ms: Some(5000),
    };
    std::fs::write(
        &http_big_wasm,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_HTTP,
            "request",
            &encode_postcard(&big_req).unwrap(),
        ),
    )
    .unwrap();

    // Run http_dup with `--wasm-inject http` (standalone without @cordisjs/http in config):
    // 3a. Without manifest `allowed_outbound_hosts`, NativeRuntime must deny the request by default.
    std::fs::write(ws.path().join("empty.yml"), "[]\n").unwrap();
    let dup_denied_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./empty.yml".to_owned(),
        wasm_plugins: vec!["./http_dup.wasm".to_owned()],
        wasm_inject: vec!["http".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let dup_denied_err = match NativeRuntime::boot(&dup_denied_cfg, &logger).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("http_dup without allowed_outbound_hosts must be denied by default");
        }
        Err(err) => err,
    };
    assert!(
        dup_denied_err
            .to_string()
            .contains("allowed_outbound_hosts"),
        "expected allowed_outbound_hosts denial, got: {dup_denied_err}"
    );

    // 3b. Even with `allowed_outbound_hosts` matching 127.0.0.1, NativeRuntime's default
    //     WasmHttpPolicy must deny loopback targets (SSRF protection).
    let loopback_host = base_url.trim_start_matches("http://").to_owned();
    let dup_manifest = cordis_wasm_host::WasmPluginManifest::new("http-dup")
        .with_inject(vec!["http".to_owned()])
        .with_allowed_outbound_hosts(vec![loopback_host.clone()]);
    let dup_manifest_path = ws.path().join("http_dup.manifest.json");
    std::fs::write(
        &dup_manifest_path,
        serde_json::to_string(&dup_manifest).unwrap(),
    )
    .unwrap();
    let dup_ssrf_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./empty.yml".to_owned(),
        wasm_plugins: vec!["./http_dup.wasm".to_owned()],
        wasm_manifests: vec!["./http_dup.manifest.json".to_owned()],
        wasm_inject: vec!["http".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let dup_ssrf_err = match NativeRuntime::boot(&dup_ssrf_cfg, &logger).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("loopback target must be blocked by default SSRF policy");
        }
        Err(err) => err,
    };
    assert!(
        dup_ssrf_err.to_string().contains("ssrf protection denied")
            && dup_ssrf_err.to_string().contains("loopback"),
        "expected loopback SSRF denial, got: {dup_ssrf_err}"
    );

    // 3c. With opt-in `allow_loopback_http: true` and explicit manifest `allowed_outbound_hosts`,
    //     verify duplicate headers are preserved AND `max_payload_bytes` is enforced via NativeRuntime.
    let dup_ws_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./empty.yml".to_owned(),
        wasm_plugins: vec!["./http_dup.wasm".to_owned()],
        wasm_manifests: vec!["./http_dup.manifest.json".to_owned()],
        wasm_inject: vec!["http".to_owned()],
        allow_unsigned_wasm: true,
        allow_loopback_http: true,
        ..WorkerConfig::default()
    };
    let dup_rt = NativeRuntime::boot(&dup_ws_cfg, &logger)
        .await
        .expect("http_dup should succeed with allow_loopback_http and allowed_outbound_hosts");
    let dup_resp: cordis_wasm_host::HttpRpcResponse = dup_rt.preloaded_plugins()[0]
        .observer
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(dup_resp.status, 200);
    let echoed = String::from_utf8(dup_resp.body).unwrap();
    assert!(
        echoed.contains("first") && echoed.contains("second"),
        "http_client_rpc_service must preserve duplicate request headers, got: {echoed:?}"
    );
    dup_rt.shutdown(None).await;

    // Run http_big with a tiny max_payload_bytes manifest (256 bytes) against 4096-byte response -> must fail!
    let tiny_manifest = cordis_wasm_host::WasmPluginManifest::new("http-big")
        .with_inject(vec!["http".to_owned()])
        .with_allowed_outbound_hosts(vec![loopback_host])
        .with_limits(cordis_wasm_host::WasmManifestLimits {
            max_payload_bytes: Some(256),
            ..Default::default()
        });
    let tiny_manifest_path = ws.path().join("http_big.manifest.json");
    std::fs::write(
        &tiny_manifest_path,
        serde_json::to_string(&tiny_manifest).unwrap(),
    )
    .unwrap();
    let big_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./empty.yml".to_owned(),
        wasm_plugins: vec!["./http_big.wasm".to_owned()],
        wasm_manifests: vec!["./http_big.manifest.json".to_owned()],
        wasm_inject: vec!["http".to_owned()],
        allow_unsigned_wasm: true,
        allow_loopback_http: true,
        ..WorkerConfig::default()
    };
    let big_err = match NativeRuntime::boot(&big_cfg, &logger).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("oversized upstream HTTP body must be rejected by http_client_rpc_service");
        }
        Err(err) => err.to_string(),
    };
    assert!(
        big_err.contains("max_payload_bytes"),
        "expected max_payload_bytes error, got: {big_err}"
    );

    runtime.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_dir_watcher_refcounting_and_parallel_wasm_reloads() {
    use cordis_wasm_host::encode_postcard;

    #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq, Eq)]
    struct RevPayload {
        rev: u32,
    }

    let ws = TempWorkspace::new("shared-dir-parallel");
    let plugins_dir = ws.path().join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();

    const PLUGIN_COUNT: usize = 8;
    let mut yml = String::new();
    let mut wasm_paths = Vec::with_capacity(PLUGIN_COUNT);
    for idx in 0..PLUGIN_COUNT {
        let wasm_path = plugins_dir.join(format!("mod_{idx}.wasm"));
        let bytes = build_static_wasm(&encode_postcard(&RevPayload { rev: 1 }).unwrap());
        std::fs::write(&wasm_path, &bytes).unwrap();
        wasm_paths.push(std::fs::canonicalize(&wasm_path).unwrap());
        yml.push_str(&format!(
            "- id: mod_{idx}\n  name: ./plugins/mod_{idx}.wasm\n"
        ));
    }
    let config_path = ws.path().join("cordis.yml");
    std::fs::write(&config_path, &yml).unwrap();

    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("shared-watch");
    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let mut runtime = NativeRuntime::boot(&cfg, &logger)
        .await
        .expect("boot 8 plugins in shared directory");
    assert_eq!(runtime.watched_wasm_count(), PLUGIN_COUNT);
    assert_eq!(
        runtime.watched_dir_count(),
        1,
        "all 8 plugins in the same directory must share exactly 1 directory watcher"
    );

    let read_rev = |rt: &NativeRuntime, path: &std::path::Path| -> u32 {
        let obs = rt.latest_wasm_observer(path).expect("tracked observer");
        let payload: RevPayload = obs
            .latest_handle()
            .expect("live handle")
            .decode_init_output()
            .expect("decode rev");
        payload.rev
    };
    for path in &wasm_paths {
        assert_eq!(read_rev(&runtime, path), 1);
    }

    // Update all 8 plugins in one batch to exercise bounded parallel reloads.
    let v2_bytes = build_static_wasm(&encode_postcard(&RevPayload { rev: 2 }).unwrap());
    for path in &wasm_paths {
        std::fs::write(path, &v2_bytes).unwrap();
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline
        && wasm_paths.iter().any(|p| read_rev(&runtime, p) != 2)
    {
        tokio::select! {
            () = runtime.next_watch_event(&logger) => {}
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    for (idx, path) in wasm_paths.iter().enumerate() {
        assert_eq!(
            read_rev(&runtime, path),
            2,
            "plugin mod_{idx} should hot-reload to rev 2"
        );
    }
    assert!(
        runtime.wasm_reload_count() >= PLUGIN_COUNT as u64,
        "expected at least {PLUGIN_COUNT} reloads, got {}",
        runtime.wasm_reload_count()
    );

    // Rapid same-path writes coalesce cleanly to the latest revision (rev 4).
    let v3_bytes = build_static_wasm(&encode_postcard(&RevPayload { rev: 3 }).unwrap());
    let v4_bytes = build_static_wasm(&encode_postcard(&RevPayload { rev: 4 }).unwrap());
    std::fs::write(&wasm_paths[0], &v3_bytes).unwrap();
    std::fs::write(&wasm_paths[0], &v4_bytes).unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && read_rev(&runtime, &wasm_paths[0]) != 4 {
        tokio::select! {
            () = runtime.next_watch_event(&logger) => {}
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    assert_eq!(read_rev(&runtime, &wasm_paths[0]), 4);

    // Removing all plugins from cordis.yml must release the shared directory watcher (refcount -> 0).
    std::fs::write(&config_path, "[]\n").unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && runtime.watched_wasm_count() > 0 {
        tokio::select! {
            () = runtime.next_watch_event(&logger) => {}
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    assert_eq!(runtime.watched_wasm_count(), 0);
    assert_eq!(
        runtime.watched_dir_count(),
        0,
        "shared directory watcher must be disposed once the last plugin in that directory is removed"
    );

    runtime.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_env_map_and_per_plugin_env_isolation_without_process_mutation() {
    use cordis_wasm_host::encode_postcard;
    use std::collections::BTreeMap;

    let ws = TempWorkspace::new("explicit-env-isolation");
    std::fs::write(ws.path().join("cordis.yml"), "[]\n").unwrap();

    let key_a = "CORDIS_EXPLICIT_MAP_SECRET_A";
    let key_b = "CORDIS_EXPLICIT_MAP_SECRET_B";
    assert!(
        std::env::var(key_a).is_err(),
        "test precondition: {key_a} must not exist in process env"
    );

    let plugin_a_wasm = ws.path().join("plugin_a.wasm");
    let req_a = cordis_wasm_host::EnvGetRequest {
        key: key_a.to_owned(),
    };
    std::fs::write(
        &plugin_a_wasm,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_ENV,
            "get",
            &encode_postcard(&req_a).unwrap(),
        ),
    )
    .unwrap();

    let manifest_a = cordis_wasm_host::WasmPluginManifest::new("plugin-a")
        .with_inject(vec!["env".to_owned()])
        .with_allowed_env(vec![key_a.to_owned()]);
    std::fs::write(
        ws.path().join("plugin_a.manifest.json"),
        serde_json::to_string(&manifest_a).unwrap(),
    )
    .unwrap();

    let manifest_b = cordis_wasm_host::WasmPluginManifest::new("plugin-b")
        .with_inject(vec!["env".to_owned()])
        .with_allowed_env(vec![key_b.to_owned()]);
    std::fs::write(
        ws.path().join("plugin_b.manifest.json"),
        serde_json::to_string(&manifest_b).unwrap(),
    )
    .unwrap();

    let mut env_map = BTreeMap::new();
    env_map.insert(key_a.to_owned(), "alpha-value".to_owned());
    env_map.insert(key_b.to_owned(), "beta-value".to_owned());

    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("env-isolation");

    // Plugin A reads key_a from explicit env_map without mutating std::env.
    let cfg_a = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./plugin_a.wasm".to_owned()],
        wasm_manifests: vec!["./plugin_a.manifest.json".to_owned()],
        wasm_inject: vec!["env".to_owned()],
        env_allow: vec![key_a.to_owned(), key_b.to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let rt_a = NativeRuntime::boot_with_options(&cfg_a, &logger, Some(&env_map), &[])
        .await
        .expect("plugin A should read key_a from explicit env_map");
    let resp_a: cordis_wasm_host::EnvGetResponse = rt_a.preloaded_plugins()[0]
        .observer
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(resp_a.value.as_deref(), Some("alpha-value"));
    assert!(
        std::env::var(key_a).is_err(),
        "NativeRuntime::boot_with_options must never mutate global process env"
    );
    rt_a.shutdown(None).await;

    // Sibling plugin B (only allowed key_b) requesting key_a must be denied despite host env_allow.
    let cfg_b = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./plugin_a.wasm".to_owned()],
        wasm_manifests: vec!["./plugin_b.manifest.json".to_owned()],
        wasm_inject: vec!["env".to_owned()],
        env_allow: vec![key_a.to_owned(), key_b.to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let err_b = match NativeRuntime::boot_with_options(&cfg_b, &logger, Some(&env_map), &[]).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("plugin B must not be permitted to read key_a");
        }
        Err(err) => err,
    };
    assert!(
        err_b.to_string().contains("allowed_env"),
        "expected per-plugin allowed_env denial for sibling plugin, got: {err_b}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_http_bridge_blocks_file_scheme_and_metadata_ssrf() {
    use cordis_wasm_host::encode_postcard;

    let ws = TempWorkspace::new("http-ssrf-policy");
    std::fs::write(ws.path().join("cordis.yml"), "[]\n").unwrap();

    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("http-ssrf");

    // 1. Reject `file://` scheme (local file read attempt).
    let file_wasm = ws.path().join("file_probe.wasm");
    let file_req = cordis_wasm_host::HttpRpcRequest {
        method: "GET".to_owned(),
        url: "file:///etc/passwd".to_owned(),
        headers: Vec::new(),
        body: Vec::new(),
        timeout_ms: Some(1000),
    };
    std::fs::write(
        &file_wasm,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_HTTP,
            "request",
            &encode_postcard(&file_req).unwrap(),
        ),
    )
    .unwrap();
    let file_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./file_probe.wasm".to_owned()],
        wasm_inject: vec!["http".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let file_err = match NativeRuntime::boot(&file_cfg, &logger).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("file:// scheme must be blocked by SSRF policy");
        }
        Err(err) => err,
    };
    assert!(
        file_err.to_string().contains("forbidden scheme") && file_err.to_string().contains("file"),
        "expected forbidden scheme error for file://, got: {file_err}"
    );

    // 2. Reject cloud metadata link-local IP (169.254.169.254) even if listed in allowed_outbound_hosts.
    let meta_wasm = ws.path().join("meta_probe.wasm");
    let meta_req = cordis_wasm_host::HttpRpcRequest {
        method: "GET".to_owned(),
        url: "http://169.254.169.254/latest/meta-data/".to_owned(),
        headers: Vec::new(),
        body: Vec::new(),
        timeout_ms: Some(1000),
    };
    std::fs::write(
        &meta_wasm,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_HTTP,
            "request",
            &encode_postcard(&meta_req).unwrap(),
        ),
    )
    .unwrap();
    let meta_manifest = cordis_wasm_host::WasmPluginManifest::new("meta-probe")
        .with_inject(vec!["http".to_owned()])
        .with_allowed_outbound_hosts(vec!["169.254.169.254".to_owned()]);
    std::fs::write(
        ws.path().join("meta_probe.manifest.json"),
        serde_json::to_string(&meta_manifest).unwrap(),
    )
    .unwrap();
    let meta_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./meta_probe.wasm".to_owned()],
        wasm_manifests: vec!["./meta_probe.manifest.json".to_owned()],
        wasm_inject: vec!["http".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let meta_err = match NativeRuntime::boot(&meta_cfg, &logger).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("169.254.169.254 metadata endpoint must be blocked by SSRF policy");
        }
        Err(err) => err,
    };
    assert!(
        meta_err.to_string().contains("ssrf protection denied")
            && meta_err.to_string().contains("link-local"),
        "expected link-local SSRF denial for 169.254.169.254, got: {meta_err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_shutdown_delivers_sigterm_and_orders_two_phase_hooks() {
    let ws = TempWorkspace::new("shutdown-hooks");
    let echo_path = ws.path().join("echo.wasm");
    let preload_path = ws.path().join("preload.wasm");
    let config_path = ws.path().join("cordis.yml");

    let preload_meta = BuildMeta {
        tag: "preloaded".to_owned(),
        rev: 2,
    };
    std::fs::write(&echo_path, build_config_echo_wasm()).unwrap();
    std::fs::write(
        &preload_path,
        build_static_wasm(&encode_postcard(&preload_meta).unwrap()),
    )
    .unwrap();
    std::fs::write(
        &config_path,
        "- id: echo\n  name: ./echo.wasm\n  config:\n    greeting: shutdown-test\n",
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

    let canonical_echo = std::fs::canonicalize(&echo_path).unwrap();
    let decl_tracker = runtime
        .include()
        .wasm_plugins()
        .get(&canonical_echo)
        .expect("declarative wasm plugin recorded")
        .observer
        .drop_tracker()
        .clone();
    let preloaded = &runtime.preloaded_plugins()[0];
    let preload_tracker = preloaded.observer.drop_tracker().clone();
    let preloaded_fiber = preloaded.fiber.clone();

    let trace: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));

    let trace_before = std::sync::Arc::clone(&trace);
    let decl_before = decl_tracker.clone();
    let preload_before = preload_tracker.clone();
    let fiber_before = preloaded_fiber.clone();
    runtime
        .ctx()
        .before_shutdown(move |sig| {
            let sig_owned = sig.map(str::to_owned);
            async move {
                assert_eq!(sig_owned.as_deref(), Some("SIGTERM"));
                assert_eq!(
                    fiber_before.state(),
                    FiberState::Active,
                    "preloaded fiber must still be Active during before_shutdown"
                );
                assert!(
                    !preload_before.all_dropped(),
                    "preloaded Wasmtime Store must still be alive during before_shutdown"
                );
                assert!(
                    !decl_before.all_dropped(),
                    "declarative Wasmtime Store must still be alive during before_shutdown"
                );
                trace_before
                    .lock()
                    .unwrap()
                    .push(format!("before:{}", sig_owned.unwrap_or_default()));
                Ok(())
            }
        })
        .expect("register before_shutdown");

    let trace_on = std::sync::Arc::clone(&trace);
    let decl_on = decl_tracker.clone();
    let preload_on = preload_tracker.clone();
    let fiber_on = preloaded_fiber.clone();
    runtime
        .ctx()
        .on_shutdown(move |sig| {
            let sig_owned = sig.map(str::to_owned);
            async move {
                assert_eq!(sig_owned.as_deref(), Some("SIGTERM"));
                assert_eq!(
                    fiber_on.state(),
                    FiberState::Disposed,
                    "preloaded fiber must be Disposed before on_shutdown runs"
                );
                assert!(
                    preload_on.all_dropped(),
                    "preloaded Wasmtime Store must be dropped before on_shutdown runs"
                );
                assert!(
                    decl_on.all_dropped(),
                    "declarative Wasmtime Store must be dropped before on_shutdown runs"
                );
                trace_on
                    .lock()
                    .unwrap()
                    .push(format!("on:{}", sig_owned.unwrap_or_default()));
                Ok(())
            }
        })
        .expect("register on_shutdown");

    runtime
        .shutdown(Some(cordis_cli::SignalKind::SigTerm))
        .await;

    assert_eq!(
        *trace.lock().unwrap(),
        vec!["before:SIGTERM".to_owned(), "on:SIGTERM".to_owned()]
    );
}

#[tokio::test]
async fn native_runtime_mode_overlays_watch_create_edit_and_delete() {
    let ws = TempWorkspace::new("mode-overlay-watch");
    let config_path = ws.path().join("cordis.yml");
    let overlay_path = ws.path().join("cordis.staging.yml");
    std::fs::write(
        &config_path,
        "- id: srv\n  name: \"@cordisjs/http\"\n  config:\n    timeout: 1000\n",
    )
    .unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test");

    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        mode: Some("staging".to_owned()),
        watch: true,
        ..WorkerConfig::default()
    };

    let mut runtime = NativeRuntime::boot(&config, &logger)
        .await
        .expect("runtime should boot with mode");
    assert_eq!(
        runtime.include().effective_tree()[0]
            .get("config")
            .and_then(|c| c.get("timeout")),
        Some(&cordis_config_core::ConfigValue::Int(1000))
    );
    runtime.verify_ledgers().unwrap();

    // 1. Create overlay file on disk -> watcher reconciles automatically.
    std::fs::write(&overlay_path, "- id: srv\n  config:\n    timeout: 2500\n").unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        runtime.next_watch_event(&logger),
    )
    .await
    .expect("create overlay should trigger watch event");
    assert_eq!(
        runtime.include().effective_tree()[0]
            .get("config")
            .and_then(|c| c.get("timeout")),
        Some(&cordis_config_core::ConfigValue::Int(2500))
    );
    runtime.verify_ledgers().unwrap();

    // 2. Edit overlay file -> watcher reconciles automatically.
    std::fs::write(&overlay_path, "- id: srv\n  config:\n    timeout: 4000\n").unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        runtime.next_watch_event(&logger),
    )
    .await
    .expect("edit overlay should trigger watch event");
    assert_eq!(
        runtime.include().effective_tree()[0]
            .get("config")
            .and_then(|c| c.get("timeout")),
        Some(&cordis_config_core::ConfigValue::Int(4000))
    );

    // 3. Delete overlay file -> watcher reconciles back to base value.
    std::fs::remove_file(&overlay_path).unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        runtime.next_watch_event(&logger),
    )
    .await
    .expect("delete overlay should trigger watch event");
    assert_eq!(
        runtime.include().effective_tree()[0]
            .get("config")
            .and_then(|c| c.get("timeout")),
        Some(&cordis_config_core::ConfigValue::Int(1000))
    );
    runtime.verify_ledgers().unwrap();

    runtime.shutdown(None).await;
}

#[cfg(feature = "template")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builtin_template_service_mounts_std_template_and_renders() {
    let ws = TempWorkspace::new("builtin-template-enabled");
    let config_path = ws.path().join("cordis.yml");
    std::fs::write(&config_path, "- id: tpl\n  name: '@cordisjs/template'\n").unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("builtin-template");
    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        ..WorkerConfig::default()
    };

    let runtime = NativeRuntime::boot(&cfg, &logger)
        .await
        .expect("@cordisjs/template should boot cleanly when template feature is enabled");

    let by_type = runtime
        .ctx()
        .get_service::<cordis_template::TemplateService>()
        .expect("@cordisjs/template should provide TemplateService");
    let by_name = runtime
        .ctx()
        .get_named::<cordis_template::TemplateService>(cordis_template::TEMPLATE_SERVICE_NAME)
        .expect("@cordisjs/template should provide std:template");
    assert!(std::ptr::eq(&*by_type, &*by_name));

    by_type
        .register_template("pages/hello.cordis", "<p>Hello {props.name}</p>")
        .expect("register template");
    let mut props = std::collections::HashMap::new();
    props.insert(
        "name".to_owned(),
        cordis_template::TemplateValue::from("Cordis"),
    );
    let rendered = by_type
        .render("pages/hello.cordis", &props)
        .expect("render template");
    assert_eq!(rendered.html, "<p>Hello Cordis</p>");

    runtime.shutdown(None).await;
}

#[cfg(not(feature = "template"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builtin_template_service_reports_feature_disabled_when_template_feature_is_off() {
    let ws = TempWorkspace::new("builtin-template-disabled");
    let config_path = ws.path().join("cordis.yml");
    std::fs::write(&config_path, "- id: tpl\n  name: '@cordisjs/template'\n").unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("builtin-template-disabled");
    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        ..WorkerConfig::default()
    };

    let err = NativeRuntime::boot(&cfg, &logger)
        .await
        .err()
        .expect("@cordisjs/template should fail when template feature is disabled");
    let msg = err.to_string();
    assert!(
        msg.contains("FEATURE_DISABLED") && msg.contains("@cordisjs/template"),
        "expected FEATURE_DISABLED diagnostic for @cordisjs/template, got: {msg}"
    );
}
