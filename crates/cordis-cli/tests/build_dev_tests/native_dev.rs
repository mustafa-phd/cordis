use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use cordis_cli::*;
use cordis_core::FiberState;
use cordis_fs::CompiledWatchFilter;
use cordis_logger::LoggerService;
use cordis_package_wasm::encode_postcard;

use crate::cli_and_config::args;

use crate::native_build::{
    RevPayload, TempDir, build_static_component_wasm, write_executable_script,
};

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_coordinator_debounces_and_cancels_stale_in_flight_builds() {
    let tmp = TempDir::new("debounce-cancel");
    let src_dir = tmp.path().join("plugin");
    std::fs::create_dir_all(src_dir.join("src")).unwrap();

    let wasm_ok = build_static_component_wasm(&encode_postcard(&RevPayload { rev: 1 }).unwrap());
    std::fs::write(src_dir.join("ok.wasm"), &wasm_ok).unwrap();
    std::fs::write(src_dir.join("src/lib.rs"), "SLOW").unwrap();

    // Helper script sleeps when src/lib.rs contains "SLOW", otherwise copies ok.wasm immediately.
    let builder_script = src_dir.join("mock-build.sh");
    write_executable_script(
        &builder_script,
        r#"#!/bin/sh
if grep -q "SLOW" src/lib.rs; then
  sleep 5
fi
cp ok.wasm staged.wasm
"#,
    );

    let configs = vec![PluginBuildConfig {
        id: Some("demo".to_string()),
        source: "./plugin".to_string(),
        toolchain: None,
        world: None,
        sign_key: None,
        watch: Vec::new(),
        watch_ignore: Vec::new(),
        ignore_dirs: Vec::new(),
        watch_extensions: Vec::new(),
        build: vec![builder_script.to_string_lossy().into_owned()],
        output: "./dist/demo.wasm".to_string(),
        artifact: Some("./staged.wasm".to_string()),
    }];
    let specs = resolve_plugin_builds(&configs, tmp.path(), &BuildRunOptions::default()).unwrap();

    let fs =
        cordis_fs::Fs::with_base_url(url::Url::from_directory_path(tmp.path()).unwrap()).unwrap();
    let _mount = fs
        .mount(
            "file:///",
            std::sync::Arc::new(cordis_fs::local::LocalFs::new()),
        )
        .unwrap();
    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test-dev");

    let mut coordinator =
        DevWatchCoordinator::start(&fs, specs, Duration::from_millis(30)).unwrap();

    // Trigger slow build via rapid duplicate notifications (debounced into 1 build).
    let lib_rs = std::fs::canonicalize(src_dir.join("src/lib.rs")).unwrap();
    coordinator.notify_path(lib_rs.clone());
    coordinator.notify_path(lib_rs.clone());

    let first = tokio::time::timeout(Duration::from_secs(2), coordinator.next_event(&logger))
        .await
        .expect("started event");
    assert_eq!(
        first,
        DevBuildEvent::Started {
            plugin_id: "demo".to_string()
        }
    );

    // Now write fast code and trigger another change while slow build is still in-flight.
    std::fs::write(&lib_rs, "FAST").unwrap();
    coordinator.notify_path(lib_rs);

    let mut saw_cancelled = false;
    let mut saw_succeeded = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline && !(saw_cancelled && saw_succeeded) {
        let ev = tokio::time::timeout(Duration::from_secs(2), coordinator.next_event(&logger))
            .await
            .expect("coordinator event");
        match ev {
            DevBuildEvent::Cancelled { plugin_id } if plugin_id == "demo" => {
                saw_cancelled = true;
            }
            DevBuildEvent::Succeeded(ok) if ok.plugin_id == "demo" => {
                saw_succeeded = true;
            }
            _ => {}
        }
    }

    assert!(
        saw_cancelled,
        "expected stale in-flight build to be cancelled"
    );
    assert!(saw_succeeded, "expected newer build to succeed promptly");
    coordinator.shutdown().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_end_to_end_rebuilds_hot_reloads_and_recovers_from_compile_error() {
    let tmp = TempDir::new("e2e-dev");
    let plugin_dir = tmp.path().join("plugins/counter");
    std::fs::create_dir_all(plugin_dir.join("src")).unwrap();

    let wasm_v1 = build_static_component_wasm(&encode_postcard(&RevPayload { rev: 1 }).unwrap());
    let wasm_v2 = build_static_component_wasm(&encode_postcard(&RevPayload { rev: 2 }).unwrap());
    let wasm_v3 = build_static_component_wasm(&encode_postcard(&RevPayload { rev: 3 }).unwrap());
    std::fs::write(plugin_dir.join("v1.wasm"), &wasm_v1).unwrap();
    std::fs::write(plugin_dir.join("v2.wasm"), &wasm_v2).unwrap();
    std::fs::write(plugin_dir.join("v3.wasm"), &wasm_v3).unwrap();
    std::fs::write(plugin_dir.join("src/lib.rs"), "V1").unwrap();

    let compiler = plugin_dir.join("compile.sh");
    write_executable_script(
        &compiler,
        r#"#!/bin/sh
if grep -q "SYNTAX_ERROR" src/lib.rs; then
  echo 'error: expected `;`, found `}` in src/lib.rs:1:1' >&2
  exit 1
elif grep -q "V3" src/lib.rs; then
  cp v3.wasm staged.wasm
elif grep -q "V2" src/lib.rs; then
  cp v2.wasm staged.wasm
else
  cp v1.wasm staged.wasm
fi
"#,
    );

    let config_path = tmp.path().join("cordis.yml");
    std::fs::write(
        &config_path,
        format!(
            "- id: counter\n  name: ./dist/counter.wasm\n  source: ./plugins/counter\n  artifact: ./staged.wasm\n  output: ./dist/counter.wasm\n  build:\n    - {}\n",
            compiler.to_string_lossy()
        ),
    )
    .unwrap();

    // 1. Initial build
    let specs = cordis_cli::load_plugin_builds_from_file(
        &config_path,
        &BTreeMap::new(),
        &[],
        &BuildRunOptions::default(),
    )
    .expect("load plugin builds");
    assert_eq!(specs.len(), 1);
    let initial = build_all_plugins(&specs, Some(1)).await;
    assert!(initial.is_ok(), "initial build failed: {initial:?}");

    // 2. Boot NativeRuntime in watch mode
    let logger_service = LoggerService::new();
    let logger = logger_service.logger("e2e-dev");
    let worker_cfg = WorkerConfig {
        base_url: Some(tmp.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_string(),
        watch: true,
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let mut runtime = NativeRuntime::boot(&worker_cfg, &logger)
        .await
        .expect("boot NativeRuntime");
    let output_canon = std::fs::canonicalize(tmp.path().join("dist/counter.wasm")).unwrap();

    let active_rev = |rt: &NativeRuntime| -> u32 {
        let obs = rt
            .latest_wasm_observer(&output_canon)
            .expect("tracked wasm observer");
        let payload: RevPayload = obs
            .latest_handle()
            .expect("live wasm handle")
            .decode_init_output()
            .expect("decode postcard rev");
        payload.rev
    };
    assert_eq!(active_rev(&runtime), 1);

    // 3. Attach DevWatchCoordinator
    let mut coordinator =
        DevWatchCoordinator::start(runtime.fs(), specs, Duration::from_millis(40))
            .expect("start source watch coordinator");
    assert_eq!(coordinator.watched_count(), 1);
    coordinator.wait_ready().await;

    // Helper to drive both NativeRuntime and DevWatchCoordinator until a condition holds.
    let lib_rs = std::fs::canonicalize(plugin_dir.join("src/lib.rs")).unwrap();

    // 4. Edit source to V2 -> automatic rebuild + Wasmtime hot reload!
    std::fs::write(&lib_rs, "V2").unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && active_rev(&runtime) != 2 {
        tokio::select! {
            () = runtime.next_watch_event(&logger) => {}
            _ = coordinator.next_event(&logger) => {}
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    assert_eq!(active_rev(&runtime), 2, "expected hot reload to rev 2");
    assert!(runtime.wasm_reload_count() >= 1);

    // 5. Introduce Rust syntax error -> build fails cleanly, NativeRuntime stays alive with rev 2!
    std::fs::write(&lib_rs, "SYNTAX_ERROR").unwrap();
    let mut saw_compile_error = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && !saw_compile_error {
        tokio::select! {
            () = runtime.next_watch_event(&logger) => {}
            ev = coordinator.next_event(&logger) => {
                if let DevBuildEvent::Failed { plugin_id, error } = ev {
                    assert_eq!(plugin_id, "counter");
                    assert!(error.to_string().contains("expected `;`"));
                    saw_compile_error = true;
                }
            }
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    assert!(
        saw_compile_error,
        "expected DevBuildEvent::Failed on syntax error"
    );
    assert_eq!(
        active_rev(&runtime),
        2,
        "previous Wasmtime fiber must remain active on compile failure"
    );
    assert_eq!(
        runtime.include().children()[0].1.state(),
        FiberState::Active
    );

    // 6. Fix syntax error (V3) -> clean rebuild + Wasmtime hot reload to rev 3!
    std::fs::write(&lib_rs, "V3").unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && active_rev(&runtime) != 3 {
        tokio::select! {
            () = runtime.next_watch_event(&logger) => {}
            _ = coordinator.next_event(&logger) => {}
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    assert_eq!(
        active_rev(&runtime),
        3,
        "expected clean recovery hot reload to rev 3"
    );

    coordinator.shutdown().await;
    runtime.shutdown(None).await;
}

#[test]
fn cli_parses_sign_key_flag_for_build_and_dev() {
    let build_cmd = parse_args(
        &args(&["build", "--release", "--sign-key", "./keys/dev.key"]),
        WorkerConfig::default(),
        false,
    )
    .expect("parse build --sign-key");
    match build_cmd {
        CliAction::Build(opts) => {
            assert!(opts.release);
            assert_eq!(opts.sign_key.as_deref(), Some("./keys/dev.key"));
        }
        other => panic!("expected Build action, got: {other:?}"),
    }

    let dev_cmd = parse_args(
        &args(&["dev", "--sign-key", "./keys/dev.key"]),
        WorkerConfig::default(),
        false,
    )
    .expect("parse dev --sign-key");
    match dev_cmd {
        CliAction::Dev(opts) => {
            assert_eq!(opts.sign_key.as_deref(), Some("./keys/dev.key"));
        }
        other => panic!("expected Dev action, got: {other:?}"),
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_ephemeral_ml_dsa_65_signing_boots_and_hot_reloads_without_allow_unsigned_wasm() {
    let tmp = TempDir::new("e2e-ephemeral-signing");
    let plugin_dir = tmp.path().join("plugin");
    std::fs::create_dir_all(plugin_dir.join("src")).unwrap();

    let wasm_v1 = build_static_component_wasm(&encode_postcard(&RevPayload { rev: 1 }).unwrap());
    let wasm_v2 = build_static_component_wasm(&encode_postcard(&RevPayload { rev: 2 }).unwrap());
    std::fs::write(plugin_dir.join("v1.wasm"), &wasm_v1).unwrap();
    std::fs::write(plugin_dir.join("v2.wasm"), &wasm_v2).unwrap();
    std::fs::write(plugin_dir.join("src/lib.rs"), "V1").unwrap();

    let builder_script = plugin_dir.join("build.sh");
    write_executable_script(
        &builder_script,
        r#"#!/bin/sh
if grep -q "V2" src/lib.rs; then
  cp v2.wasm staged.wasm
else
  cp v1.wasm staged.wasm
fi
"#,
    );

    let config_yml = format!(
        r#"- id: counter
  name: ./dist/counter.wasm
  source: ./plugin
  build:
    - "{}"
  artifact: ./staged.wasm
"#,
        builder_script.display()
    );
    std::fs::write(tmp.path().join("cordis.yml"), &config_yml).unwrap();

    // 1. Resolve ephemeral dev signing session (zero flags: no --allow-unsigned-wasm, no --sign-key, no --trust-key).
    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("e2e-dev-signed");
    let dev_opts = match parse_args(&args(&["dev"]), WorkerConfig::default(), false).unwrap() {
        CliAction::Dev(opts) => opts,
        other => panic!("expected Dev action, got: {other:?}"),
    };
    let (sign_key, extra_trust_keys) = cordis_cli::resolve_dev_signing_session(&dev_opts, &logger)
        .expect("resolve ephemeral dev signing session");
    assert!(sign_key.is_some(), "ephemeral keypair must be generated");
    assert_eq!(extra_trust_keys.len(), 1);

    // 2. Initial signed build writes `.wasm` and `.wasm.sig` sidecar.
    let specs = cordis_cli::load_plugin_builds_from_file(
        &tmp.path().join("cordis.yml"),
        &BTreeMap::new(),
        &[],
        &BuildRunOptions::default(),
    )
    .unwrap();
    let summary =
        cordis_cli::build_all_plugins_with_signing(&specs, Some(1), sign_key.clone()).await;
    assert!(summary.is_ok(), "signed build must succeed");

    let output_wasm = tmp.path().join("dist/counter.wasm");
    let output_sig = cordis_package_wasm::WasmSignatureEnvelope::sidecar_path_for(&output_wasm);
    assert!(output_wasm.exists(), "output .wasm must exist");
    assert!(output_sig.exists(), "detached .wasm.sig sidecar must exist");

    // Verify signature envelope decodes cleanly and matches the ephemeral key_id.
    let sig_bytes = std::fs::read(&output_sig).unwrap();
    let envelope = cordis_package_wasm::WasmSignatureEnvelope::from_postcard(&sig_bytes)
        .expect("valid postcard WasmSignatureEnvelope");
    assert_eq!(
        envelope.key_id,
        extra_trust_keys[0].key_id(),
        "detached signature must reference the ephemeral public key ID"
    );

    // 3. Boot NativeRuntime WITHOUT `--allow-unsigned-wasm`, trusting only the in-memory ephemeral key.
    let worker_cfg = WorkerConfig {
        base_url: Some(tmp.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_string(),
        watch: true,
        allow_unsigned_wasm: false,
        ..WorkerConfig::default()
    };
    let mut runtime =
        NativeRuntime::boot_with_options(&worker_cfg, &logger, None, &extra_trust_keys)
            .await
            .expect("signed dev plugin must boot without --allow-unsigned-wasm");
    let output_canon = std::fs::canonicalize(&output_wasm).unwrap();

    let active_rev = |rt: &NativeRuntime| -> u32 {
        let obs = rt
            .latest_wasm_observer(&output_canon)
            .expect("tracked wasm observer");
        let payload: RevPayload = obs
            .latest_handle()
            .expect("live wasm handle")
            .decode_init_output()
            .expect("decode postcard rev");
        payload.rev
    };
    assert_eq!(active_rev(&runtime), 1);

    // 4. Watch rebuild with ephemeral signing atomically updates `.wasm.sig` before `.wasm` -> clean hot reload!
    let mut coordinator = DevWatchCoordinator::start_with_signing(
        runtime.fs(),
        specs,
        Duration::from_millis(40),
        sign_key.clone(),
    )
    .expect("start signed dev watch coordinator");
    coordinator.wait_ready().await;

    let lib_rs = std::fs::canonicalize(plugin_dir.join("src/lib.rs")).unwrap();
    std::fs::write(&lib_rs, "V2").unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && active_rev(&runtime) != 2 {
        tokio::select! {
            () = runtime.next_watch_event(&logger) => {}
            _ = coordinator.next_event(&logger) => {}
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    assert_eq!(
        active_rev(&runtime),
        2,
        "signed watch rebuild must hot-reload cleanly under strict ML-DSA-65 verification"
    );

    coordinator.shutdown().await;
    runtime.shutdown(None).await;
}

#[test]
fn glob_matcher_watch_ignore_prunes_directories_and_matches_custom_extensions() {
    let mut exts = HashSet::new();
    exts.insert(cordis_cli::normalize_watch_extension(".WIT").unwrap());
    exts.insert(cordis_cli::normalize_watch_extension("  ..TOML ").unwrap());
    // Even if `.wasm` is explicitly added, `.wasm` outputs must remain excluded.
    exts.insert(cordis_cli::normalize_watch_extension(".WASM").unwrap());

    let ignore_patterns = vec![
        "node_modules".to_string(),
        "dist/".to_string(),
        "src/generated".to_string(),
        "**/*.gen.rs".to_string(),
        "**/*.{log,tmp}".to_string(),
    ];

    let filter = cordis_cli::try_source_watch_filter(HashSet::new(), &ignore_patterns, exts)
        .expect("compile watch filter");
    let compiled = CompiledWatchFilter::compile(&filter).expect("compile predicate");

    // Bare directory ignores prune the directory itself and all descendants (root and nested).
    assert!(!compiled.matches("node_modules", true));
    assert!(!compiled.matches("node_modules/pkg/lib.rs", false));
    assert!(!compiled.matches("packages/sub/node_modules", true));
    assert!(!compiled.matches("packages/sub/node_modules/a.rs", false));
    assert!(!compiled.matches("dist", true));
    assert!(!compiled.matches("dist/bundle.rs", false));
    assert!(!compiled.matches("src/generated", true));
    assert!(!compiled.matches("src/generated/bindings.rs", false));

    // Prefix-similar directory names are not falsely pruned.
    assert!(compiled.matches("node_modules_extra", true));
    assert!(compiled.matches("node_modules_extra/lib.rs", false));

    // Glob ignores reject matching files.
    assert!(!compiled.matches("src/schema.gen.rs", false));
    assert!(!compiled.matches("nested/debug.log", false));
    assert!(!compiled.matches("scratch.tmp", false));

    // Default excludes (target, .git, .wasm) remain active even when wasm is in watch_extensions.
    assert!(!compiled.matches("target", true));
    assert!(!compiled.matches("target/debug/plugin.rs", false));
    assert!(!compiled.matches(".git", true));
    assert!(!compiled.matches(".git/HEAD", false));
    assert!(!compiled.matches("out.wasm", false));
    assert!(!compiled.matches("src/plugin.WASM", false));

    // Default Rust/Cargo watches and O(1) custom extensions (case-insensitive) match.
    assert!(compiled.matches("src/lib.rs", false));
    assert!(compiled.matches("Cargo.toml", false));
    assert!(compiled.matches("Cargo.lock", false));
    assert!(compiled.matches("wit/world.wit", false));
    assert!(compiled.matches("wit/WORLD.WIT", false));
    assert!(compiled.matches("config/settings.toml", false));
    assert!(compiled.matches("config/SETTINGS.TOML", false));
    assert!(!compiled.matches("README.md", false));
}

#[test]
fn resolve_plugin_builds_merges_config_and_cli_watch_filters() {
    let tmp = TempDir::new("merge-watch-filters");
    std::fs::create_dir_all(tmp.path().join("plugin/src")).unwrap();

    let configs = vec![PluginBuildConfig {
        id: Some("merged".to_string()),
        source: "./plugin".to_string(),
        toolchain: None,
        world: None,
        sign_key: None,
        watch: Vec::new(),
        watch_ignore: vec!["node_modules".to_string(), "dist".to_string()],
        ignore_dirs: Vec::new(),
        watch_extensions: vec![".WIT".to_string()],
        build: Vec::new(),
        output: "./out/merged.wasm".to_string(),
        artifact: None,
    }];
    let run_opts = BuildRunOptions {
        watch_ignore: vec!["dist".to_string(), "**/*.gen.rs".to_string()],
        watch_extensions: vec!["toml".to_string(), "wit".to_string()],
        ..BuildRunOptions::default()
    };

    let specs = resolve_plugin_builds(&configs, tmp.path(), &run_opts).expect("resolve builds");
    assert_eq!(specs.len(), 1);
    assert_eq!(
        specs[0].watch_ignore,
        vec![
            "node_modules".to_string(),
            "dist".to_string(),
            "**/*.gen.rs".to_string(),
        ]
    );
    assert!(specs[0].watch_extensions.contains("wit"));
    assert!(specs[0].watch_extensions.contains("toml"));
    assert_eq!(specs[0].watch_extensions.len(), 2);

    let index = SourceWatchIndex::from_specs(&specs);
    assert_eq!(
        index.watch_ignore_for(&specs[0].source_dir),
        specs[0].watch_ignore.as_slice()
    );
    assert_eq!(
        index.watch_extensions_for(&specs[0].source_dir),
        Some(&specs[0].watch_extensions)
    );
}

#[test]
fn invalid_watch_ignore_glob_reports_config_error_before_starting_watchers() {
    let tmp = TempDir::new("invalid-glob");
    let plugin_dir = tmp.path().join("plugin");
    std::fs::create_dir_all(plugin_dir.join("src")).unwrap();

    // Exceeds MAX_BRACE_DEPTH (16) in cordis_fs::GlobMatcher::try_new.
    let deep_braces = format!("{}a{}", "{".repeat(20), "}".repeat(20));
    let err = cordis_cli::try_source_watch_filter(
        HashSet::new(),
        std::slice::from_ref(&deep_braces),
        HashSet::new(),
    )
    .expect_err("deep brace glob must fail");
    assert!(
        matches!(err, BuildError::Config(ref msg) if msg.contains("watch_ignore")),
        "expected BuildError::Config for invalid glob, got: {err:?}"
    );

    // Exceeds MAX_PATTERN_BYTES (4096) via DevWatchCoordinator::start_with_signing.
    let oversized = "a".repeat(5000);
    let configs = vec![PluginBuildConfig {
        id: Some("bad-glob".to_string()),
        source: "./plugin".to_string(),
        toolchain: None,
        world: None,
        sign_key: None,
        watch: Vec::new(),
        watch_ignore: vec![oversized],
        ignore_dirs: Vec::new(),
        watch_extensions: Vec::new(),
        build: Vec::new(),
        output: "./dist/bad.wasm".to_string(),
        artifact: None,
    }];
    let specs = resolve_plugin_builds(&configs, tmp.path(), &BuildRunOptions::default())
        .expect("resolve builds");

    let fs =
        cordis_fs::Fs::with_base_url(url::Url::from_directory_path(tmp.path()).unwrap()).unwrap();
    let _mount = fs
        .mount(
            "file:///",
            std::sync::Arc::new(cordis_fs::local::LocalFs::new()),
        )
        .unwrap();

    let err = match DevWatchCoordinator::start_with_signing(
        &fs,
        specs,
        Duration::from_millis(50),
        None,
    ) {
        Ok(_) => panic!("invalid glob must fail before starting watchers"),
        Err(err) => err,
    };
    assert!(
        matches!(err, BuildError::Config(ref msg) if msg.contains("watch_ignore")),
        "expected BuildError::Config from DevWatchCoordinator::start_with_signing, got: {err:?}"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dev_coordinator_enforces_jobs_semaphore_for_shared_edits_and_rebuild_all() {
    let tmp = TempDir::new("dev-jobs-semaphore");
    let shared_dir = tmp.path().join("shared");
    let active_dir = tmp.path().join("active");
    let peak_file = tmp.path().join("peak.txt");
    std::fs::create_dir_all(&shared_dir).unwrap();
    std::fs::create_dir_all(&active_dir).unwrap();
    std::fs::write(shared_dir.join("common.rs"), "pub const V: u32 = 1;\n").unwrap();
    std::fs::write(&peak_file, "0\n").unwrap();

    let wasm_ok = build_static_component_wasm(&encode_postcard(&RevPayload { rev: 1 }).unwrap());

    // Script atomically records active process count using `mkdir` lock directory.
    let lock_dir = tmp.path().join("count.lock");
    let builder_script = tmp.path().join("bounded-build.sh");
    write_executable_script(
        &builder_script,
        &format!(
            r#"#!/bin/sh
set -eu
PLUGIN_ID="$1"
ACTIVE_DIR="{active}"
LOCK_DIR="{lock}"
PEAK_FILE="{peak}"

acquire_lock() {{
  while ! mkdir "$LOCK_DIR" 2>/dev/null; do :; done
}}
release_lock() {{
  rmdir "$LOCK_DIR" 2>/dev/null || true
}}

acquire_lock
touch "$ACTIVE_DIR/$PLUGIN_ID.$$"
CUR=$(ls -1 "$ACTIVE_DIR" | wc -l | tr -d ' ')
PEAK=$(cat "$PEAK_FILE" 2>/dev/null || echo 0)
if [ "$CUR" -gt "$PEAK" ]; then
  printf '%s\n' "$CUR" > "$PEAK_FILE"
fi
release_lock

sleep 0.12
cp ok.wasm staged.wasm

acquire_lock
rm -f "$ACTIVE_DIR/$PLUGIN_ID.$$"
release_lock
"#,
            active = active_dir.display(),
            lock = lock_dir.display(),
            peak = peak_file.display(),
        ),
    );

    const PLUGIN_COUNT: usize = 8;
    let mut configs = Vec::with_capacity(PLUGIN_COUNT);
    for idx in 0..PLUGIN_COUNT {
        let plugin_id = format!("p{idx}");
        let plugin_dir = tmp.path().join(&plugin_id);
        std::fs::create_dir_all(plugin_dir.join("src")).unwrap();
        std::fs::write(plugin_dir.join("ok.wasm"), &wasm_ok).unwrap();
        std::fs::write(plugin_dir.join("src/lib.rs"), "pub fn f() {}\n").unwrap();

        configs.push(PluginBuildConfig {
            id: Some(plugin_id.clone()),
            source: format!("./{plugin_id}"),
            toolchain: None,
            world: None,
            sign_key: None,
            watch: vec!["../shared/common.rs".to_string()],
            watch_ignore: Vec::new(),
            ignore_dirs: Vec::new(),
            watch_extensions: Vec::new(),
            build: vec![builder_script.to_string_lossy().into_owned(), plugin_id],
            output: format!("./dist/p{idx}.wasm"),
            artifact: Some("./staged.wasm".to_string()),
        });
    }

    let specs = resolve_plugin_builds(&configs, tmp.path(), &BuildRunOptions::default()).unwrap();
    let fs =
        cordis_fs::Fs::with_base_url(url::Url::from_directory_path(tmp.path()).unwrap()).unwrap();
    let _mount = fs
        .mount(
            "file:///",
            std::sync::Arc::new(cordis_fs::local::LocalFs::new()),
        )
        .unwrap();
    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test-jobs-semaphore");

    let mut coordinator = DevWatchCoordinator::start_with_signing_and_jobs(
        &fs,
        specs,
        Duration::from_millis(20),
        None,
        Some(2),
    )
    .expect("start bounded coordinator");

    // 1. Shared-edit flush affecting all 8 plugins must cap concurrency at 2.
    let shared_file = std::fs::canonicalize(shared_dir.join("common.rs")).unwrap();
    coordinator.notify_path(shared_file);

    let mut succeeded = HashSet::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline && succeeded.len() < PLUGIN_COUNT {
        let ev = tokio::time::timeout(Duration::from_secs(5), coordinator.next_event(&logger))
            .await
            .expect("shared-edit event");
        if let DevBuildEvent::Succeeded(ok) = ev {
            succeeded.insert(ok.plugin_id);
        }
    }
    assert_eq!(succeeded.len(), PLUGIN_COUNT);
    let shared_peak: usize = std::fs::read_to_string(&peak_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        (1..=2).contains(&shared_peak),
        "shared-edit peak concurrency must be bounded by jobs=2, got {shared_peak}"
    );

    // 2. Manual `rebuild_all` across all 8 plugins must also cap concurrency at 2.
    std::fs::write(&peak_file, "0\n").unwrap();
    assert_eq!(coordinator.rebuild_all(&logger), PLUGIN_COUNT);
    succeeded.clear();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline && succeeded.len() < PLUGIN_COUNT {
        let ev = tokio::time::timeout(Duration::from_secs(5), coordinator.next_event(&logger))
            .await
            .expect("rebuild_all event");
        if let DevBuildEvent::Succeeded(ok) = ev {
            succeeded.insert(ok.plugin_id);
        }
    }
    assert_eq!(succeeded.len(), PLUGIN_COUNT);
    let rebuild_peak: usize = std::fs::read_to_string(&peak_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        (1..=2).contains(&rebuild_peak),
        "rebuild_all peak concurrency must be bounded by jobs=2, got {rebuild_peak}"
    );

    coordinator.shutdown().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_coordinator_aborting_permit_waiting_task_never_spawns_stale_process_or_leaks_permits()
{
    let tmp = TempDir::new("dev-permit-cancel");
    let wasm_ok = build_static_component_wasm(&encode_postcard(&RevPayload { rev: 1 }).unwrap());

    let p0_dir = tmp.path().join("p0");
    let p1_dir = tmp.path().join("p1");
    let p2_dir = tmp.path().join("p2");
    for d in [&p0_dir, &p1_dir, &p2_dir] {
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::write(d.join("ok.wasm"), &wasm_ok).unwrap();
    }
    std::fs::write(p0_dir.join("src/lib.rs"), "V1").unwrap();
    std::fs::write(p1_dir.join("src/lib.rs"), "STALE").unwrap();
    std::fs::write(p2_dir.join("src/lib.rs"), "V1").unwrap();

    let p0_started = tmp.path().join("p0.started");
    let p0_release = tmp.path().join("p0.release");
    let p1_stale_marker = tmp.path().join("p1.stale.ran");

    let p0_script = p0_dir.join("build.sh");
    write_executable_script(
        &p0_script,
        &format!(
            r#"#!/bin/sh
set -eu
touch "{started}"
while [ ! -f "{release}" ]; do
  sleep 0.02
done
cp ok.wasm staged.wasm
"#,
            started = p0_started.display(),
            release = p0_release.display(),
        ),
    );

    let p1_script = p1_dir.join("build.sh");
    write_executable_script(
        &p1_script,
        &format!(
            r#"#!/bin/sh
set -eu
if grep -q "STALE" src/lib.rs; then
  touch "{stale}"
fi
cp ok.wasm staged.wasm
"#,
            stale = p1_stale_marker.display(),
        ),
    );

    let p2_script = p2_dir.join("build.sh");
    write_executable_script(
        &p2_script,
        r#"#!/bin/sh
set -eu
cp ok.wasm staged.wasm
"#,
    );

    let configs = vec![
        PluginBuildConfig {
            id: Some("p0".to_string()),
            source: "./p0".to_string(),
            toolchain: None,
            world: None,
            sign_key: None,
            watch: Vec::new(),
            watch_ignore: Vec::new(),
            ignore_dirs: Vec::new(),
            watch_extensions: Vec::new(),
            build: vec![p0_script.to_string_lossy().into_owned()],
            output: "./dist/p0.wasm".to_string(),
            artifact: Some("./staged.wasm".to_string()),
        },
        PluginBuildConfig {
            id: Some("p1".to_string()),
            source: "./p1".to_string(),
            toolchain: None,
            world: None,
            sign_key: None,
            watch: Vec::new(),
            watch_ignore: Vec::new(),
            ignore_dirs: Vec::new(),
            watch_extensions: Vec::new(),
            build: vec![p1_script.to_string_lossy().into_owned()],
            output: "./dist/p1.wasm".to_string(),
            artifact: Some("./staged.wasm".to_string()),
        },
        PluginBuildConfig {
            id: Some("p2".to_string()),
            source: "./p2".to_string(),
            toolchain: None,
            world: None,
            sign_key: None,
            watch: Vec::new(),
            watch_ignore: Vec::new(),
            ignore_dirs: Vec::new(),
            watch_extensions: Vec::new(),
            build: vec![p2_script.to_string_lossy().into_owned()],
            output: "./dist/p2.wasm".to_string(),
            artifact: Some("./staged.wasm".to_string()),
        },
    ];
    let specs = resolve_plugin_builds(&configs, tmp.path(), &BuildRunOptions::default()).unwrap();
    let fs =
        cordis_fs::Fs::with_base_url(url::Url::from_directory_path(tmp.path()).unwrap()).unwrap();
    let _mount = fs
        .mount(
            "file:///",
            std::sync::Arc::new(cordis_fs::local::LocalFs::new()),
        )
        .unwrap();
    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test-permit-cancel");

    // jobs=1: p0 holds the sole permit while p1 and p2 wait on the semaphore.
    let mut coordinator = DevWatchCoordinator::start_with_signing_and_jobs(
        &fs,
        specs,
        Duration::from_millis(20),
        None,
        Some(1),
    )
    .expect("start single-job coordinator");

    // 1. Trigger p0 first and wait until its subprocess is running (holding the sole permit).
    let p0_lib = std::fs::canonicalize(p0_dir.join("src/lib.rs")).unwrap();
    let p1_lib = std::fs::canonicalize(p1_dir.join("src/lib.rs")).unwrap();
    let p2_lib = std::fs::canonicalize(p2_dir.join("src/lib.rs")).unwrap();

    coordinator.notify_path(p0_lib);
    let p0_start_ev = tokio::time::timeout(Duration::from_secs(2), coordinator.next_event(&logger))
        .await
        .expect("p0 started event");
    assert_eq!(
        p0_start_ev,
        DevBuildEvent::Started {
            plugin_id: "p0".to_string()
        }
    );

    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !p0_started.exists() && tokio::time::Instant::now() < wait_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        p0_started.exists(),
        "p0 should have acquired the sole permit"
    );

    // 2. Schedule p1 and p2; both tasks must wait on the semaphore while p0 holds the permit.
    coordinator.notify_path(p1_lib.clone());
    coordinator.notify_path(p2_lib);
    for expected in ["p1", "p2"] {
        let ev = tokio::time::timeout(Duration::from_secs(2), coordinator.next_event(&logger))
            .await
            .expect("queued started event");
        assert_eq!(
            ev,
            DevBuildEvent::Started {
                plugin_id: expected.to_string()
            }
        );
    }

    // 3. Edit p1 while its task is still waiting on the semaphore -> aborts the waiting task.
    std::fs::write(&p1_lib, "FRESH").unwrap();
    coordinator.notify_path(p1_lib);

    let cancel_ev = tokio::time::timeout(Duration::from_secs(2), coordinator.next_event(&logger))
        .await
        .expect("cancelled event");
    assert_eq!(
        cancel_ev,
        DevBuildEvent::Cancelled {
            plugin_id: "p1".to_string()
        }
    );

    // Release p0 so remaining builds (p2 and fresh p1) proceed; if a permit leaked, they would deadlock.
    std::fs::write(&p0_release, "go").unwrap();

    let mut succeeded = HashSet::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && succeeded.len() < 3 {
        let ev = tokio::time::timeout(Duration::from_secs(3), coordinator.next_event(&logger))
            .await
            .expect("completion event");
        if let DevBuildEvent::Succeeded(ok) = ev {
            succeeded.insert(ok.plugin_id);
        }
    }
    assert_eq!(
        succeeded.len(),
        3,
        "all 3 plugins should complete without leaked permits"
    );
    assert!(
        !p1_stale_marker.exists(),
        "aborted permit-waiting task must never spawn a stale compiler process"
    );

    coordinator.shutdown().await;
}
