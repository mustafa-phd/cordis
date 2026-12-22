use std::time::Duration;

use cordis_cli::{
    BuildRunOptions, DevBuildEvent, DevWatchCoordinator, PluginBuildConfig, SHORTCUT_HELP_HINT,
    ShortcutCommand, format_shortcut_help, parse_shortcut, resolve_plugin_builds,
    spawn_tty_shortcut_listener,
};
use cordis_logger::LoggerService;
use cordis_package_wasm::encode_postcard;

use crate::native_build::{
    RevPayload, TempDir, build_static_component_wasm, write_executable_script,
};

#[test]
fn parse_shortcut_handles_valid_keys_case_whitespace_and_unknown() {
    // Valid lowercase keys
    assert_eq!(parse_shortcut("h"), Some(ShortcutCommand::Help));
    assert_eq!(parse_shortcut("r"), Some(ShortcutCommand::Rebuild));
    assert_eq!(parse_shortcut("u"), Some(ShortcutCommand::Status));
    assert_eq!(parse_shortcut("c"), Some(ShortcutCommand::Clear));
    assert_eq!(parse_shortcut("q"), Some(ShortcutCommand::Quit));

    // Uppercase normalization
    assert_eq!(parse_shortcut("H"), Some(ShortcutCommand::Help));
    assert_eq!(parse_shortcut("R"), Some(ShortcutCommand::Rebuild));
    assert_eq!(parse_shortcut("U"), Some(ShortcutCommand::Status));
    assert_eq!(parse_shortcut("C"), Some(ShortcutCommand::Clear));
    assert_eq!(parse_shortcut("Q"), Some(ShortcutCommand::Quit));

    // Leading/trailing whitespace and newlines
    assert_eq!(parse_shortcut("  r\n"), Some(ShortcutCommand::Rebuild));
    assert_eq!(parse_shortcut("\tH \r\n"), Some(ShortcutCommand::Help));
    assert_eq!(parse_shortcut("  q  "), Some(ShortcutCommand::Quit));

    // Unknown, empty, multi-char, and non-ASCII inputs
    assert_eq!(parse_shortcut(""), None);
    assert_eq!(parse_shortcut("   \n"), None);
    assert_eq!(parse_shortcut("x"), None);
    assert_eq!(parse_shortcut("rr"), None);
    assert_eq!(parse_shortcut("help"), None);
    assert_eq!(parse_shortcut("quit"), None);
    assert_eq!(parse_shortcut("?"), None);
}

#[test]
fn shortcut_help_text_and_hint_are_well_formed() {
    assert_eq!(SHORTCUT_HELP_HINT, "press h + enter to show help");
    let help = format_shortcut_help();
    for key in [
        "r + enter",
        "u + enter",
        "c + enter",
        "h + enter",
        "q + enter",
    ] {
        assert!(help.contains(key), "help text missing `{key}`:\n{help}");
    }
}

#[test]
fn spawn_tty_shortcut_listener_returns_none_when_not_a_tty() {
    // Under `cargo test`, stdin is redirected (not a TTY), so listener must return None
    // instead of spawning a thread that immediately observes EOF.
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        assert!(spawn_tty_shortcut_listener().is_none());
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_coordinator_rebuild_all_clears_debounce_and_rebuilds_all_plugins() {
    let tmp = TempDir::new("rebuild-all");
    let p1_dir = tmp.path().join("plugin-a");
    let p2_dir = tmp.path().join("plugin-b");
    std::fs::create_dir_all(p1_dir.join("src")).unwrap();
    std::fs::create_dir_all(p2_dir.join("src")).unwrap();

    let wasm_ok = build_static_component_wasm(&encode_postcard(&RevPayload { rev: 1 }).unwrap());
    for dir in [&p1_dir, &p2_dir] {
        std::fs::write(dir.join("ok.wasm"), &wasm_ok).unwrap();
        std::fs::write(dir.join("src/lib.rs"), "// source").unwrap();
        let script = dir.join("build.sh");
        write_executable_script(&script, "#!/bin/sh\ncp ok.wasm staged.wasm\n");
    }

    let configs = vec![
        PluginBuildConfig {
            id: Some("plugin-a".to_string()),
            source: "./plugin-a".to_string(),
            toolchain: None,
            world: None,
            sign_key: None,
            watch: Vec::new(),
            watch_ignore: Vec::new(),
            ignore_dirs: Vec::new(),
            watch_extensions: Vec::new(),
            build: vec![p1_dir.join("build.sh").to_string_lossy().into_owned()],
            output: "./dist/plugin-a.wasm".to_string(),
            artifact: Some("./staged.wasm".to_string()),
        },
        PluginBuildConfig {
            id: Some("plugin-b".to_string()),
            source: "./plugin-b".to_string(),
            toolchain: None,
            world: None,
            sign_key: None,
            watch: Vec::new(),
            watch_ignore: Vec::new(),
            ignore_dirs: Vec::new(),
            watch_extensions: Vec::new(),
            build: vec![p2_dir.join("build.sh").to_string_lossy().into_owned()],
            output: "./dist/plugin-b.wasm".to_string(),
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
    let logger = logger_service.logger("test-rebuild-all");

    // Use a very long debounce so notify_path alone wouldn't fire within the test timeout.
    let mut coordinator = DevWatchCoordinator::start(&fs, specs, Duration::from_secs(60)).unwrap();

    // Queue a debounced edit, then immediately call `rebuild_all` (should bypass debounce).
    let lib_a = std::fs::canonicalize(p1_dir.join("src/lib.rs")).unwrap();
    coordinator.notify_path(lib_a);

    let scheduled = coordinator.rebuild_all(&logger);
    assert_eq!(scheduled, 2);

    let mut started = Vec::new();
    let mut succeeded = Vec::new();
    for _ in 0..4 {
        let evt = tokio::time::timeout(Duration::from_secs(5), coordinator.next_event(&logger))
            .await
            .expect("rebuild_all event within timeout");
        match evt {
            DevBuildEvent::Started { plugin_id } => started.push(plugin_id),
            DevBuildEvent::Succeeded(s) => succeeded.push(s.plugin_id),
            other => panic!("unexpected event during rebuild_all: {other:?}"),
        }
    }

    started.sort();
    succeeded.sort();
    assert_eq!(started, vec!["plugin-a", "plugin-b"]);
    assert_eq!(succeeded, vec!["plugin-a", "plugin-b"]);

    coordinator.shutdown().await;
}
