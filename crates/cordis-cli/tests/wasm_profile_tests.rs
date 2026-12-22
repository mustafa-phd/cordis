use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_cli::{ArgvInput, CliAction, NativeRuntime, WorkerConfig, build_cli};
use cordis_logger::LoggerService;
use cordis_package_wasm::{
    WasmResourceLimits, WasmResourceProfile, decode_postcard, encode_postcard,
};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-cli-wasm-profile-{prefix}-{}-{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_parses_wasm_profile_flag_for_run_and_dev_and_rejects_invalid() {
    for (subcmd, raw, expected) in [
        ("run", "minimal", WasmResourceProfile::Minimal),
        ("run", "standard", WasmResourceProfile::Standard),
        ("run", "POLYGLOT", WasmResourceProfile::Polyglot),
        ("dev", "polyglot", WasmResourceProfile::Polyglot),
    ] {
        let (cli, slot) = build_cli(WorkerConfig::default(), false);
        let mut argv = ArgvInput::new([subcmd, "--wasm-profile", raw]);
        cli.execute(&mut argv).unwrap_or_else(|err| {
            panic!("expected `{subcmd} --wasm-profile {raw}` to parse: {err}")
        });
        let action = slot
            .lock()
            .unwrap()
            .take()
            .expect("action must be recorded");
        match action {
            CliAction::Run(opts) => assert_eq!(opts.config.wasm_profile, expected),
            CliAction::Dev(opts) => assert_eq!(opts.config.wasm_profile, expected),
            other => panic!("unexpected action: {other:?}"),
        }
    }

    let (cli, _slot) = build_cli(WorkerConfig::default(), false);
    let mut bad_argv = ArgvInput::new(["run", "--wasm-profile", "turbo"]);
    let err = cli
        .execute(&mut bad_argv)
        .expect_err("invalid --wasm-profile must be rejected");
    assert!(
        err.to_string().contains("invalid wasm resource profile"),
        "unexpected error: {err}"
    );
}

#[test]
fn worker_config_postcard_roundtrip_preserves_wasm_profile() {
    let config = WorkerConfig {
        wasm_profile: WasmResourceProfile::Polyglot,
        ..WorkerConfig::default()
    };
    let bytes = encode_postcard(&config).unwrap();
    let decoded: WorkerConfig = decode_postcard(&bytes).unwrap();
    assert_eq!(decoded.wasm_profile, WasmResourceProfile::Polyglot);
}

#[tokio::test]
async fn native_runtime_boot_propagates_wasm_profile_to_loader() {
    let dir = make_temp_dir("boot");
    let cfg_path = dir.join("cordis.yml");
    std::fs::write(&cfg_path, "[]\n").unwrap();
    let base_url = format!("file://{}/", dir.display());
    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("test");

    for profile in [
        WasmResourceProfile::Minimal,
        WasmResourceProfile::Standard,
        WasmResourceProfile::Polyglot,
    ] {
        let config = WorkerConfig {
            base_url: Some(base_url.clone()),
            path: "./cordis.yml".to_string(),
            wasm_profile: profile,
            ..WorkerConfig::default()
        };
        let runtime = NativeRuntime::boot(&config, &logger)
            .await
            .unwrap_or_else(|err| panic!("NativeRuntime::boot failed for {profile}: {err}"));
        assert_eq!(
            runtime.wasm_loader().limits(),
            &WasmResourceLimits::from_profile(profile)
        );
        runtime.shutdown(None).await;
    }

    let _ = std::fs::remove_dir_all(&dir);
}
