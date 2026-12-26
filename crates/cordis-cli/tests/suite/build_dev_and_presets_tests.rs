#![allow(unused_imports)]

use crate::common::wasm_helpers::build_static_plugin_wasm;
use crate::common::{TestProject, assert_err_contains, build_opts, dev_opts, doctor_opts, no_env_opts, sv};
use cordis_cli::{
  BUILTIN_TEMPLATES, BuildOptions, BuildRunOptions, BuiltinTemplate, CANONICAL_CORDIS_PLUGIN_WIT, CANONICAL_WASI_HTTP_PROXY_WIT, CheckStatus, CliAction, CliOutputOptions, ComponentMap, DevExec,
  DevOptions, DevShortcut, DoctorOptions, EnvLoadOptions, Include, IncludeConfig, KeygenOptions, PluginBuildConfig, PluginBuildOutcome, PluginToolchain, SUPPORTED_WIT_WORLDS, SignLedgerOptions,
  SignWasmOptions, VerifyWasmOptions, WorkerConfig, browser_open_command, build_all_plugins_with_signing_and_env, build_dependency_graph, build_single_plugin_with_signing_and_env,
  detect_plugin_toolchain, extract_process_env, format_dev_shortcut_help, format_dev_urls, is_dangerous_env_key, load_cli_env_for_config, load_confined_sidecar_manifest, load_secret_key,
  load_secret_key_async, matches_source_watch_path_with_filters, parse_args, parse_dev_shortcut, preset_build_steps, resolve_plugin_builds, resolve_plugin_toolchain, resolve_wit_contract_for_world,
  run_build, run_dev, run_doctor, run_keygen, run_sign_ledger, run_sign_wasm, run_verify_wasm, run_wit_for_world, should_enable_dev_shortcuts, validate_rust_plugin_source,
  validate_secret_key_permissions, validate_wasm_build_target, validate_wit_world,
};
use cordis_core::Context;
use cordis_integrity::{IntegrityLedger, MlDsa65Keypair, PostcardCodec, TrustStore, blake3_hash};
use cordis_package_wasm::{WasmHostError, WasmPluginLoader, WasmPluginManifest, WasmTrustPolicy, encode_postcard, sign_wasm_artifact, verify_wasm_envelope};
use std::collections::BTreeMap;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

const VALID_COMPONENT_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];

fn mk_build_cfg(id: Option<&str>, src: &Path, out: &Path, cmd: Vec<String>) -> PluginBuildConfig {
  PluginBuildConfig {
    id: id.map(str::to_owned),
    source: src.to_string_lossy().into_owned(),
    output: out.to_string_lossy().into_owned(),
    toolchain: None,
    world: None,
    sign_key: None,
    watch: vec![],
    watch_ignore: vec![],
    ignore_dirs: vec![],
    watch_extensions: vec![],
    build: cmd,
    artifact: None,
  }
}

fn sh_cmd(script: impl Into<String>) -> Vec<String> {
  vec!["sh".into(), "-c".into(), script.into()]
}

#[cfg(all(unix, feature = "hmr"))]
crate::common::mt_test!(run_dev_ephemeral_signing_boots_strict_without_flags, async {
  let dir = TestProject::new("ephemeral-dev-sign");
  let (cfg_path, src_dir, stub_wasm, out_wasm) = (dir.path().join("cordis.yml"), dir.path().join("plug-src"), dir.path().join("stub.wasm"), dir.path().join("plug.wasm"));
  std::fs::create_dir_all(&src_dir).unwrap();
  std::fs::write(&stub_wasm, crate::common::build_static_plugin_wasm(b"v1", b"ev")).unwrap();
  std::fs::write(
    &cfg_path,
    format!("- id: strict-dev-plug\n  name: \"./plug.wasm\"\n  source: \"{}\"\n  build: [sh, -c, \"cp '{}' '{}'\"]\n", src_dir.display(), stub_wasm.display(), out_wasm.display()),
  )
  .unwrap();

  let ((ready_tx, ready_rx), (shutdown_tx, shutdown_rx)) = (tokio::sync::oneshot::channel::<()>(), tokio::sync::oneshot::channel::<()>());
  let dev_opts = DevOptions {
    config: WorkerConfig { path: cfg_path.to_string_lossy().into_owned(), base_url: Some(dir.path().to_string_lossy().into_owned()), ..Default::default() },
    debounce_ms: 50,
    no_hmr: true,
    ..Default::default()
  };
  let handle = tokio::spawn(async move {
    run_dev(dev_opts, cordis_cli::DevExec { process_env: Some(&BTreeMap::new()), ..Default::default() }, async move {
      let _ = ready_tx.send(());
      let _ = shutdown_rx.await;
    })
    .await
  });
  tokio::time::timeout(Duration::from_secs(5), ready_rx).await.expect("ready timeout").expect("ready channel");
  assert!(cordis_package_wasm::wasm_signature_sidecar_path(&out_wasm).is_file());
  let _ = shutdown_tx.send(());
  assert_eq!(handle.await.unwrap().expect("clean dev shutdown"), 0);
});

#[test]
fn doctor_graph_verify_toolchain_cli_banners_and_security_boundaries() {
  // 1. Doctor unsigned WASM strict vs permissive, graph overlays, verify-wasm empty trust keys
  let dir = TestProject::new("doctor-graph-verify");
  let (wasm_path, cfg_path) = (dir.path().join("unsigned.wasm"), dir.path().join("cordis.yml"));
  std::fs::write(&wasm_path, VALID_COMPONENT_WASM).unwrap();
  std::fs::write(&cfg_path, "plugins:\n  - id: p-unsigned\n    name: ./unsigned.wasm\n").unwrap();

  let strict = run_doctor(
    &cordis_cli::DoctorOptions {
      path: cfg_path.to_string_lossy().into_owned(),
      extra_plugins: [].to_vec(),
      trust_keys: [].to_vec(),
      env: EnvLoadOptions::default().clone(),
      config_overrides: [].to_vec(),
      ..Default::default()
    },
    Some(&BTreeMap::new()),
    Some(dir.path()),
  );
  let pcheck = strict.checks.iter().find(|c| c.name == "plugin:./unsigned.wasm").unwrap();
  assert!(strict.has_failures() && pcheck.status == CheckStatus::Fail && pcheck.message.contains("--trust-key") && pcheck.message.contains("--allow-unsigned-wasm"));
  assert!(
    !run_doctor(
      &cordis_cli::DoctorOptions {
        path: cfg_path.to_string_lossy().into_owned(),
        extra_plugins: [].to_vec(),
        trust_keys: [].to_vec(),
        allow_unsigned_wasm: true,
        env: EnvLoadOptions::default().clone(),
        config_overrides: [].to_vec(),
        ..Default::default()
      },
      Some(&BTreeMap::new()),
      Some(dir.path())
    )
    .has_failures()
  );

  dir.write_file("cordis.production.yml", "plugins:\n  - id: p-unsigned\n    name: ./unsigned.wasm\n  - id: p-prod\n    name: ./unsigned.wasm\n");
  let graph = build_dependency_graph(&cfg_path, &EnvLoadOptions { mode: Some("production".into()), ..Default::default() }, Some(&BTreeMap::new()), &[]).unwrap();
  assert!(graph.nodes.contains(&"p-prod".to_string()) && graph.nodes.iter().filter(|n| n.as_str() == "p-unsigned").count() == 1);

  let broken = dir.path().join("broken_graph.yml");
  std::fs::write(&broken, "plugins: [broken\n").unwrap();
  let broken_err = build_dependency_graph(&broken, &cordis_cli::EnvLoadOptions::default(), None, &[]).unwrap_err();
  assert!(broken_err.contains("YAML") || broken_err.contains("yaml") || broken_err.contains("parse") || broken_err.contains("broken_graph.yml"), "unexpected error: {broken_err}");
  assert!(
    run_verify_wasm(&VerifyWasmOptions { wasm_path: wasm_path.to_string_lossy().into(), sig_path: None, trust_keys: vec![], plugin_name: None, manifest_path: None })
      .unwrap_err()
      .contains("--trust-key <path>")
  );

  // 2. Unknown toolchain fails without custom build and succeeds with custom build
  let tdir = TestProject::new("toolchain-presets");
  let zig = tdir.path().join("zig-plugin");
  std::fs::create_dir_all(zig.join("src")).unwrap();
  std::fs::write(zig.join("src/plugin.zig"), "pub fn main() void {}\n").unwrap();
  for tc in [None, Some(PluginToolchain::Auto)] {
    let msg = resolve_plugin_toolchain(tc, &zig).unwrap_err().to_string();
    assert!(msg.contains("toolchain: rust") && msg.contains("build:"));
  }
  let mut cfg = mk_build_cfg(Some("zig-plug"), &zig, std::path::Path::new("./build/zig_plug.wasm"), vec![]);
  cfg.watch_extensions = vec!["zig".into(), "wit".into()];
  let res_err = resolve_plugin_builds(tdir.path(), std::slice::from_ref(&cfg), &BuildRunOptions::default()).unwrap_err().to_string();
  assert!(res_err.contains("auto-detect") || res_err.contains("toolchain"), "unexpected error: {res_err}");
  cfg.build = vec!["npx".into(), "jco".into(), "componentize".into(), "src/plugin.js".into()];
  let res = resolve_plugin_builds(tdir.path(), &[cfg], &BuildRunOptions::default()).unwrap();
  assert!(res.len() == 1 && !res[0].uses_preset_build && !res[0].uses_default_cargo && res[0].command_steps() == [vec!["npx", "jco", "componentize", "src/plugin.js"]]);
  for bad in ["ruby", "zig"] {
    let err = PluginToolchain::parse(bad).unwrap_err();
    assert!(err.contains("auto, rust") && err.contains("build:"));
  }

  // 3. Dev CLI flags, banners, HMR event formatting
  assert!(matches!(parse_args(&sv(&["dev", "cordis.yml"]), WorkerConfig::default()).unwrap(), CliAction::Dev(o) if o.plugins.is_empty() && !o.skip_build));
  assert!(
    matches!(parse_args(&sv(&["dev", "cordis.yml", "-p", "alpha", "--plugin", "beta", "--skip-build"]), WorkerConfig::default()).unwrap(), CliAction::Dev(o) if o.plugins == vec!["alpha", "beta"] && o.skip_build)
  );
  let dev_help = cordis_cli::show_command_help("dev").unwrap();
  assert!(dev_help.contains("--plugin") && dev_help.contains("--skip-build"));

  let with_hmr = cordis_cli::format_dev_readiness_banner("development", "cordis.yml", "http://127.0.0.1:24678", 2);
  for tok in ["mode=development", "config=cordis.yml", "hmr=http://127.0.0.1:24678", "watched_plugins=2"] {
    assert!(with_hmr.contains(tok));
  }
  let no_hmr = cordis_cli::format_dev_readiness_banner("development", "app.yml", "disabled", 0);
  assert!(no_hmr.contains("hmr=disabled") && no_hmr.contains("watched_plugins=0"));

  #[cfg(feature = "hmr")]
  {
    use cordis_cli::format_hmr_reload_event;
    use cordis_cli::{ReloadError, ReloadErrorPhase, ReloadEvent};
    let (is_err, line) = format_hmr_reload_event(&ReloadEvent::Failed {
      path: "/tmp/p.wasm".into(),
      error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: "demo".into(), path: "/tmp/p.wasm".into(), message: "signature mismatch".into(), fiber_ids: vec![] },
    })
    .unwrap();
    assert!(is_err && line.contains("demo") && line.contains("/tmp/p.wasm") && line.contains("signature mismatch"));
    let (is_err_ok, ok_line) = format_hmr_reload_event(&ReloadEvent::Reloaded { path: "/tmp/p.wasm".into(), plugin_name: "demo".into(), replaced_fibers: 2 }).unwrap();
    assert!(!is_err_ok && ok_line.contains("demo") && ok_line.contains("2 fiber(s)"));
  }

  // 4. Sign key permissions & symlink rejection (unix)
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let sdir = TestProject::new("sign-hardening");
    let (sk, pk, wp, lp) = (sdir.path().join("dev.sk"), sdir.path().join("dev.pk"), sdir.path().join("plug.wasm"), sdir.path().join("ledger.bin"));
    run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), role: Default::default(), out_trust_store: None, force: true }).unwrap();
    std::fs::write(&wp, VALID_COMPONENT_WASM).unwrap();
    let mut ledger = IntegrityLedger::new();
    ledger.append("plugin:init", blake3_hash(b"hello")).unwrap();
    std::fs::write(&lp, ledger.to_postcard().unwrap()).unwrap();

    std::fs::set_permissions(&sk, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
      run_sign_wasm(&SignWasmOptions { wasm_path: wp.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None, plugin_name: Some("plug".into()), manifest_path: None })
        .unwrap_err()
        .contains("0644")
    );
    assert!(run_sign_ledger(&SignLedgerOptions { ledger_path: lp.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None }).unwrap_err().contains("0644"));
    std::fs::set_permissions(&sk, std::fs::Permissions::from_mode(0o600)).unwrap();

    let (victim, wl, ll) = (sdir.path().join("victim.txt"), sdir.path().join("link.wasm.sig"), sdir.path().join("link.ledger.sig"));
    std::fs::write(&victim, "untouched").unwrap();
    std::os::unix::fs::symlink(&victim, &wl).unwrap();
    std::os::unix::fs::symlink(&victim, &ll).unwrap();
    assert!(
      run_sign_wasm(&SignWasmOptions {
        wasm_path: wp.to_string_lossy().into(),
        secret_key_path: sk.to_string_lossy().into(),
        out_path: Some(wl.to_string_lossy().into()),
        plugin_name: Some("plug".into()),
        manifest_path: None,
      })
      .unwrap_err()
      .contains("symlink")
    );
    assert!(
      run_sign_ledger(&SignLedgerOptions { ledger_path: lp.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: Some(ll.to_string_lossy().into()) })
        .unwrap_err()
        .contains("symlink")
    );
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
    assert!(
      run_sign_wasm(&SignWasmOptions { wasm_path: wp.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None, plugin_name: Some("plug".into()), manifest_path: None })
        .unwrap()
        .signature_path
        .is_file()
    );
    assert!(run_sign_ledger(&SignLedgerOptions { ledger_path: lp.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None }).unwrap().signature_path.is_file());
  }

  // 5. Security boundaries: verified SDK allowed, escaping/spoofed SDK & sidecar traversal rejected
  let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().and_then(Path::parent).unwrap();
  validate_rust_plugin_source(&repo_root.join("examples/wasm-plugin"), "cordis-example-wasm-plugin").unwrap();

  let mk_crate = |d: &Path, name: &str, ws_hdr: bool, deps: &str| {
    std::fs::create_dir_all(d.join("src")).unwrap();
    std::fs::write(d.join("src/lib.rs"), "").unwrap();
    let hdr = if ws_hdr { "[workspace]\n\n" } else { "" };
    std::fs::write(d.join("Cargo.toml"), format!("{hdr}[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n{deps}")).unwrap();
  };
  let ws = TestProject::new("standalone-sdk-gate");
  ws.write_file("Cargo.toml", "[workspace]\nmembers = [\"crates/cordis-package-sdk\", \"crates/other\"]\n");
  mk_crate(&ws.path().join("crates/cordis-package-sdk"), "cordis-package-sdk", false, "");
  mk_crate(&ws.path().join("crates/other"), "other-crate", false, "");
  let plug = ws.path().join("examples/my-plug");
  mk_crate(&plug, "my-plug", true, "other-crate = { path = \"../../crates/other\" }\n");
  assert_err_contains(validate_rust_plugin_source(&plug, "my-plug"), "escapes plugin root");

  let sdir = TestProject::new("sec-sidecar-traversal");
  let (base, outside) = (sdir.path().join("workspace"), sdir.path().join("outside"));
  std::fs::create_dir_all(&base).unwrap();
  std::fs::create_dir_all(&outside).unwrap();
  let outside_manifest = outside.join("evil.wasm.postcard");
  std::fs::write(&outside_manifest, cordis_package_wasm::encode_postcard(&cordis_package_wasm::WasmPluginManifest::new("evil")).unwrap()).unwrap();
  assert_err_contains(load_confined_sidecar_manifest(Path::new("../outside/evil.wasm"), Some(&base)), "escap");
  #[cfg(unix)]
  {
    let inside_wasm = base.join("plug.wasm");
    std::fs::write(&inside_wasm, b"").unwrap();
    std::os::unix::fs::symlink(&outside_manifest, base.join("plug.wasm.postcard")).unwrap();
    assert_err_contains(load_confined_sidecar_manifest(&inside_wasm, Some(&base)), "symlink rejected");
  }

  let iso = TestProject::new("sec-spoofed-sdk-no-ws");
  mk_crate(&iso.path().join("fake-sdk"), "cordis-package-sdk", false, "");
  mk_crate(&iso.path().join("plug"), "plug-a", false, "cordis-package-sdk = { path = \"../fake-sdk\" }\n");
  assert_err_contains(validate_rust_plugin_source(&iso.path().join("plug"), "plug-a"), "escapes plugin root");

  let sws = TestProject::new("sec-spoofed-sdk-ws");
  std::fs::write(sws.path().join("Cargo.toml"), "[workspace]\nmembers = [\"crates/spoof\", \"crates/evil-sdk\"]\n").unwrap();
  mk_crate(&sws.path().join("crates/spoof"), "not-the-sdk", false, "");
  mk_crate(&sws.path().join("crates/evil-sdk"), "cordis-package-sdk", false, "");
  std::fs::write(sws.path().join("crates/evil-sdk/build.rs"), "fn main() {}").unwrap();
  mk_crate(&sws.path().join("examples/plug-b"), "plug-b", true, "cordis-package-sdk = { path = \"../../crates/spoof\" }\n");
  mk_crate(&sws.path().join("examples/plug-c"), "plug-c", true, "cordis-package-sdk = { path = \"../../crates/evil-sdk\" }\n");
  assert_err_contains(validate_rust_plugin_source(&sws.path().join("examples/plug-b"), "plug-b"), "cordis-package-sdk");
  assert_err_contains(validate_rust_plugin_source(&sws.path().join("examples/plug-c"), "plug-c"), "build.rs");
}

#[cfg(unix)]
crate::common::mt_test!(build_overlays_overrides_filter_json_orchestration_and_error_capture, async {
  // 1. Mode overlays + malformed YAML rejection
  let dir = TestProject::new("build-overlays");
  let (cfg_path, src_dir, stub) = (dir.path().join("cordis.yml"), dir.path().join("plug-src"), dir.path().join("stub.wasm"));
  std::fs::create_dir_all(&src_dir).unwrap();
  std::fs::write(&stub, VALID_COMPONENT_WASM).unwrap();
  std::fs::write(&cfg_path, "plugins: []\n").unwrap();
  dir.write_file(".env.production", "OUT_WASM=prod_out.wasm\n");
  std::fs::write(
    dir.path().join("cordis.production.yml"),
    format!(
      "builds:\n  - id: overlay-plug\n    source: \"{}\"\n    output: \"./${{OUT_WASM}}\"\n    build: [sh, -c, \"cp '{}' '{}'\"]\n",
      src_dir.display(),
      stub.display(),
      dir.path().join("prod_out.wasm").display()
    ),
  )
  .unwrap();
  let opts = BuildOptions { path: cfg_path.to_string_lossy().into(), env: EnvLoadOptions { mode: Some("production".into()), ..Default::default() }, ..Default::default() };
  assert_eq!(run_build(&opts, cordis_cli::BuildExec { process_env: Some(&BTreeMap::new()), ..Default::default() }, std::future::pending::<()>()).await.unwrap(), 0);
  assert!(dir.path().join("prod_out.wasm").is_file());

  let bad_cfg = dir.path().join("broken.yml");
  std::fs::write(&bad_cfg, "plugins: [unclosed\n").unwrap();
  assert!(
    run_build(
      &BuildOptions { path: bad_cfg.to_string_lossy().into(), ..Default::default() },
      cordis_cli::BuildExec { process_env: Some(&BTreeMap::new()), ..Default::default() },
      std::future::pending::<()>()
    )
    .await
    .is_err()
  );

  // 2. CLI --env-prefix / --no-env-prefix / --config overrides
  assert!(
    matches!(parse_args(&sv(&["build", "cordis.yml", "--env-prefix", "MYAPP", "--config", "builds.0.output=./override.wasm"]), WorkerConfig::default()).unwrap(), CliAction::Build(o) if o.env.env_prefix.as_deref() == Some("MYAPP") && o.config_overrides == vec![("builds.0.output".into(), "./override.wasm".into())])
  );
  assert!(matches!(parse_args(&sv(&["build", "--no-env-prefix"]), WorkerConfig::default()).unwrap(), CliAction::Build(o) if o.env.env_prefix.is_none()));
  assert_err_contains(parse_args(&sv(&["build", "--env-prefix", "A", "--no-env-prefix"]), WorkerConfig::default()), "--no-env-prefix");

  let over_out = dir.path().join("overridden.wasm");
  let over_cfg = dir.path().join("over.yml");
  std::fs::write(
    &over_cfg,
    format!("builds:\n  - id: over-plug\n    source: \"{}\"\n    output: \"./initial.wasm\"\n    build: [sh, -c, \"cp '{}' '{}'\"]\n", src_dir.display(), stub.display(), over_out.display()),
  )
  .unwrap();
  assert_eq!(
    run_build(
      &BuildOptions {
        path: over_cfg.to_string_lossy().into(),
        env: crate::common::no_env_opts(),
        config_overrides: vec![("builds.0.output".into(), "./overridden.wasm".into())],
        ..Default::default()
      },
      cordis_cli::BuildExec { process_env: Some(&BTreeMap::new()), ..Default::default() },
      std::future::pending::<()>()
    )
    .await
    .unwrap(),
    0
  );
  assert!(over_out.is_file());

  // 3. Plugin filter (-p) & --json output via binary
  let fdir = TestProject::new("build-filter-json");
  let (fcfg, sa, sb, oa, ob) = (fdir.path().join("cordis.yml"), fdir.path().join("plug-a"), fdir.path().join("plug-b"), fdir.path().join("a.wasm"), fdir.path().join("b.wasm"));
  std::fs::create_dir_all(&sa).unwrap();
  std::fs::create_dir_all(&sb).unwrap();
  std::fs::write(&fcfg, format!("plugins: []\nbuilds:\n  - id: alpha\n    source: \"{}\"\n    output: \"{}\"\n    build: [sh, -c, \"cp '{}' '{}'\"]\n  - id: beta\n    source: \"{}\"\n    output: \"{}\"\n    build: [sh, -c, \"cp '{}' '{}'\"]\n", sa.display(), oa.display(), stub.display(), oa.display(), sb.display(), ob.display(), stub.display(), ob.display())).unwrap();
  let bin = env!("CARGO_BIN_EXE_cordis");
  let out = Command::new(bin).args(["build", fcfg.to_str().unwrap(), "-p", "alpha", "--json"]).output().unwrap();
  assert!(out.status.success() && oa.is_file() && !ob.exists());
  let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
  assert_eq!(
    (&j["ok"], j["outcomes"].as_array().map(Vec::len), &j["outcomes"][0]["id"], &j["outcomes"][0]["status"]),
    (&serde_json::json!(true), Some(1), &serde_json::json!("alpha"), &serde_json::json!("success"))
  );

  let unk = Command::new(bin).args(["build", fcfg.to_str().unwrap(), "--plugin", "does-not-exist"]).output().unwrap();
  let uerr = String::from_utf8_lossy(&unk.stderr);
  assert!(!unk.status.success() && uerr.contains("unknown plugin") && uerr.contains("alpha") && uerr.contains("beta"));

  let ecfg = fdir.path().join("empty.yml");
  std::fs::write(&ecfg, "plugins: []\n").unwrap();
  let eout = Command::new(bin).args(["build", ecfg.to_str().unwrap(), "--json"]).output().unwrap();
  let ej: serde_json::Value = serde_json::from_slice(&eout.stdout).unwrap();
  assert!(eout.status.success() && ej["ok"] == true && ej["outcomes"].as_array().unwrap().is_empty());
  assert!(!Command::new(bin).args(["build", ecfg.to_str().unwrap(), "-p", "alpha"]).output().unwrap().status.success());

  // 4. build_all_plugins_with_signing_and_env: jobs=1 serialization, env forwarding, ML-DSA-65 signing, partial failures
  let odir = TestProject::new("build-all-orchestration");
  let (lock_dir, env_log) = (odir.path().join("concurrency.lock"), odir.path().join("env.log"));
  let mk = |id: &str, script: String| {
    let s = odir.path().join(format!("src-{id}"));
    std::fs::create_dir_all(&s).unwrap();
    mk_build_cfg(Some(id), &s, &odir.path().join(format!("{id}.wasm")), sh_cmd(script))
  };
  let serial = |id: &str| {
    format!(
      "mkdir '{}' || {{ echo 'concurrent overlap' >&2; exit 2; }}; sleep 0.03; printf '%s=%s\\n' '{}' \"$CORDIS_TEST_ENV_VAR\" >> '{}'; cp '{}' '{}'; rmdir '{}'",
      lock_dir.display(),
      id,
      env_log.display(),
      stub.display(),
      odir.path().join(format!("{id}.wasm")).display(),
      lock_dir.display()
    )
  };
  let specs = resolve_plugin_builds(odir.path(), &[mk("p1", serial("p1")), mk("p2", serial("p2")), mk("p3", serial("p3"))], &BuildRunOptions::default()).unwrap();
  let kp = MlDsa65Keypair::generate().unwrap();
  let env_map = BTreeMap::from([("CORDIS_TEST_ENV_VAR".into(), "forwarded-42".into())]);
  let summary = build_all_plugins_with_signing_and_env(&specs, Some(1), Some(Arc::new(kp.secret_key().clone())), Some(&env_map)).await;
  assert!(summary.all_succeeded() && summary.outcomes.len() == 3);
  let ts = TrustStore::new().with_key(kp.public_key().clone());
  for outcome in &summary.outcomes {
    let PluginBuildOutcome::Success(s) = outcome else { panic!("unexpected fail: {outcome:?}") };
    assert!(s.signed);
    let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&s.output_path);
    let env = cordis_package_wasm::decode_wasm_envelope(&std::fs::read(&sig_path).unwrap()).unwrap();
    verify_wasm_envelope(&ts, &std::fs::read(&s.output_path).unwrap(), &env, Some(s.id.as_str()), None).unwrap();
  }
  let env_rec = std::fs::read_to_string(&env_log).unwrap();
  for id in ["p1", "p2", "p3"] {
    assert!(env_rec.contains(&format!("{id}=forwarded-42")));
  }

  let pspecs = resolve_plugin_builds(
    odir.path(),
    &[mk("ok-plug", format!("cp '{}' '{}'", stub.display(), odir.path().join("ok-plug.wasm").display())), mk("fail-plug", "echo 'boom' >&2; exit 1".into())],
    &BuildRunOptions::default(),
  )
  .unwrap();
  let partial = build_all_plugins_with_signing_and_env(&pspecs, Some(2), None, None).await;
  assert!(!partial.all_succeeded() && partial.outcomes.len() == 2);
  assert!(partial.outcomes.iter().any(|o| matches!(o, PluginBuildOutcome::Success(s) if s.id == "ok-plug" && !s.signed)));
  assert!(partial.outcomes.iter().any(|o| matches!(o, PluginBuildOutcome::Failed { id, error } if id == "fail-plug" && error.to_string().contains("boom"))));

  // 5. build_single_plugin error capture (stderr, stdout, both, silent exit status)
  for (id, script, needles) in [
    ("stderr-only", "echo 'only-err' >&2; exit 2", &["only-err"][..]),
    ("stdout-only", "echo 'only-out'; exit 3", &["only-out"]),
    ("both", "echo 'out-msg'; echo 'err-msg' >&2; exit 4", &["err-msg", "out-msg"]),
    ("silent", "exit 7", &["7"]),
  ] {
    let spec = resolve_plugin_builds(odir.path(), &[mk(id, script.into())], &BuildRunOptions::default()).unwrap().pop().unwrap();
    let err = build_single_plugin_with_signing_and_env(&spec, None, None).await.unwrap_err().to_string();
    for n in needles {
      assert!(err.contains(n), "{id}: missing {n} in {err}");
    }
  }
});

#[cfg(unix)]
crate::common::mt_test!(build_signing_identity_resolution_omitted_id_sidecar_precedence_and_rename_rejection, async {
  let dir = TestProject::new("build-sign-identity");
  let (src_dir, stub_wasm, out_wasm) = (dir.path().join("plug-src"), dir.path().join("stub.wasm"), dir.path().join("my_plug.wasm"));
  std::fs::create_dir_all(&src_dir).unwrap();
  std::fs::write(&stub_wasm, crate::common::build_static_plugin_wasm(b"v1", b"ev")).unwrap();

  let kp = MlDsa65Keypair::generate().unwrap();
  let strict_loader =
    WasmPluginLoader::with_defaults().unwrap().with_trust_store(TrustStore::new().with_key(kp.public_key().clone())).with_trust_policy(WasmTrustPolicy::Strict).with_module_root(dir.path());

  // 1. Omitted id binds to .wasm file stem ("my_plug"), loads strict & declarative, rejects rename
  let cfg = mk_build_cfg(None, &src_dir, &out_wasm, sh_cmd(format!("cp '{}' '{}'", stub_wasm.display(), out_wasm.display())));
  let spec = resolve_plugin_builds(dir.path(), &[cfg], &BuildRunOptions::default()).unwrap().pop().unwrap();
  assert!(spec.id == "plugin-0" && spec.explicit_id.is_none());
  assert!(build_single_plugin_with_signing_and_env(&spec, Some(Arc::new(kp.secret_key().clone())), None).await.unwrap().signed);
  let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&out_wasm);
  assert_eq!(cordis_package_wasm::decode_wasm_envelope(&std::fs::read(&sig_path).unwrap()).unwrap().body.plugin_name.as_deref(), Some("my_plug"));

  strict_loader.compile(cordis_package_wasm::WasmSource::File(out_wasm.clone()), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();

  dir.write_file("cordis.yml", "- name: \"./my_plug.wasm\"\n");
  let (fs, _mount) = dir.local_fs();
  let inc = Include::start_with_wasm_loader(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new(), strict_loader.clone()).await.unwrap();
  inc.settle().await.unwrap();
  inc.dispose().await.unwrap();

  let renamed = dir.path().join("renamed_plug.wasm");
  std::fs::copy(&out_wasm, &renamed).unwrap();
  std::fs::copy(&sig_path, cordis_package_wasm::wasm_signature_sidecar_path(&renamed)).unwrap();
  let err = strict_loader.compile(cordis_package_wasm::WasmSource::File(renamed), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).err().unwrap();
  assert!(matches!(err, WasmHostError::PluginNameMismatch { ref expected, ref actual } if expected == "renamed_plug" && actual.as_deref() == Some("my_plug")));

  // 2. Sidecar manifest name wins over both explicit id and omitted id
  let art_wasm = dir.path().join("artifact_file.wasm");
  let manifest = WasmPluginManifest::new("canonical-sidecar-name");
  std::fs::write(dir.path().join(format!("artifact_file.wasm.{}", cordis_package_wasm::WASM_MANIFEST_SIDECAR_EXT)), cordis_package_wasm::encode_postcard(&manifest).unwrap()).unwrap();
  for id_opt in [Some("custom-build-label"), None] {
    let c = mk_build_cfg(id_opt, &src_dir, &art_wasm, sh_cmd(format!("cp '{}' '{}'", stub_wasm.display(), art_wasm.display())));
    let s = resolve_plugin_builds(dir.path(), &[c], &BuildRunOptions::default()).unwrap().pop().unwrap();
    assert!(build_single_plugin_with_signing_and_env(&s, Some(Arc::new(kp.secret_key().clone())), None).await.unwrap().signed);
    let sp = cordis_package_wasm::wasm_signature_sidecar_path(&art_wasm);
    assert_eq!(cordis_package_wasm::decode_wasm_envelope(&std::fs::read(&sp).unwrap()).unwrap().body.plugin_name.as_deref(), Some("canonical-sidecar-name"));
    strict_loader
      .compile(cordis_package_wasm::WasmSource::File(art_wasm.clone()), cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..Default::default() })
      .await
      .map(|o| o.unwrap())
      .unwrap();
  }
});

#[cfg(unix)]
crate::common::mt_test!(dev_reloads_cordis_yml_build_specs_without_restart, async {
  let dir = TestProject::new("dev-reload-specs");
  let stub = dir.path().join("stub.wasm");
  std::fs::write(&stub, crate::common::build_static_plugin_wasm(b"ok", b"ev")).unwrap();
  dir.create_dir("plug-a");
  dir.create_dir("plug-b");
  let (out_a, out_b, cfg_path) = (dir.path().join("dist/a.wasm"), dir.path().join("dist/b.wasm"), dir.path().join("cordis.yml"));
  std::fs::write(&cfg_path, format!("- id: dyn-a\n  name: ./dist/a.wasm\n  source: plug-a\n  build: [sh, -c, \"mkdir -p dist && cp '{}' '{}'\"]\n", stub.display(), out_a.display())).unwrap();

  let env_opts = crate::common::no_env_opts();
  let env_res = cordis_cli::load_cli_env_for_config(&cfg_path.to_string_lossy(), &env_opts, Some(&BTreeMap::new())).unwrap();
  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
  let (tx, rx) = tokio::sync::oneshot::channel::<()>();
  let opts = DevOptions {
    config: WorkerConfig { path: cfg_path.to_string_lossy().into_owned(), base_url: Some(dir.path().to_string_lossy().into_owned()), allow_unsigned_wasm: true, watch: true, ..Default::default() },
    debounce_ms: 40,
    no_hmr: true,
    env: env_opts,
    ..Default::default()
  };
  let dev_task = tokio::spawn(async move {
    run_dev(opts, cordis_cli::DevExec { cli_env: Some(&env_res), output: CliOutputOptions::default(), ready: Some(ready_tx), ..Default::default() }, async move {
      let _ = rx.await;
    })
    .await
  });

  tokio::time::timeout(Duration::from_secs(5), ready_rx).await.expect("dev runtime must become ready").expect("dev runtime signaled ready");
  assert!(out_a.is_file(), "expected initial build {}", out_a.display());

  let wait_file = |p: std::path::PathBuf| async move {
    tokio::time::timeout(Duration::from_secs(5), async {
      let mut tick = tokio::time::interval(Duration::from_millis(25));
      loop {
        tick.tick().await;
        if p.is_file() {
          return true;
        }
      }
    })
    .await
    .unwrap_or(false)
  };

  std::fs::write(
      &cfg_path,
      format!(
        "- id: dyn-b\n  name: ./dist/b.wasm\n  source: plug-b\n  build: [sh, -c, \"mkdir -p dist && cp '{}' '{}'\"]\n- id: dyn-a\n  name: ./dist/a.wasm\n  source: plug-a\n  build: [sh, -c, \"mkdir -p dist && cp '{}' '{}'\"]\n",
        stub.display(), out_b.display(), stub.display(), out_a.display(),
      ),
    ).unwrap();
  let built = wait_file(out_b.clone()).await;
  let _ = tx.send(());
  assert_eq!(dev_task.await.unwrap().expect("dev run ok"), 0);
  assert!(built, "expected reloaded build {}", out_b.display());
});

#[test]
fn dev_shortcuts_parsing_formatting_and_tty_gating() {
  assert_eq!(parse_dev_shortcut("h\n"), Some(DevShortcut::Help));
  assert_eq!(parse_dev_shortcut("H"), Some(DevShortcut::Help));
  assert_eq!(parse_dev_shortcut("?"), Some(DevShortcut::Help));
  assert_eq!(parse_dev_shortcut(" r \r\n"), Some(DevShortcut::Rebuild));
  assert_eq!(parse_dev_shortcut("u"), Some(DevShortcut::ShowUrls));
  assert_eq!(parse_dev_shortcut("O\n"), Some(DevShortcut::OpenBrowser));
  assert_eq!(parse_dev_shortcut("c"), Some(DevShortcut::ClearScreen));
  assert_eq!(parse_dev_shortcut("q"), Some(DevShortcut::Quit));
  assert_eq!(parse_dev_shortcut("Q\n"), Some(DevShortcut::Quit));
  assert_eq!(parse_dev_shortcut(""), None);
  assert_eq!(parse_dev_shortcut("help"), None);
  assert_eq!(parse_dev_shortcut("x"), None);

  assert!(should_enable_dev_shortcuts(true, false));
  assert!(!should_enable_dev_shortcuts(false, false));
  assert!(!should_enable_dev_shortcuts(true, true));
  assert!(!should_enable_dev_shortcuts(false, true));

  let help = format_dev_shortcut_help();
  for key in ["h ", "r ", "u ", "o ", "c ", "q "] {
    assert!(help.contains(key), "help output missing `{key}`: {help}");
  }

  let urls = format_dev_urls(Some("http://127.0.0.1:8080"), Some("http://127.0.0.1:24678"));
  assert!(urls.contains("http://127.0.0.1:8080") && urls.contains("http://127.0.0.1:24678"), "unexpected urls: {urls}");
  let fallback_urls = format_dev_urls(None, None);
  assert!(fallback_urls.contains("not running") && fallback_urls.contains("disabled"), "unexpected fallback urls: {fallback_urls}");

  let (prog, args) = browser_open_command("http://127.0.0.1:8080");
  assert!(!prog.is_empty());
  assert!(args.iter().any(|a| a == "http://127.0.0.1:8080"));
}

#[cfg(unix)]
crate::common::mt_test!(dev_shortcut_dispatch_rebuilds_and_quits_and_non_tty_falls_back_to_shutdown, async {
  let dir = TestProject::new("dev-shortcuts-dispatch");
  let stub = dir.path().join("stub.wasm");
  std::fs::write(&stub, crate::common::build_static_plugin_wasm(b"ok", b"ev")).unwrap();
  dir.create_dir("plug-a");
  let (out_a, cfg_path) = (dir.path().join("dist/a.wasm"), dir.path().join("cordis.yml"));
  std::fs::write(&cfg_path, format!("- id: sc-a\n  name: ./dist/a.wasm\n  source: plug-a\n  build: [sh, -c, \"mkdir -p dist && cp '{}' '{}'\"]\n", stub.display(), out_a.display())).unwrap();

  let env_opts = crate::common::no_env_opts();
  let env_res = cordis_cli::load_cli_env_for_config(&cfg_path.to_string_lossy(), &env_opts, Some(&BTreeMap::new())).unwrap();
  let make_opts = || DevOptions {
    config: WorkerConfig { path: cfg_path.to_string_lossy().into_owned(), base_url: Some(dir.path().to_string_lossy().into_owned()), allow_unsigned_wasm: true, watch: true, ..Default::default() },
    debounce_ms: 25,
    no_hmr: true,
    env: crate::common::no_env_opts(),
    ..Default::default()
  };

  let wait_file = |p: std::path::PathBuf| async move {
    tokio::time::timeout(Duration::from_secs(5), async {
      let mut tick = tokio::time::interval(Duration::from_millis(20));
      loop {
        tick.tick().await;
        if p.is_file() {
          return true;
        }
      }
    })
    .await
    .unwrap_or(false)
  };

  // 1. Interactive shortcut dispatch: Help, ShowUrls, ClearScreen, Rebuild (recreates deleted output), and Quit.
  // Capacity-1 channel deterministically synchronizes on `run_dev` entering its shortcut loop after boot.
  let (sc_tx, sc_rx) = tokio::sync::mpsc::channel(1);
  let opts1 = make_opts();
  let env1 = env_res.clone();
  let dev_task = tokio::spawn(async move {
    run_dev(opts1, cordis_cli::DevExec { cli_env: Some(&env1), output: CliOutputOptions::default(), shortcut_rx: Some(sc_rx), ..Default::default() }, std::future::pending::<()>()).await
  });

  sc_tx.send(DevShortcut::Help).await.unwrap();
  sc_tx.send(DevShortcut::ShowUrls).await.unwrap();
  sc_tx.send(DevShortcut::ClearScreen).await.unwrap();
  assert!(out_a.is_file(), "expected initial build {}", out_a.display());

  std::fs::remove_file(&out_a).unwrap();
  assert!(!out_a.exists());
  sc_tx.send(DevShortcut::Rebuild).await.unwrap();
  assert!(wait_file(out_a.clone()).await, "expected `r` shortcut to trigger full rebuild of {}", out_a.display());

  sc_tx.send(DevShortcut::Quit).await.unwrap();
  let code = tokio::time::timeout(Duration::from_secs(5), dev_task).await.expect("quit shortcut must terminate dev cleanly").unwrap().expect("dev run ok");
  assert_eq!(code, 0);

  // 2. Non-TTY fallback: waits cleanly on shutdown without blocking on stdin.
  let (sh_tx, sh_rx) = tokio::sync::oneshot::channel::<()>();
  let opts2 = make_opts();
  let env2 = env_res.clone();
  let non_tty_task = tokio::spawn(async move {
    run_dev(opts2, cordis_cli::DevExec { cli_env: Some(&env2), output: CliOutputOptions::default(), ..Default::default() }, async move {
      let _ = sh_rx.await;
    })
    .await
  });
  let _ = sh_tx.send(());
  let code2 = tokio::time::timeout(Duration::from_secs(5), non_tty_task).await.expect("non-TTY dev must exit on shutdown").unwrap().expect("non-TTY dev run ok");
  assert_eq!(code2, 0);
});

#[cfg(unix)]
crate::common::mt_test!(build_watch_reloads_edited_dotenv_keys_and_preserves_process_env_precedence, async {
  let dir = TestProject::new("build-watch-dotenv-reload");
  let (cfg_path, env_path, src_dir, stub, build_log) =
    (dir.path().join("cordis.yml"), dir.path().join(".env"), dir.path().join("plug-src"), dir.path().join("stub.wasm"), dir.path().join("build.log"));
  let src_file = src_dir.join("main.rs");
  std::fs::create_dir_all(&src_dir).unwrap();
  std::fs::write(&src_file, "// v1\n").unwrap();
  std::fs::write(&stub, VALID_COMPONENT_WASM).unwrap();
  std::fs::write(&env_path, "OUT_WASM=v1.wasm\nBUILD_FLAG=from-dotenv-v1\nOS_OVERRIDE=from-dotenv-v1\n").unwrap();

  let cfg_body = format!(
    "builds:\n  - id: watch-env-plug\n    source: \"{}\"\n    output: \"./dist/${{OUT_WASM}}\"\n    build:\n      - sh\n      - -c\n      - |\n        mkdir -p '{}'\n        cp '{}' \"{}/$OUT_WASM\"\n        printf 'OUT=%s|FLAG=%s|OS=%s\\n' \"$OUT_WASM\" \"$BUILD_FLAG\" \"$OS_OVERRIDE\" >> '{}'\n",
    src_dir.display(),
    dir.path().join("dist").display(),
    stub.display(),
    dir.path().join("dist").display(),
    build_log.display(),
  );
  std::fs::write(&cfg_path, &cfg_body).unwrap();

  let (sh_tx, sh_rx) = tokio::sync::oneshot::channel::<()>();
  let opts = BuildOptions { path: cfg_path.to_string_lossy().into_owned(), allow_unsigned_wasm: true, watch: true, ..Default::default() };
  let penv = BTreeMap::from([("OS_OVERRIDE".into(), "from-os".into())]);
  let task = tokio::spawn(async move {
    run_build(&opts, cordis_cli::BuildExec { process_env: Some(&penv), ..Default::default() }, async move {
      let _ = sh_rx.await;
    })
    .await
  });

  let wait_log = |needle: &'static str| {
    let log = build_log.clone();
    async move {
      tokio::time::timeout(Duration::from_secs(6), async {
        let mut tick = tokio::time::interval(Duration::from_millis(25));
        loop {
          tick.tick().await;
          if std::fs::read_to_string(&log).is_ok_and(|c| c.contains(needle)) {
            return true;
          }
        }
      })
      .await
      .unwrap_or(false)
    }
  };

  assert!(wait_log("OUT=v1.wasm|FLAG=from-dotenv-v1|OS=from-os").await, "initial build must load .env while preserving process_env");
  assert!(dir.path().join("dist/v1.wasm").is_file());

  // 1. Edit existing .env keys (changing interpolated output spec + build env) while OS_OVERRIDE remains shadowed.
  std::fs::write(&env_path, "OUT_WASM=v2.wasm\nBUILD_FLAG=from-dotenv-v2\nOS_OVERRIDE=from-dotenv-v2\n").unwrap();
  let mut seq = 0u32;
  let reloaded_v2 = tokio::time::timeout(Duration::from_secs(6), async {
    let mut tick = tokio::time::interval(Duration::from_millis(120));
    loop {
      tick.tick().await;
      if dir.path().join("dist/v2.wasm").is_file() && std::fs::read_to_string(&build_log).is_ok_and(|c| c.contains("OUT=v2.wasm|FLAG=from-dotenv-v2|OS=from-os")) {
        return true;
      }
      seq += 1;
      std::fs::write(&cfg_path, format!("{cfg_body}# reload-{seq}\n")).unwrap();
    }
  })
  .await
  .unwrap_or(false);
  assert!(reloaded_v2, "expected watch reload to apply edited .env keys; log:\n{}", std::fs::read_to_string(&build_log).unwrap_or_default());

  // 2. Edit a build-only .env key without changing ResolvedPluginBuild fields, then trigger a source rebuild.
  std::fs::write(&env_path, "OUT_WASM=v2.wasm\nBUILD_FLAG=from-dotenv-v3\nOS_OVERRIDE=from-dotenv-v3\n").unwrap();
  let reloaded_v3 = tokio::time::timeout(Duration::from_secs(6), async {
    let mut tick = tokio::time::interval(Duration::from_millis(120));
    loop {
      tick.tick().await;
      if std::fs::read_to_string(&build_log).is_ok_and(|c| c.contains("OUT=v2.wasm|FLAG=from-dotenv-v3|OS=from-os")) {
        return true;
      }
      seq += 1;
      std::fs::write(&cfg_path, format!("{cfg_body}# reload-{seq}\n")).unwrap();
      std::fs::write(&src_file, format!("// v{seq}\n")).unwrap();
    }
  })
  .await
  .unwrap_or(false);
  assert!(reloaded_v3, "expected no-spec-change reload to refresh build env; log:\n{}", std::fs::read_to_string(&build_log).unwrap_or_default());

  let _ = sh_tx.send(());
  assert_eq!(tokio::time::timeout(Duration::from_secs(5), task).await.expect("build watch shutdown").unwrap().expect("build watch ok"), 0);
});

#[cfg(unix)]
crate::common::mt_test!(dev_watch_reloads_edited_dotenv_keys_and_preserves_process_env_precedence, async {
  let dir = TestProject::new("dev-watch-dotenv-reload");
  let (cfg_path, env_path, src_dir, stub, build_log) =
    (dir.path().join("cordis.yml"), dir.path().join(".env"), dir.path().join("plug-src"), dir.path().join("stub.wasm"), dir.path().join("build.log"));
  let src_file = src_dir.join("main.rs");
  std::fs::create_dir_all(&src_dir).unwrap();
  std::fs::write(&src_file, "// v1\n").unwrap();
  std::fs::write(&stub, crate::common::build_static_plugin_wasm(b"ok", b"ev")).unwrap();
  std::fs::write(&env_path, "OUT_WASM=dev_v1.wasm\nBUILD_FLAG=dev-dotenv-v1\nOS_OVERRIDE=dev-dotenv-v1\n").unwrap();

  let cfg_body = format!(
    "- id: dev-env-plug\n  name: \"./dist/${{OUT_WASM}}\"\n  source: \"{}\"\n  build:\n    - sh\n    - -c\n    - |\n      mkdir -p '{}'\n      cp '{}' \"{}/$OUT_WASM\"\n      printf 'OUT=%s|FLAG=%s|OS=%s\\n' \"$OUT_WASM\" \"$BUILD_FLAG\" \"$OS_OVERRIDE\" >> '{}'\n",
    src_dir.display(),
    dir.path().join("dist").display(),
    stub.display(),
    dir.path().join("dist").display(),
    build_log.display(),
  );
  std::fs::write(&cfg_path, &cfg_body).unwrap();

  let penv = BTreeMap::from([("OS_OVERRIDE".into(), "from-os".into())]);
  let env_res = load_cli_env_for_config(&cfg_path.to_string_lossy(), &EnvLoadOptions::default(), Some(&penv)).unwrap();
  assert_eq!(extract_process_env(&env_res.loaded), penv);

  let ((ready_tx, ready_rx), (sh_tx, sh_rx)) = (tokio::sync::oneshot::channel::<()>(), tokio::sync::oneshot::channel::<()>());
  let opts = DevOptions {
    config: WorkerConfig {
      path: cfg_path.to_string_lossy().into_owned(),
      base_url: Some(dir.path().to_string_lossy().into_owned()),
      allow_unsigned_wasm: true,
      watch: true,
      env: EnvLoadOptions::default(),
      ..Default::default()
    },
    debounce_ms: 40,
    no_hmr: true,
    ..Default::default()
  };
  let dev_task = tokio::spawn(async move {
    run_dev(opts, cordis_cli::DevExec { cli_env: Some(&env_res), output: CliOutputOptions::default(), ready: Some(ready_tx), ..Default::default() }, async move {
      let _ = sh_rx.await;
    })
    .await
  });

  tokio::time::timeout(Duration::from_secs(5), ready_rx).await.expect("dev ready timeout").expect("dev ready");
  assert!(dir.path().join("dist/dev_v1.wasm").is_file());
  assert!(std::fs::read_to_string(&build_log).unwrap().contains("OUT=dev_v1.wasm|FLAG=dev-dotenv-v1|OS=from-os"));

  // 1. Edit existing .env keys and trigger a config reload; base_process_env extracted from preloaded cli_env must allow .env edits while preserving OS_OVERRIDE.
  std::fs::write(&env_path, "OUT_WASM=dev_v2.wasm\nBUILD_FLAG=dev-dotenv-v2\nOS_OVERRIDE=dev-dotenv-v2\n").unwrap();
  let mut seq = 0u32;
  let reloaded = tokio::time::timeout(Duration::from_secs(6), async {
    let mut tick = tokio::time::interval(Duration::from_millis(120));
    loop {
      tick.tick().await;
      if dir.path().join("dist/dev_v2.wasm").is_file() && std::fs::read_to_string(&build_log).is_ok_and(|c| c.contains("OUT=dev_v2.wasm|FLAG=dev-dotenv-v2|OS=from-os")) {
        return true;
      }
      seq += 1;
      std::fs::write(&cfg_path, format!("{cfg_body}# reload-dev-{seq}\n")).unwrap();
    }
  })
  .await
  .unwrap_or(false);
  assert!(reloaded, "expected dev watch reload to apply edited .env keys; log:\n{}", std::fs::read_to_string(&build_log).unwrap_or_default());

  // 2. Edit a build-only .env key (no ResolvedPluginBuild change) and trigger a source rebuild.
  std::fs::write(&env_path, "OUT_WASM=dev_v2.wasm\nBUILD_FLAG=dev-dotenv-v3\nOS_OVERRIDE=dev-dotenv-v3\n").unwrap();
  let reloaded_v3 = tokio::time::timeout(Duration::from_secs(6), async {
    let mut tick = tokio::time::interval(Duration::from_millis(120));
    loop {
      tick.tick().await;
      if std::fs::read_to_string(&build_log).is_ok_and(|c| c.contains("OUT=dev_v2.wasm|FLAG=dev-dotenv-v3|OS=from-os")) {
        return true;
      }
      seq += 1;
      std::fs::write(&cfg_path, format!("{cfg_body}# reload-dev-{seq}\n")).unwrap();
      std::fs::write(&src_file, format!("// v{seq}\n")).unwrap();
    }
  })
  .await
  .unwrap_or(false);

  let _ = sh_tx.send(());
  assert_eq!(tokio::time::timeout(Duration::from_secs(5), dev_task).await.expect("dev shutdown").unwrap().expect("dev run ok"), 0);
  assert!(reloaded_v3, "expected dev rebuild to pick up edited .env key without spec changes; log:\n{}", std::fs::read_to_string(&build_log).unwrap_or_default());
});

#[cfg(unix)]
async fn poll_until(timeout: Duration, step_ms: u64, mut check: impl FnMut() -> bool, mut nudge: impl FnMut(u32)) -> bool {
  let mut seq = 0u32;
  tokio::time::timeout(timeout, async {
    let mut tick = tokio::time::interval(Duration::from_millis(step_ms));
    loop {
      tick.tick().await;
      if check() {
        return true;
      }
      seq += 1;
      nudge(seq);
    }
  })
  .await
  .unwrap_or(false)
}

#[cfg(unix)]
crate::common::mt_test!(build_watch_recovers_from_dotenv_deletion_invalid_utf8_and_malformed_config, async {
  let dir = TestProject::new("build-watch-env-recovery");
  let (cfg_path, env_path, src_dir, stub, build_log) =
    (dir.path().join("cordis.yml"), dir.path().join(".env"), dir.create_dir("plug-src"), dir.write_file("stub.wasm", VALID_COMPONENT_WASM), dir.path().join("build.log"));
  let src_file = src_dir.join("main.rs");
  std::fs::write(&src_file, "init").unwrap();
  std::fs::write(&env_path, "OUT_WASM=v1.wasm\nBUILD_FLAG=v1\n").unwrap();

  let cfg_body = format!(
    "builds:\n  - id: rec-plug\n    source: \"{}\"\n    output: \"./dist/${{OUT_WASM:-fallback.wasm}}\"\n    build:\n      - sh\n      - -c\n      - |\n        mkdir -p '{}'\n        out=\"${{OUT_WASM:-fallback.wasm}}\"\n        cp '{}' \"{}/$out\"\n        printf 'SRC=%s|OUT=%s|FLAG=%s\\n' \"$(cat '{}')\" \"$out\" \"${{BUILD_FLAG:-unset}}\" >> '{}'\n",
    src_dir.display(),
    dir.path().join("dist").display(),
    stub.display(),
    dir.path().join("dist").display(),
    src_file.display(),
    build_log.display(),
  );
  std::fs::write(&cfg_path, &cfg_body).unwrap();

  let (sh_tx, sh_rx) = tokio::sync::oneshot::channel::<()>();
  let opts = BuildOptions { path: cfg_path.to_string_lossy().into_owned(), allow_unsigned_wasm: true, watch: true, ..Default::default() };
  let penv = BTreeMap::new();
  let task = tokio::spawn(async move {
    run_build(&opts, cordis_cli::BuildExec { process_env: Some(&penv), ..Default::default() }, async move {
      let _ = sh_rx.await;
    })
    .await
  });

  let log_has = |needle: &str| std::fs::read_to_string(&build_log).is_ok_and(|c| c.contains(needle));
  assert!(poll_until(Duration::from_secs(6), 25, || log_has("SRC=init|OUT=v1.wasm|FLAG=v1"), |_| {}).await, "initial build failed");

  // 1. Delete .env during active watch loop: loop survives and reloads fallback, then picks up restored .env.
  std::fs::remove_file(&env_path).unwrap();
  assert!(
    poll_until(
      Duration::from_secs(6),
      120,
      || dir.path().join("dist/fallback.wasm").is_file() && log_has("OUT=fallback.wasm|FLAG=unset"),
      |s| {
        std::fs::write(&cfg_path, format!("{cfg_body}# del-{s}\n")).unwrap();
      }
    )
    .await,
    "build --watch must survive .env deletion; log:\n{}",
    std::fs::read_to_string(&build_log).unwrap_or_default()
  );

  std::fs::write(&env_path, "OUT_WASM=v2.wasm\nBUILD_FLAG=restored\n").unwrap();
  assert!(
    poll_until(
      Duration::from_secs(6),
      120,
      || dir.path().join("dist/v2.wasm").is_file() && log_has("OUT=v2.wasm|FLAG=restored"),
      |s| {
        std::fs::write(&cfg_path, format!("{cfg_body}# restore-{s}\n")).unwrap();
      }
    )
    .await,
    "build --watch must recover restored .env; log:\n{}",
    std::fs::read_to_string(&build_log).unwrap_or_default()
  );

  // 2. Write invalid UTF-8 to .env: reload_and_rewatch_specs preserves prior state on source rebuilds.
  std::fs::write(&env_path, [0xff, 0xfe, b'\n']).unwrap();
  assert!(
    poll_until(
      Duration::from_secs(6),
      120,
      || log_has("SRC=bad-utf8|OUT=v2.wasm|FLAG=restored"),
      |s| {
        std::fs::write(&cfg_path, format!("{cfg_body}# bad-utf8-{s}\n")).unwrap();
        std::fs::write(&src_file, "bad-utf8").unwrap();
      }
    )
    .await,
    "invalid UTF-8 .env must preserve prior build state; log:\n{}",
    std::fs::read_to_string(&build_log).unwrap_or_default()
  );

  // 3. Write malformed YAML to cordis.yml: preserves prior state until valid files return.
  std::fs::write(&cfg_path, "builds:\n  - [unterminated\n").unwrap();
  assert!(
    poll_until(
      Duration::from_secs(6),
      120,
      || log_has("SRC=bad-yaml|OUT=v2.wasm|FLAG=restored"),
      |s| {
        std::fs::write(&cfg_path, format!("builds:\n  - [unterminated # {s}\n")).unwrap();
        std::fs::write(&src_file, "bad-yaml").unwrap();
      }
    )
    .await,
    "malformed cordis.yml must preserve prior build state; log:\n{}",
    std::fs::read_to_string(&build_log).unwrap_or_default()
  );

  // 4. Restore valid .env and valid cordis.yml: full recovery.
  std::fs::write(&env_path, "OUT_WASM=v3.wasm\nBUILD_FLAG=recovered\n").unwrap();
  assert!(
    poll_until(
      Duration::from_secs(6),
      120,
      || dir.path().join("dist/v3.wasm").is_file() && log_has("OUT=v3.wasm|FLAG=recovered"),
      |s| {
        std::fs::write(&cfg_path, format!("{cfg_body}# ok-{s}\n")).unwrap();
      }
    )
    .await,
    "build --watch must recover after valid files return; log:\n{}",
    std::fs::read_to_string(&build_log).unwrap_or_default()
  );

  let _ = sh_tx.send(());
  assert_eq!(tokio::time::timeout(Duration::from_secs(5), task).await.expect("build watch shutdown").unwrap().expect("build watch ok"), 0);
});

#[cfg(unix)]
crate::common::mt_test!(dev_watch_recovers_from_dotenv_deletion_invalid_utf8_and_malformed_config, async {
  let dir = TestProject::new("dev-watch-env-recovery");
  let (cfg_path, env_path, src_dir, stub, build_log) = (
    dir.path().join("cordis.yml"),
    dir.path().join(".env"),
    dir.create_dir("plug-src"),
    dir.write_file("stub.wasm", crate::common::build_static_plugin_wasm(b"ok", b"ev")),
    dir.path().join("build.log"),
  );
  let src_file = src_dir.join("main.rs");
  std::fs::write(&src_file, "init").unwrap();
  std::fs::write(&env_path, "OUT_WASM=dev_v1.wasm\nBUILD_FLAG=v1\n").unwrap();

  let cfg_body = format!(
    "- id: dev-rec-plug\n  name: \"./dist/${{OUT_WASM:-dev_fallback.wasm}}\"\n  source: \"{}\"\n  build:\n    - sh\n    - -c\n    - |\n      mkdir -p '{}'\n      out=\"${{OUT_WASM:-dev_fallback.wasm}}\"\n      cp '{}' \"{}/$out\"\n      printf 'SRC=%s|OUT=%s|FLAG=%s\\n' \"$(cat '{}')\" \"$out\" \"${{BUILD_FLAG:-unset}}\" >> '{}'\n",
    src_dir.display(),
    dir.path().join("dist").display(),
    stub.display(),
    dir.path().join("dist").display(),
    src_file.display(),
    build_log.display(),
  );
  std::fs::write(&cfg_path, &cfg_body).unwrap();

  let penv = BTreeMap::new();
  let env_res = load_cli_env_for_config(&cfg_path.to_string_lossy(), &EnvLoadOptions::default(), Some(&penv)).unwrap();
  let ((ready_tx, ready_rx), (sh_tx, sh_rx)) = (tokio::sync::oneshot::channel::<()>(), tokio::sync::oneshot::channel::<()>());
  let opts = DevOptions {
    config: WorkerConfig {
      path: cfg_path.to_string_lossy().into_owned(),
      base_url: Some(dir.path().to_string_lossy().into_owned()),
      allow_unsigned_wasm: true,
      watch: true,
      env: EnvLoadOptions::default(),
      ..Default::default()
    },
    debounce_ms: 40,
    no_hmr: true,
    ..Default::default()
  };
  let dev_task = tokio::spawn(async move {
    run_dev(opts, cordis_cli::DevExec { cli_env: Some(&env_res), output: CliOutputOptions::default(), ready: Some(ready_tx), ..Default::default() }, async move {
      let _ = sh_rx.await;
    })
    .await
  });

  tokio::time::timeout(Duration::from_secs(5), ready_rx).await.expect("dev ready timeout").expect("dev ready");
  let log_has = |needle: &str| std::fs::read_to_string(&build_log).is_ok_and(|c| c.contains(needle));
  assert!(log_has("SRC=init|OUT=dev_v1.wasm|FLAG=v1"));

  // 1. Delete .env and verify watch loop survives and picks up restored .env.
  std::fs::remove_file(&env_path).unwrap();
  assert!(
    poll_until(
      Duration::from_secs(6),
      120,
      || dir.path().join("dist/dev_fallback.wasm").is_file() && log_has("OUT=dev_fallback.wasm|FLAG=unset"),
      |s| {
        std::fs::write(&cfg_path, format!("{cfg_body}# del-{s}\n")).unwrap();
      }
    )
    .await,
    "run_dev must survive .env deletion; log:\n{}",
    std::fs::read_to_string(&build_log).unwrap_or_default()
  );

  std::fs::write(&env_path, "OUT_WASM=dev_v2.wasm\nBUILD_FLAG=restored\n").unwrap();
  assert!(
    poll_until(
      Duration::from_secs(6),
      120,
      || dir.path().join("dist/dev_v2.wasm").is_file() && log_has("OUT=dev_v2.wasm|FLAG=restored"),
      |s| {
        std::fs::write(&cfg_path, format!("{cfg_body}# restore-{s}\n")).unwrap();
      }
    )
    .await,
    "run_dev must recover restored .env; log:\n{}",
    std::fs::read_to_string(&build_log).unwrap_or_default()
  );

  // 2. Write invalid UTF-8 to .env: prior state preserved during error.
  std::fs::write(&env_path, [0xff, 0xfe, b'\n']).unwrap();
  assert!(
    poll_until(
      Duration::from_secs(6),
      120,
      || log_has("SRC=bad-utf8|OUT=dev_v2.wasm|FLAG=restored"),
      |s| {
        std::fs::write(&cfg_path, format!("{cfg_body}# bad-utf8-{s}\n")).unwrap();
        std::fs::write(&src_file, "bad-utf8").unwrap();
      }
    )
    .await,
    "run_dev must preserve prior state on invalid UTF-8 .env; log:\n{}",
    std::fs::read_to_string(&build_log).unwrap_or_default()
  );

  // 3. Write malformed YAML to cordis.yml: prior state preserved until valid files return.
  std::fs::write(&cfg_path, "- [unterminated\n").unwrap();
  assert!(
    poll_until(
      Duration::from_secs(6),
      120,
      || log_has("SRC=bad-yaml|OUT=dev_v2.wasm|FLAG=restored"),
      |s| {
        std::fs::write(&cfg_path, format!("- [unterminated # {s}\n")).unwrap();
        std::fs::write(&src_file, "bad-yaml").unwrap();
      }
    )
    .await,
    "run_dev must preserve prior state on malformed cordis.yml; log:\n{}",
    std::fs::read_to_string(&build_log).unwrap_or_default()
  );

  // 4. Restore valid .env and cordis.yml: full recovery.
  std::fs::write(&env_path, "OUT_WASM=dev_v3.wasm\nBUILD_FLAG=recovered\n").unwrap();
  assert!(
    poll_until(
      Duration::from_secs(6),
      120,
      || dir.path().join("dist/dev_v3.wasm").is_file() && log_has("OUT=dev_v3.wasm|FLAG=recovered"),
      |s| {
        std::fs::write(&cfg_path, format!("{cfg_body}# ok-{s}\n")).unwrap();
      }
    )
    .await,
    "run_dev must recover after valid files return; log:\n{}",
    std::fs::read_to_string(&build_log).unwrap_or_default()
  );

  let _ = sh_tx.send(());
  assert_eq!(tokio::time::timeout(Duration::from_secs(5), dev_task).await.expect("dev shutdown").unwrap().expect("dev run ok"), 0);
});

#[cfg(unix)]
crate::common::mt_test!(dev_preboot_failure_recovers_when_dotenv_is_restored, async {
  let dir = TestProject::new("dev-preboot-dotenv-recovery");
  let (cfg_path, env_path, src_dir, stub, build_log) = (
    dir.path().join("cordis.yml"),
    dir.path().join(".env"),
    dir.create_dir("plug-src"),
    dir.write_file("stub.wasm", crate::common::build_static_plugin_wasm(b"ok", b"ev")),
    dir.path().join("build.log"),
  );
  let out_wasm = dir.path().join("dist/boot.wasm");
  let cfg_body = format!(
    "- id: preboot-plug\n  name: ./dist/boot.wasm\n  source: \"{}\"\n  build:\n    - sh\n    - -c\n    - |\n      if [ \"${{BOOT_TOKEN:-}}\" != \"ready\" ]; then\n        printf 'PREBOOT_FAIL\\n' >> '{}'\n        exit 1\n      fi\n      mkdir -p '{}'\n      cp '{}' '{}'\n      printf 'BOOT_OK=%s\\n' \"$BOOT_TOKEN\" >> '{}'\n",
    src_dir.display(),
    build_log.display(),
    dir.path().join("dist").display(),
    stub.display(),
    out_wasm.display(),
    build_log.display(),
  );
  std::fs::write(&cfg_path, &cfg_body).unwrap();

  let penv = BTreeMap::new();
  let ((ready_tx, mut ready_rx), (sh_tx, sh_rx)) = (tokio::sync::oneshot::channel::<()>(), tokio::sync::oneshot::channel::<()>());
  let opts = DevOptions {
    config: WorkerConfig {
      path: cfg_path.to_string_lossy().into_owned(),
      base_url: Some(dir.path().to_string_lossy().into_owned()),
      allow_unsigned_wasm: true,
      watch: true,
      env: EnvLoadOptions::default(),
      ..Default::default()
    },
    debounce_ms: 40,
    no_hmr: true,
    ..Default::default()
  };
  let dev_task = tokio::spawn(async move {
    run_dev(opts, cordis_cli::DevExec { process_env: Some(&penv), output: CliOutputOptions::default(), ready: Some(ready_tx), ..Default::default() }, async move {
      let _ = sh_rx.await;
    })
    .await
  });

  // Initial build fails because .env is absent and BOOT_TOKEN is unset; runtime must not boot yet.
  assert!(poll_until(Duration::from_secs(6), 25, || std::fs::read_to_string(&build_log).is_ok_and(|c| c.contains("PREBOOT_FAIL")), |_| {}).await, "expected initial pre-boot build failure");
  assert!(ready_rx.try_recv().is_err(), "run_dev must not signal ready while initial build is failing");

  // Invalid UTF-8 .env during pre-boot recovery must not terminate run_dev.
  std::fs::write(&env_path, [0xff, 0xfe, b'\n']).unwrap();
  std::fs::write(&cfg_path, format!("{cfg_body}# bad-utf8\n")).unwrap();

  // Restore valid .env and nudge config reload until run_dev retries, succeeds, and boots.
  std::fs::write(&env_path, "BOOT_TOKEN=ready\n").unwrap();
  let mut seq = 0u32;
  let booted = tokio::time::timeout(Duration::from_secs(6), async {
    let mut tick = tokio::time::interval(Duration::from_millis(120));
    loop {
      tokio::select! {
        res = &mut ready_rx => return res.is_ok(),
        _ = tick.tick() => {
          seq += 1;
          std::fs::write(&cfg_path, format!("{cfg_body}# recover-{seq}\n")).unwrap();
        }
      }
    }
  })
  .await
  .unwrap_or(false);
  assert!(booted, "run_dev must recover from pre-boot failure when .env is restored; log:\n{}", std::fs::read_to_string(&build_log).unwrap_or_default());
  assert!(out_wasm.is_file());
  assert!(std::fs::read_to_string(&build_log).unwrap().contains("BOOT_OK=ready"));

  let _ = sh_tx.send(());
  assert_eq!(tokio::time::timeout(Duration::from_secs(5), dev_task).await.expect("dev shutdown").unwrap().expect("dev run ok"), 0);
});

const VALID_COMPONENT_WASM_A: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00];
const VALID_COMPONENT_WASM_B: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0x00, 0x02, 0x00];

fn repo_root() -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().and_then(Path::parent).expect("workspace root").to_path_buf()
}

#[cfg(unix)]
fn write_exec(path: &Path, body: &str) {
  if let Some(p) = path.parent() {
    std::fs::create_dir_all(p).unwrap();
  }
  std::fs::write(path, body).unwrap();
  std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
#[test]
fn default_cargo_lookup_resolves_exact_crate_wasm_under_custom_cargo_target_dir() {
  let cordis_bin = env!("CARGO_BIN_EXE_cordis");

  for (label, cargo_toml, expected_wasm_name, decoy_wasm_name) in [
    ("package-name", "[package]\nname = \"my-cool-plugin\"\nversion = \"0.1.0\"\nedition = \"2024\"\n", "my_cool_plugin.wasm", "aaa_decoy.wasm"),
    ("lib-name-override", "[package]\nname = \"pkg-name\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\nname = \"custom_lib_name\"\n", "custom_lib_name.wasm", "pkg_name.wasm"),
  ] {
    let dir = TestProject::new(label);
    let src_dir = dir.path().join("rust-plug");
    std::fs::create_dir_all(src_dir.join("src")).unwrap();
    std::fs::write(src_dir.join("Cargo.toml"), cargo_toml).unwrap();
    std::fs::write(src_dir.join("src/lib.rs"), "").unwrap();

    let custom_target = dir.path().join("custom-target");
    let artifact_dir = custom_target.join("wasm32-wasip2/release");
    std::fs::create_dir_all(&artifact_dir).unwrap();
    std::fs::write(artifact_dir.join(decoy_wasm_name), VALID_COMPONENT_WASM_A).unwrap();
    std::fs::write(artifact_dir.join(expected_wasm_name), VALID_COMPONENT_WASM_B).unwrap();

    let fake_bin = dir.path().join("fake-bin");
    write_exec(&fake_bin.join("cargo"), "#!/bin/sh\nexit 0\n");

    let out_wasm = dir.path().join("out/plugin.wasm");
    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(&cfg_path, format!("plugins: []\nbuilds:\n  - id: {label}\n    source: ./rust-plug\n    output: ./out/plugin.wasm\n    toolchain: rust\n")).unwrap();

    let host_path = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default());
    let out = Command::new(cordis_bin)
      .args(["build", "--no-env", "--release", cfg_path.to_str().unwrap()])
      .env("PATH", &host_path)
      .env("CARGO_TARGET_DIR", &custom_target)
      .output()
      .expect("spawn cordis build");
    assert!(out.status.success(), "{label}: cordis build failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let written = std::fs::read(&out_wasm).unwrap();
    assert_eq!(written, VALID_COMPONENT_WASM_B, "{label}: must select exact `{expected_wasm_name}` rather than `{decoy_wasm_name}`");
  }
}

#[test]
fn python_guest_decoders_return_wit_err_and_reject_overflow_and_invalid_utf8() {
  let root = repo_root();
  let tmp = TestProject::new("py-guest-verify");

  {
    let (label, rel_path, service_name) = ("example", "examples/wasm-plugin-python/app.py", "example");
    let raw = std::fs::read_to_string(root.join(rel_path)).unwrap().replace("{{project_name}}", service_name);
    let mod_path = tmp.path().join(format!("{label}_app.py"));
    std::fs::write(&mod_path, raw).unwrap();

    let harness = format!(
      r#"
import importlib.util, sys, types

class WitErr(Exception):
    def __init__(self, value):
        super().__init__(value)
        self.value = value

plugin_mod = types.ModuleType("plugin")
types_mod = types.ModuleType("plugin.types")
types_mod.Err = WitErr
exports_mod = types.ModuleType("plugin.exports")
exports_mod.Guest = object
imports_mod = types.ModuleType("plugin.imports")
host_mod = types.ModuleType("plugin.imports.host")
host_mod.provide = lambda s: None
host_mod.emit = lambda t, p: 0
host_mod.call = lambda s, m, p: p
plugin_mod.types = types_mod
plugin_mod.exports = exports_mod
plugin_mod.imports = imports_mod
imports_mod.host = host_mod

sys.modules["plugin"] = plugin_mod
sys.modules["plugin.types"] = types_mod
sys.modules["plugin.exports"] = exports_mod
sys.modules["plugin.imports"] = imports_mod
sys.modules["plugin.imports.host"] = host_mod

spec = importlib.util.spec_from_file_location("guest_mod", {mod_path:?})
mod = importlib.util.module_from_spec(spec)
sys.modules["guest_mod"] = mod
spec.loader.exec_module(mod)

g = mod.Guest()
svc = {service_name:?}

def expect_wit_err(fn, label):
    try:
        fn()
    except WitErr:
        return
    except Exception as exc:
        raise AssertionError(f"{{label}}: expected WitErr, got {{type(exc).__name__}}: {{exc}}")
    raise AssertionError(f"{{label}}: expected WitErr, but succeeded")

# 1. Valid apply + embedded NUL preservation + request
g.apply(mod.encode_postcard_str("Hi\x00There"))
req_bytes = mod.encode_postcard_str("Al\x00ice") + mod.encode_varint(41)
resp_bytes = g.on_call(svc, "request", req_bytes)
greeting, off = mod.decode_postcard_str(resp_bytes, 0)
count, off = mod.decode_varint(resp_bytes, off)
assert greeting == "Hi\x00There, Al\x00ice!", repr(greeting)
assert count == 42

# 2. Max u32 varint accepted
val, off = mod.decode_varint(bytes([0xFF, 0xFF, 0xFF, 0xFF, 0x0F]), 0)
assert val == 0xFFFF_FFFF and off == 5

# 3. 5th-byte u32 varint overflow rejected as WitErr
overflow_varint = bytes([0x80, 0x80, 0x80, 0x80, 0x10])
expect_wit_err(lambda: g.apply(overflow_varint), "apply overflow")
expect_wit_err(lambda: g.on_call(svc, "request", mod.encode_postcard_str("ok") + overflow_varint), "request count overflow")

# 4. Invalid UTF-8 rejected as WitErr (not UnicodeDecodeError)
bad_utf8 = bytes([0x02, 0xFF, 0xFE])
expect_wit_err(lambda: g.apply(bad_utf8), "apply bad utf8")
expect_wit_err(lambda: g.on_call(svc, "request", bad_utf8 + bytes([0x01])), "request bad utf8")

# 5. Trailing bytes, unknown service, unknown method -> WitErr
expect_wit_err(lambda: g.apply(mod.encode_postcard_str("ok") + bytes([0x00])), "apply trailing")
expect_wit_err(lambda: g.on_call("wrong-svc", "request", req_bytes), "unknown service")
expect_wit_err(lambda: g.on_call(svc, "wrong-method", req_bytes), "unknown method")
print("OK")
"#,
      mod_path = mod_path.to_string_lossy(),
      service_name = service_name,
    );

    let out = Command::new("python3").args(["-c", &harness]).output().expect("spawn python3");
    assert!(out.status.success(), "python {label} decoder test failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
  }
}

#[test]
fn c_and_cpp_guest_decoders_preserve_nul_and_reject_overflow_and_invalid_utf8() {
  let root = repo_root();
  let tmp = TestProject::new("c-cpp-guest-verify");

  let stub_h = r#"
  #ifndef STUB_PLUGIN_H
  #define STUB_PLUGIN_H
  #include <stdbool.h>
  #include <stdint.h>
  #include <stdlib.h>
  #include <string.h>

  typedef struct { uint8_t *ptr; size_t len; } plugin_string_t;
  typedef struct { uint8_t *ptr; size_t len; } plugin_list_u8_t;

  static inline void plugin_string_set(plugin_string_t *ret, const char *s) {
    ret->ptr = (uint8_t *)s;
    ret->len = strlen(s);
  }
  static inline void plugin_string_dup(plugin_string_t *ret, const char *s) {
    size_t n = strlen(s);
    ret->ptr = (uint8_t *)malloc(n + 1);
    memcpy(ret->ptr, s, n + 1);
    ret->len = n;
  }
  static inline void plugin_string_free(plugin_string_t *ret) {
    free(ret->ptr);
    ret->ptr = NULL;
    ret->len = 0;
  }
  static inline bool cordis_plugin_host_provide(plugin_string_t *svc, plugin_string_t *err) {
    (void)svc; (void)err; return true;
  }
  static inline bool cordis_plugin_host_call(plugin_string_t *s, plugin_string_t *m, plugin_list_u8_t *p, plugin_list_u8_t *r, plugin_string_t *e) {
    (void)s; (void)m; (void)p; (void)r; (void)e; return true;
  }
  static inline bool cordis_plugin_host_emit(plugin_string_t *t, plugin_list_u8_t *d, uint32_t *deliv, plugin_string_t *e) {
    (void)t; (void)d; *deliv = 0; (void)e; return true;
  }
  #ifdef __cplusplus
  extern "C" {
  #endif
  bool exports_cordis_plugin_guest_apply(plugin_list_u8_t *config, plugin_string_t *err);
  bool exports_cordis_plugin_guest_on_call(plugin_string_t *service, plugin_string_t *method, plugin_list_u8_t *payload, plugin_list_u8_t *ret, plugin_string_t *err);
  #ifdef __cplusplus
  }
  #endif
  #endif
  "#;
  tmp.write_file("plugin.h", stub_h);

  let make_driver = |svc: &str| {
    format!(
      r#"
  #include <assert.h>
  #include <stdio.h>
  #include "plugin.h"

  int main(void) {{
    plugin_string_t err = {{NULL, 0}};
    plugin_string_t svc; plugin_string_set(&svc, "{svc}");
    plugin_string_t req_m; plugin_string_set(&req_m, "request");

    // 1. Embedded NUL in config and request name must be preserved end-to-end
    uint8_t cfg_nul[] = {{ 8, 'H', 'i', 0, 'T', 'h', 'e', 'r', 'e' }};
    plugin_list_u8_t cfg = {{ cfg_nul, sizeof(cfg_nul) }};
    assert(exports_cordis_plugin_guest_apply(&cfg, &err));

    uint8_t req_nul[] = {{ 6, 'A', 'l', 0, 'i', 'c', 'e', 41 }};
    plugin_list_u8_t payload = {{ req_nul, sizeof(req_nul) }};
    plugin_list_u8_t ret = {{NULL, 0}};
    assert(exports_cordis_plugin_guest_on_call(&svc, &req_m, &payload, &ret, &err));
    const uint8_t expected_prefix[] = {{ 17, 'H', 'i', 0, 'T', 'h', 'e', 'r', 'e', ',', ' ', 'A', 'l', 0, 'i', 'c', 'e', '!', 42 }};
    assert(ret.len >= sizeof(expected_prefix));
    assert(memcmp(ret.ptr, expected_prefix, sizeof(expected_prefix)) == 0);
    free(ret.ptr);

    // 2. Valid multibyte UTF-8 (2-byte, 3-byte, 4-byte) accepted
    uint8_t valid_utf8[] = {{ 9, 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0xF0, 0x9F, 0x9A, 0x80 }};
    plugin_list_u8_t ok_cfg = {{ valid_utf8, sizeof(valid_utf8) }};
    assert(exports_cordis_plugin_guest_apply(&ok_cfg, &err));

    // 3. Max u32 count (0xFFFFFFFF) accepted
    uint8_t max_u32_req[] = {{ 1, 'x', 0xFF, 0xFF, 0xFF, 0xFF, 0x0F }};
    plugin_list_u8_t max_payload = {{ max_u32_req, sizeof(max_u32_req) }};
    ret.ptr = NULL; ret.len = 0;
    assert(exports_cordis_plugin_guest_on_call(&svc, &req_m, &max_payload, &ret, &err));
    free(ret.ptr);

    // 4. 5th-byte u32 varint overflow rejected
    uint8_t overflow_req[] = {{ 1, 'x', 0x80, 0x80, 0x80, 0x80, 0x10 }};
    plugin_list_u8_t ov_payload = {{ overflow_req, sizeof(overflow_req) }};
    assert(!exports_cordis_plugin_guest_on_call(&svc, &req_m, &ov_payload, &ret, &err));
    plugin_string_free(&err);

    // 5. Invalid UTF-8 sequences rejected (lone continuation, overlong, surrogate, >U+10FFFF, truncated, 0xFF)
    const uint8_t bad1[] = {{ 1, 0x80 }};
    const uint8_t bad2[] = {{ 2, 0xC0, 0xAF }};
    const uint8_t bad3[] = {{ 3, 0xE0, 0x80, 0xAF }};
    const uint8_t bad4[] = {{ 3, 0xED, 0xA0, 0x80 }};
    const uint8_t bad5[] = {{ 4, 0xF4, 0x90, 0x80, 0x80 }};
    const uint8_t bad6[] = {{ 2, 0xE2, 0x82 }};
    const uint8_t bad7[] = {{ 1, 0xFF }};
    const uint8_t *bads[] = {{ bad1, bad2, bad3, bad4, bad5, bad6, bad7 }};
    const size_t bad_lens[] = {{ sizeof(bad1), sizeof(bad2), sizeof(bad3), sizeof(bad4), sizeof(bad5), sizeof(bad6), sizeof(bad7) }};
    for (size_t i = 0; i < 7; ++i) {{
      plugin_list_u8_t bad_cfg = {{ (uint8_t *)bads[i], bad_lens[i] }};
      assert(!exports_cordis_plugin_guest_apply(&bad_cfg, &err));
      plugin_string_free(&err);
    }}
    puts("OK");
    return 0;
  }}
  "#
    )
  };

  // Test C example
  {
    let (label, rel_path, svc) = ("c-example", "examples/wasm-plugin-c/src/plugin.c", "example");
    let src = std::fs::read_to_string(root.join(rel_path)).unwrap().replace("{{project_name}}", svc);
    let src_file = tmp.path().join(format!("{label}.c"));
    let drv_file = tmp.path().join(format!("{label}_driver.c"));
    let bin_file = tmp.path().join(label);
    std::fs::write(&src_file, src).unwrap();
    std::fs::write(&drv_file, make_driver(svc)).unwrap();

    let comp = Command::new("cc").args(["-Wall", "-Wextra", "-Werror", "-I"]).arg(tmp.path()).arg(&src_file).arg(&drv_file).arg("-o").arg(&bin_file).output().expect("compile C guest");
    assert!(comp.status.success(), "{label} compile failed:\n{}", String::from_utf8_lossy(&comp.stderr));

    let run = Command::new(&bin_file).output().expect("run C guest");
    assert!(run.status.success(), "{label} run failed:\n{}", String::from_utf8_lossy(&run.stderr));
  }

  // Test C++ example (compiled with -std=c++20 -fno-exceptions)
  {
    let (label, rel_path, svc) = ("cpp-example", "examples/wasm-plugin-cpp/src/plugin.cpp", "example");
    let src = std::fs::read_to_string(root.join(rel_path)).unwrap().replace("{{project_name}}", svc);
    let src_file = tmp.path().join(format!("{label}.cpp"));
    let drv_file = tmp.path().join(format!("{label}_driver.c"));
    let bin_file = tmp.path().join(label);
    std::fs::write(&src_file, src).unwrap();
    std::fs::write(&drv_file, make_driver(svc)).unwrap();

    let comp = Command::new("c++")
      .args(["-std=c++20", "-fno-exceptions", "-Wall", "-Wextra", "-Werror", "-I"])
      .arg(tmp.path())
      .arg(&src_file)
      .arg(&drv_file)
      .arg("-o")
      .arg(&bin_file)
      .output()
      .expect("compile C++ guest");
    assert!(comp.status.success(), "{label} compile failed:\n{}", String::from_utf8_lossy(&comp.stderr));

    let run = Command::new(&bin_file).output().expect("run C++ guest");
    assert!(run.status.success(), "{label} run failed:\n{}", String::from_utf8_lossy(&run.stderr));
  }
}

#[test]
fn js_ts_and_go_guest_decoders_reject_overflow_and_invalid_utf8() {
  let root = repo_root();
  let tmp = TestProject::new("js-ts-go-verify");

  // 1. JS and TS via Node.js (v22 native --experimental-strip-types for TS)
  let host_stub = tmp.path().join("host_stub.mjs");
  std::fs::write(&host_stub, "export function provide() {}\nexport function emit() {}\nexport function call(_s, _m, p) { return p; }\n").unwrap();

  for (label, rel_path, svc, is_ts) in [("js-example", "examples/wasm-plugin-js/src/plugin.js", "example", false), ("ts-example", "examples/wasm-plugin-ts/src/plugin.ts", "example", true)] {
    let raw = std::fs::read_to_string(root.join(rel_path)).unwrap().replace("{{project_name}}", svc).replace("'cordis:plugin/host@1.0.0'", "'./host_stub.mjs'");
    let ext = if is_ts { "mts" } else { "mjs" };
    let guest_file = tmp.path().join(format!("{label}.{ext}"));
    std::fs::write(&guest_file, raw).unwrap();

    let runner = tmp.path().join(format!("run_{label}.mjs"));
    std::fs::write(
      &runner,
      format!(
        r#"
  import assert from 'node:assert/strict'
  import {{ guest }} from './{label}.{ext}'

  const svc = {svc:?}
  // Valid apply + request
  guest.apply(Uint8Array.from([5, 72, 101, 108, 108, 111]))
  const maxU32Req = Uint8Array.from([1, 120, 0xff, 0xff, 0xff, 0xff, 0x0f])
  assert.ok(guest.onCall(svc, 'request', maxU32Req).length > 0)

  // 5th-byte u32 varint overflow rejected
  const overflowReq = Uint8Array.from([1, 120, 0x80, 0x80, 0x80, 0x80, 0x10])
  assert.throws(() => guest.onCall(svc, 'request', overflowReq))

  // Invalid UTF-8 rejected (fatal TextDecoder)
  for (const bad of [
    Uint8Array.from([2, 0xff, 0xfe]),
    Uint8Array.from([2, 0xc0, 0xaf]),
    Uint8Array.from([3, 0xed, 0xa0, 0x80]),
  ]) {{
    assert.throws(() => guest.apply(bad))
  }}
  console.log('OK')
  "#
      ),
    )
    .unwrap();

    let mut cmd = Command::new("node");
    if is_ts {
      cmd.arg("--experimental-strip-types");
    }
    let out = cmd.arg(&runner).current_dir(tmp.path()).output().expect("spawn node");
    assert!(out.status.success(), "{label} node test failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
  }

  // 2. Go example via `go test` with tiny local stubs
  {
    let (label, rel_path, pkg_name) = ("go-example", "examples/wasm-plugin-go/main.go", "cordis-example-wasm-plugin-go");
    let mod_dir = tmp.path().join(label);
    std::fs::create_dir_all(mod_dir.join("internal/gen/cordis/plugin/guest")).unwrap();
    std::fs::create_dir_all(mod_dir.join("internal/gen/cordis/plugin/host")).unwrap();
    std::fs::create_dir_all(mod_dir.join("stubcm")).unwrap();

    std::fs::write(mod_dir.join("go.mod"), format!("module {pkg_name}\n\ngo 1.22\n\nrequire go.bytecodealliance.org/cm v0.0.0\n\nreplace go.bytecodealliance.org/cm => ./stubcm\n")).unwrap();
    std::fs::write(mod_dir.join("stubcm/go.mod"), "module go.bytecodealliance.org/cm\n\ngo 1.22\n").unwrap();
    std::fs::write(
      mod_dir.join("stubcm/cm.go"),
      r#"package cm
  type List[T any] struct { s []T }
  func (l List[T]) Slice() []T { return l.s }
  func ToList[T any](s []T) List[T] { return List[T]{s: s} }
  type Result[Shape any, OK any, Err any] struct { ok OK; err Err; isErr bool }
  func OK[R any, T any](v T) R { var r R; return r }
  func Err[R any, T any](v T) R { var r R; return r }
  "#,
    )
    .unwrap();
    std::fs::write(
      mod_dir.join("internal/gen/cordis/plugin/guest/guest.go"),
      r#"package guest
  import "go.bytecodealliance.org/cm"
  var Exports struct {
  	Apply   func(cm.List[uint8]) cm.Result[string, struct{}, string]
  	OnEvent func(string, cm.List[uint8]) cm.Result[string, struct{}, string]
  	OnCall  func(string, string, cm.List[uint8]) cm.Result[string, cm.List[uint8], string]
  	Dispose func()
  }
  "#,
    )
    .unwrap();
    std::fs::write(
      mod_dir.join("internal/gen/cordis/plugin/host/host.go"),
      r#"package host
  import "go.bytecodealliance.org/cm"
  func Provide(string) cm.Result[string, struct{}, string] { return cm.OK[cm.Result[string, struct{}, string]](struct{}{}) }
  func Call(string, string, cm.List[uint8]) cm.Result[string, cm.List[uint8], string] { return cm.OK[cm.Result[string, cm.List[uint8], string]](cm.ToList([]byte(nil))) }
  func Emit(string, cm.List[uint8]) cm.Result[string, uint32, string] { return cm.OK[cm.Result[string, uint32, string]](uint32(0)) }
  "#,
    )
    .unwrap();

    let raw_go = std::fs::read_to_string(root.join(rel_path)).unwrap().replace("{{project_name}}", pkg_name);
    std::fs::write(mod_dir.join("main.go"), raw_go).unwrap();
    std::fs::write(
      mod_dir.join("main_test.go"),
      r#"package main

  import "testing"

  func TestPostcardHardening(t *testing.T) {
  	// Valid string with embedded NUL + max u32 count
  	valid := []byte{4, 'a', 0, 'b', 'c', 0xFF, 0xFF, 0xFF, 0xFF, 0x0F}
  	req, err := decodePluginRequest(valid)
  	if err != nil || req.Name != "a\x00bc" || req.Count != 0xFFFFFFFF {
  		t.Fatalf("expected valid decode, got req=%+v err=%v", req, err)
  	}
  	// 5th-byte u32 overflow in count
  	overflowCount := []byte{1, 'x', 0x80, 0x80, 0x80, 0x80, 0x10}
  	if _, err := decodePluginRequest(overflowCount); err == nil {
  		t.Fatal("expected error for 5th-byte u32 overflow")
  	}
  	// 5th-byte u32 overflow in string length
  	overflowLen := []byte{0x80, 0x80, 0x80, 0x80, 0x10}
  	if _, _, err := readPostcardString(overflowLen); err == nil {
  		t.Fatal("expected error for u32 string length overflow")
  	}
  	// Invalid UTF-8 rejected
  	for _, bad := range [][]byte{
  		{2, 0xFF, 0xFE},
  		{2, 0xC0, 0xAF},
  		{3, 0xED, 0xA0, 0x80},
  	} {
  		if _, _, err := readPostcardString(bad); err == nil {
  			t.Fatalf("expected error for invalid UTF-8 %x", bad)
  		}
  	}
  }
  "#,
    )
    .unwrap();

    let out = Command::new("go").args(["test", "-v", "."]).current_dir(&mod_dir).output().expect("spawn go test");
    assert!(out.status.success(), "{label} go test failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
  }
}

#[cfg(unix)]
#[test]
fn preset_cargo_target_dir_aligns_host_env_and_ignores_dotenv() {
  let cordis_bin = env!("CARGO_BIN_EXE_cordis");

  let run_case = |tag: &str, pkg: &str, wasm_name: &str, id: &str, stale_in_src: bool, dotenv_target: bool, host_env: Option<&str>, extra_args: &[&str]| -> TestProject {
    let dir = TestProject::new(tag);
    let src_dir = dir.path().join("rust-plug");
    std::fs::create_dir_all(src_dir.join("src")).unwrap();
    std::fs::write(src_dir.join("Cargo.toml"), format!("[package]\nname = \"{pkg}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")).unwrap();
    std::fs::write(src_dir.join("src/lib.rs"), "").unwrap();

    if stale_in_src {
      let stale_dir = src_dir.join("target/wasm32-wasip2/release");
      std::fs::create_dir_all(&stale_dir).unwrap();
      std::fs::write(stale_dir.join(wasm_name), VALID_COMPONENT_WASM_A).unwrap();
    }
    if dotenv_target {
      let dt = dir.path().join("dotenv-target");
      let stale_dt = dt.join("wasm32-wasip2/release");
      std::fs::create_dir_all(&stale_dt).unwrap();
      std::fs::write(stale_dt.join(wasm_name), VALID_COMPONENT_WASM_A).unwrap();
      dir.write_file(".env", format!("CARGO_TARGET_DIR={}\n", dt.display()));
    }

    let stub = dir.path().join("fresh_stub.wasm");
    std::fs::write(&stub, VALID_COMPONENT_WASM_B).unwrap();
    let fake_bin = dir.path().join("fake-bin");
    write_exec(
      &fake_bin.join("cargo"),
      &format!(
        "#!/bin/sh\nset -eu\ntarget_root=\"${{CARGO_TARGET_DIR:-target}}\"\nout_dir=\"$target_root/wasm32-wasip2/release\"\nmkdir -p \"$out_dir\"\ncp '{}' \"$out_dir/{wasm_name}\"\n",
        stub.display()
      ),
    );

    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(&cfg_path, format!("plugins: []\nbuilds:\n  - id: {id}\n    source: ./rust-plug\n    output: ./out/plugin.wasm\n    toolchain: rust\n")).unwrap();

    let host_path = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default());
    let mut cmd = Command::new(cordis_bin);
    cmd.arg("build").args(extra_args).args(["--release", cfg_path.to_str().unwrap()]).env("PATH", &host_path);
    match host_env {
      Some("__ABS__") => {
        cmd.env("CARGO_TARGET_DIR", dir.path().join("host-target"));
      }
      Some(v) => {
        cmd.env("CARGO_TARGET_DIR", v);
      }
      None => {
        cmd.env_remove("CARGO_TARGET_DIR");
      }
    }
    let out = cmd.output().expect("spawn cordis build");
    assert!(out.status.success(), "{tag} failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(std::fs::read(dir.path().join("out/plugin.wasm")).unwrap(), VALID_COMPONENT_WASM_B, "{tag}: must read freshly built binary");
    dir
  };

  // 1. Host absolute CARGO_TARGET_DIR overrides stale <source_dir>/target.
  run_case("preset-host-abs-target", "my-plug", "my_plug.wasm", "abs", true, false, Some("__ABS__"), &["--no-env"]);
  // 2. Host relative CARGO_TARGET_DIR resolves consistently against spec.source_dir.
  let rel_dir = run_case("preset-host-rel-target", "rel-plug", "rel_plug.wasm", "rel", false, false, Some("../shared-rel-target"), &["--no-env"]);
  assert!(rel_dir.path().join("shared-rel-target/wasm32-wasip2/release/rel_plug.wasm").is_file());
  // 3. .env CARGO_TARGET_DIR must not desynchronize preset builds when host CARGO_TARGET_DIR is unset.
  run_case("preset-dotenv-ignored", "env-plug", "env_plug.wasm", "dotenv", false, true, None, &[]);
  // 4. Empty host CARGO_TARGET_DIR="" falls back to <source_dir>/target.
  run_case("preset-empty-target", "empty-plug", "empty_plug.wasm", "empty", false, false, Some(""), &["--no-env"]);
}

const FORBIDDEN_0_2_0_SYMBOLS: &[&str] = &["0.2.0", "plugin-with-schema", "config-entry", "lifecycle.init", "lifecycle.on-event", "exports_cordis_plugin_lifecycle_init", "CordisPluginV2"];

fn workspace_root() -> PathBuf {
  Path::new(env!("CARGO_MANIFEST_DIR")).parent().and_then(Path::parent).expect("workspace root").to_path_buf()
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
  for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display())).flatten() {
    let p = entry.path();
    if p.is_dir() {
      collect_files(&p, out);
    } else if p.is_file() {
      out.push(p);
    }
  }
}

#[test]
fn cli_templates_and_examples_match_canonical_wit_1_0_0_with_no_0_2_0_symbols() {
  let root = workspace_root();
  let canonical_wit = std::fs::read_to_string(root.join("crates/cordis-package-wasm/wit/plugin.wit")).expect("read canonical plugin.wit");
  assert_eq!(CANONICAL_CORDIS_PLUGIN_WIT, canonical_wit, "embedded CANONICAL_CORDIS_PLUGIN_WIT must match crates/cordis-package-wasm/wit/plugin.wit");
  assert!(canonical_wit.contains("package cordis:plugin@1.0.0;"));

  let canonical_wasi_http_wit = std::fs::read_to_string(root.join("crates/cordis-package-wasm/wit/wasi-http/proxy.wit")).expect("read canonical proxy.wit");
  assert_eq!(CANONICAL_WASI_HTTP_PROXY_WIT, canonical_wasi_http_wit, "embedded CANONICAL_WASI_HTTP_PROXY_WIT must match crates/cordis-package-wasm/wit/wasi-http/proxy.wit");
  assert!(canonical_wasi_http_wit.contains("package wasi:http@0.2.0;"));

  // 1. Every embedded CLI WASM template has exact WIT parity and zero legacy cordis:plugin@0.2.0 symbols.
  for &tpl in BUILTIN_TEMPLATES {
    if tpl.name().starts_with("wasm-plugin") {
      let wit = tpl.files().iter().find(|f| f.path == "wit/cordis-plugin.wit").unwrap_or_else(|| panic!("{} missing wit/cordis-plugin.wit", tpl.name()));
      assert_eq!(wit.contents, canonical_wit, "{} WIT file drifted from canonical plugin.wit", tpl.name());
    } else if tpl == BuiltinTemplate::WasiHttp {
      let wit = tpl.files().iter().find(|f| f.path == "wit/proxy.wit").unwrap_or_else(|| panic!("{} missing wit/proxy.wit", tpl.name()));
      assert_eq!(wit.contents, canonical_wasi_http_wit, "{} WIT file drifted from canonical wasi-http/proxy.wit", tpl.name());
    }
    for file in tpl.files() {
      for forbidden in FORBIDDEN_0_2_0_SYMBOLS {
        if matches!(tpl, BuiltinTemplate::WasiHttp | BuiltinTemplate::WasiCloud) && file.path.starts_with("wit/") && *forbidden == "0.2.0" {
          continue;
        }
        assert!(!file.contents.contains(forbidden), "CLI template {} file {} contains forbidden legacy symbol {forbidden:?}", tpl.name(), file.path);
      }
    }
  }

  // 2. Scan all files on disk under crates/cordis-cli/templates/.
  let mut tpl_files = Vec::new();
  collect_files(&root.join("crates/cordis-cli/templates"), &mut tpl_files);
  assert!(!tpl_files.is_empty());
  for path in tpl_files {
    let body = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    for forbidden in FORBIDDEN_0_2_0_SYMBOLS {
      assert!(!body.contains(forbidden), "template file {} contains forbidden legacy symbol {forbidden:?}", path.display());
    }
  }

  // 3. Verify examples/wit/cordis-plugin.wit parity and absence of 0.2.0 symbols in examples/wasm-plugin-*.
  let examples_dir = root.join("examples");
  let examples_wit_path = examples_dir.join("wit/cordis-plugin.wit");
  let examples_wit = std::fs::read_to_string(&examples_wit_path).unwrap_or_else(|e| panic!("read {}: {e}", examples_wit_path.display()));
  assert_eq!(examples_wit, canonical_wit, "examples/wit/cordis-plugin.wit drifted from canonical plugin.wit");
  for forbidden in FORBIDDEN_0_2_0_SYMBOLS {
    assert!(!examples_wit.contains(forbidden), "example file {} contains forbidden legacy symbol {forbidden:?}", examples_wit_path.display());
  }
  for name in ["wasm-plugin-c", "wasm-plugin-cpp", "wasm-plugin-go", "wasm-plugin-js", "wasm-plugin-python", "wasm-plugin-ts"] {
    let ex_dir = examples_dir.join(name);
    if !ex_dir.is_dir() {
      continue;
    }
    let mut ex_files = Vec::new();
    collect_files(&ex_dir, &mut ex_files);
    for path in ex_files {
      if path.extension().and_then(|e| e.to_str()).is_some_and(|e| matches!(e, "c" | "cpp" | "go" | "py" | "js" | "ts" | "wit")) {
        let body = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        for forbidden in FORBIDDEN_0_2_0_SYMBOLS {
          assert!(!body.contains(forbidden), "example file {} contains forbidden legacy symbol {forbidden:?}", path.display());
        }
      }
    }
  }
}

#[test]
fn wit_world_validation_removes_plugin_with_schema_and_rust_preset_works() {
  assert_eq!(SUPPORTED_WIT_WORLDS, &["plugin", "wasi-http", "wasi-cloud"]);
  assert_eq!(validate_wit_world("plugin"), Ok("plugin"));
  assert_eq!(validate_wit_world("wasi-http"), Ok("wasi-http"));
  assert_eq!(validate_wit_world("wasi-cloud"), Ok("wasi-cloud"));
  let world_err = validate_wit_world("plugin-with-schema").unwrap_err();
  assert!(world_err.contains("unsupported") || world_err.contains("world"), "unexpected error: {world_err}");

  let dir = TestProject::new("rust-preset");
  let rust_dir = dir.path().join("rust-plug");
  std::fs::create_dir_all(rust_dir.join("src")).unwrap();
  std::fs::write(rust_dir.join("Cargo.toml"), "[package]\nname=\"p\"\nversion=\"0.1.0\"\n").unwrap();
  assert_eq!(detect_plugin_toolchain(&rust_dir), Some(PluginToolchain::Rust));
  let rust_steps = preset_build_steps(PluginToolchain::Rust, "wasm32-wasip2", true);
  assert_eq!(rust_steps, vec![vec!["cargo", "build", "--target", "wasm32-wasip2", "--release"]]);

  let empty_ignore = std::collections::HashSet::new();
  assert!(matches_source_watch_path_with_filters("src/lib.rs", PluginToolchain::Rust, &[], &empty_ignore, None));
  assert!(!matches_source_watch_path_with_filters("target/wasm32-wasip2/release/p.wasm", PluginToolchain::Rust, &[], &empty_ignore, None));

  assert_eq!(BuiltinTemplate::from_name("wasm-plugin"), Some(BuiltinTemplate::WasmPlugin));
  assert_eq!(BuiltinTemplate::from_name("wasm-plugin-js"), None);
  assert_eq!(BuiltinTemplate::from_name("wasm-plugin-ts"), None);
}

fn extract_call_args(source: &str, callee: &str) -> Vec<Vec<String>> {
  let mut calls = Vec::new();
  let mut search_from = 0;
  while let Some(rel) = source[search_from..].find(callee) {
    let start = search_from + rel;
    let after_name = start + callee.len();
    let prev_ok = start == 0 || !source[..start].chars().next_back().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    search_from = after_name;
    if !prev_ok {
      continue;
    }
    let rest = &source[after_name..];
    let ws_len = rest.len() - rest.trim_start().len();
    let open_idx = after_name + ws_len;
    if !source[open_idx..].starts_with('(') {
      continue;
    }
    let mut depth = 0usize;
    let mut arg_start = open_idx + 1;
    let mut args = Vec::new();
    for (offset, ch) in source[open_idx..].char_indices() {
      match ch {
        '(' => depth += 1,
        ')' => {
          depth -= 1;
          if depth == 0 {
            let tail = source[arg_start..open_idx + offset].trim();
            if !tail.is_empty() || !args.is_empty() {
              args.push(tail.to_string());
            }
            calls.push(args);
            search_from = open_idx + offset + 1;
            break;
          }
        }
        ',' if depth == 1 => {
          args.push(source[arg_start..open_idx + offset].trim().to_string());
          arg_start = open_idx + offset + 1;
        }
        _ => {}
      }
    }
  }
  calls
}

fn assert_c_emit_contract(label: &str, source: &str) {
  let calls = extract_call_args(source, "cordis_plugin_host_emit");
  assert!(!calls.is_empty(), "{label} must call cordis_plugin_host_emit");
  for args in calls {
    assert_eq!(args.len(), 4, "{label} must call cordis_plugin_host_emit with 4 arguments (&topic, &data, &delivered, &err), got {args:?}");
    assert!(args.iter().all(|arg| !arg.is_empty()), "{label} has empty argument in cordis_plugin_host_emit call: {args:?}");
    let err_arg = &args[3];
    let free_call = format!("plugin_string_free({err_arg})");
    assert!(source.contains(&free_call), "{label} must free emit error string with `{free_call}`");
  }
}

fn extract_js_dispose_body(source: &str) -> Option<&str> {
  let start = source.find("dispose(")?;
  let brace_rel = source[start..].find('{')?;
  let body_start = start + brace_rel + 1;
  let mut depth = 1usize;
  for (offset, ch) in source[body_start..].char_indices() {
    match ch {
      '{' => depth += 1,
      '}' => {
        depth -= 1;
        if depth == 0 {
          return Some(&source[body_start..body_start + offset]);
        }
      }
      _ => {}
    }
  }
  None
}

fn assert_js_dispose_guards_emit(label: &str, source: &str) {
  let body = extract_js_dispose_body(source).unwrap_or_else(|| panic!("{label} missing dispose() block"));
  let try_idx = body.find("try").unwrap_or_else(|| panic!("{label} dispose() must guard emit with try/catch"));
  let emit_idx = body.find("emit(").unwrap_or_else(|| panic!("{label} dispose() must call emit(...)"));
  let catch_idx = body.find("catch").unwrap_or_else(|| panic!("{label} dispose() must guard emit with try/catch"));
  assert!(try_idx < emit_idx && emit_idx < catch_idx, "{label} dispose() must wrap emit(...) inside try {{ ... }} catch");
}

fn extract_py_dispose_body(source: &str) -> Option<String> {
  let mut lines = source.lines();
  let def_line = lines.find(|line| line.trim_start().starts_with("def dispose("))?;
  let def_indent = def_line.len() - def_line.trim_start().len();
  let mut body = Vec::new();
  for line in lines {
    if line.trim().is_empty() {
      body.push(line);
      continue;
    }
    let indent = line.len() - line.trim_start().len();
    if indent <= def_indent {
      break;
    }
    body.push(line);
  }
  Some(body.join("\n"))
}

fn assert_py_dispose_guards_emit(label: &str, source: &str) {
  let body = extract_py_dispose_body(source).unwrap_or_else(|| panic!("{label} missing def dispose(...)"));
  let try_idx = body.find("try:").unwrap_or_else(|| panic!("{label} dispose() must guard host.emit with try/except"));
  let emit_idx = body.find("host.emit(").unwrap_or_else(|| panic!("{label} dispose() must call host.emit(...)"));
  let except_idx = body.find("except").unwrap_or_else(|| panic!("{label} dispose() must guard host.emit with try/except"));
  assert!(try_idx < emit_idx && emit_idx < except_idx, "{label} dispose() must wrap host.emit(...) inside try/except");
}

#[test]
fn polyglot_examples_and_templates_enforce_emit_arity_and_dispose_guards() {
  assert_eq!(extract_call_args("(void)cordis_plugin_host_emit(&topic, &data);", "cordis_plugin_host_emit"), vec![vec!["&topic".to_string(), "&data".to_string()]]);

  let root = workspace_root();

  for rel in ["examples/wasm-plugin-c/src/plugin.c", "examples/wasm-plugin-cpp/src/plugin.cpp"] {
    let body = std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
    assert_c_emit_contract(rel, &body);
  }

  for rel in ["examples/wasm-plugin-js/src/plugin.js", "examples/wasm-plugin-ts/src/plugin.ts"] {
    let body = std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
    assert_js_dispose_guards_emit(rel, &body);
  }

  let py_body = std::fs::read_to_string(root.join("examples/wasm-plugin-python/app.py")).unwrap_or_else(|e| panic!("read examples/wasm-plugin-python/app.py: {e}"));
  assert_py_dispose_guards_emit("examples/wasm-plugin-python/app.py", &py_body);
}

#[cfg(unix)]
#[tokio::test]
async fn custom_build_filters_dangerous_env_keys_and_preserves_safe_vars() {
  let dir = TestProject::new("custom-build-env-filter");
  let src_dir = dir.path().join("src");
  std::fs::create_dir_all(&src_dir).unwrap();
  let stub = dir.path().join("stub.wasm");
  std::fs::write(&stub, [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]).unwrap();
  let dump = dir.path().join("env_dump.txt");
  let out = dir.path().join("out.wasm");

  let cfg = PluginBuildConfig {
    id: Some("env-filter-plug".into()),
    source: src_dir.to_string_lossy().into(),
    output: out.to_string_lossy().into(),
    build: vec![
      "sh".into(),
      "-c".into(),
      format!(
        "printf 'LD_PRELOAD=%s\\nDYLD_INSERT_LIBRARIES=%s\\nRUSTFLAGS=%s\\nPATH=%s\\nSAFE_CUSTOM_VAR=%s\\n' \
           \"$LD_PRELOAD\" \"$DYLD_INSERT_LIBRARIES\" \"$RUSTFLAGS\" \"$PATH\" \"$SAFE_CUSTOM_VAR\" > '{}' && cp '{}' '{}'",
        dump.display(),
        stub.display(),
        out.display()
      ),
    ],
    toolchain: None,
    world: None,
    sign_key: None,
    watch: vec![],
    watch_ignore: vec![],
    ignore_dirs: vec![],
    watch_extensions: vec![],
    artifact: None,
  };
  let specs = resolve_plugin_builds(dir.path(), &[cfg], &BuildRunOptions::default()).unwrap();
  let mut env_map = BTreeMap::new();
  env_map.insert("LD_PRELOAD".into(), "/evil/preload.so".into());
  env_map.insert("DYLD_INSERT_LIBRARIES".into(), "/evil/insert.dylib".into());
  env_map.insert("RUSTFLAGS".into(), "--evil-flag".into());
  env_map.insert("PATH".into(), "/evil/bin".into());
  env_map.insert("SAFE_CUSTOM_VAR".into(), "safe-value-123".into());

  build_single_plugin_with_signing_and_env(&specs[0], None, Some(&env_map)).await.expect("custom build must succeed");
  let dumped = std::fs::read_to_string(&dump).unwrap();
  assert!(dumped.contains("LD_PRELOAD=\n"), "LD_PRELOAD must not be injected: {dumped}");
  assert!(dumped.contains("DYLD_INSERT_LIBRARIES=\n"), "DYLD_INSERT_LIBRARIES must not be injected: {dumped}");
  assert!(dumped.contains("RUSTFLAGS=\n"), "RUSTFLAGS must not be injected: {dumped}");
  assert!(!dumped.contains("PATH=/evil/bin\n"), "PATH from .env must not override host PATH: {dumped}");
  assert!(dumped.contains("SAFE_CUSTOM_VAR=safe-value-123\n"), "safe custom var must be preserved: {dumped}");
}

#[cfg(unix)]
#[test]
fn default_rust_plugin_build_invokes_cargo_metadata_once() {
  let dir = TestProject::new("cargo-metadata-once");
  let plugin_dir = dir.path().join("plug");
  std::fs::create_dir_all(plugin_dir.join("src")).unwrap();
  std::fs::write(plugin_dir.join("Cargo.toml"), "[package]\nname = \"meta-once-plug\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n").unwrap();
  std::fs::write(plugin_dir.join("src/lib.rs"), "pub fn noop() {}\n").unwrap();

  let count_file = dir.path().join("metadata_count.log");
  let bin_dir = dir.path().join("bin");
  std::fs::create_dir_all(&bin_dir).unwrap();
  let real_cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
  let fake_cargo = bin_dir.join("cargo");
  std::fs::write(
      &fake_cargo,
      format!(
        "#!/bin/sh\nset -eu\nif [ \"${{1:-}}\" = \"metadata\" ]; then\n  printf '1\\n' >> '{}'\n  exec '{}' \"$@\"\nfi\nif [ \"${{1:-}}\" = \"build\" ]; then\n  out_dir=\"$CARGO_TARGET_DIR/wasm32-wasip2/debug\"\n  mkdir -p \"$out_dir\"\n  printf '\\000asm\\015\\000\\001\\000' > \"$out_dir/meta_once_plug.wasm\"\n  exit 0\nfi\nexec '{}' \"$@\"\n",
        count_file.display(),
        real_cargo,
        real_cargo
      ),
    )
    .unwrap();
  std::fs::set_permissions(&fake_cargo, std::fs::Permissions::from_mode(0o755)).unwrap();

  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "builds:\n  - id: meta-once\n    source: ./plug\n    output: ./dist/meta-once.wasm\n").unwrap();

  let orig_path = std::env::var("PATH").unwrap_or_default();
  let out = Command::new(env!("CARGO_BIN_EXE_cordis"))
    .args(["build", &cfg_path.to_string_lossy(), "--no-env"])
    .env("CARGO", &fake_cargo)
    .env("PATH", format!("{}:{orig_path}", bin_dir.display()))
    .output()
    .expect("run cordis build");
  assert!(out.status.success(), "cordis build failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
  assert!(dir.path().join("dist/meta-once.wasm").is_file());
  let invocations = std::fs::read_to_string(&count_file).unwrap_or_default().lines().count();
  assert_eq!(invocations, 1, "expected exactly 1 cargo metadata invocation per default Rust plugin build, got {invocations}");
}

#[cfg(unix)]
#[tokio::test]
async fn build_watch_builds_initially_and_exits_cleanly_on_shutdown() {
  let dir = TestProject::new("build-watch-shutdown");
  let src_dir = dir.path().join("src");
  std::fs::create_dir_all(&src_dir).unwrap();
  let stub = dir.path().join("stub.wasm");
  std::fs::write(&stub, [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]).unwrap();
  let out_wasm = dir.path().join("out.wasm");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(
    &cfg_path,
    format!("builds:\n  - id: watch-plug\n    source: \"{}\"\n    output: \"{}\"\n    build: [sh, -c, \"cp '{}' '{}'\"]\n", src_dir.display(), out_wasm.display(), stub.display(), out_wasm.display()),
  )
  .unwrap();

  let opts = BuildOptions { path: cfg_path.to_string_lossy().into(), env: crate::common::no_env_opts(), watch: true, ..Default::default() };
  let env = load_cli_env_for_config(&opts.path, &opts.env, None).unwrap();
  let code = run_build(&opts, cordis_cli::BuildExec { cli_env: Some(&env), output: CliOutputOptions::default(), ..Default::default() }, std::future::ready(()))
    .await
    .expect("build --watch must exit cleanly on shutdown");
  assert_eq!(code, 0);
  assert!(out_wasm.is_file());
}

#[tokio::test]
async fn hardening_target_validation_key_loader_env_scrubbing_and_build_trust_flags() {
  // 1. --target Cargo flag injection & traversal rejection across validator, CLI parser, and resolver.
  for valid in ["wasm32-wasip2", "wasm32-unknown-unknown", "wasm32-wasip1"] {
    assert_eq!(validate_wasm_build_target(valid).unwrap(), valid);
  }
  for bad in ["", "--release", "-Zbuild-std", "wasm32-wasip2 --release", "wasm32/wasip2", "..", "wasm32..wasip2", "wasm32\0wasip2", " wasm32-wasip2"] {
    assert_err_contains(validate_wasm_build_target(bad), "target");
    assert_err_contains(parse_args(&sv(&["build", "--target", bad]), WorkerConfig::default()), "target");
    assert_err_contains(parse_args(&sv(&["dev", "--target", bad]), WorkerConfig::default()), "target");
    assert_err_contains(parse_args(&sv(&["doctor", "--target", bad]), WorkerConfig::default()), "target");
  }
  let dir = TestProject::new("hardening-wave");
  let bad_opts = BuildRunOptions { target: "--release".into(), ..Default::default() };
  let sample_cfg = PluginBuildConfig {
    id: Some("p".into()),
    source: "src".into(),
    toolchain: None,
    world: None,
    sign_key: None,
    watch: vec![],
    watch_ignore: vec![],
    ignore_dirs: vec![],
    watch_extensions: vec![],
    build: vec!["true".into()],
    output: "p.wasm".into(),
    artifact: None,
  };
  assert_err_contains(resolve_plugin_builds(dir.path(), &[sample_cfg], &bad_opts), "target");

  // 2. Symlink & permissive mode rejection on secret key loader (sync + async).
  #[cfg(unix)]
  {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let (sk, pk) = (dir.path().join("k.sk"), dir.path().join("k.pk"));
    run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), role: Default::default(), out_trust_store: None, force: true }).unwrap();
    let link = dir.path().join("k-link.sk");
    symlink(&sk, &link).unwrap();
    assert_err_contains(validate_secret_key_permissions(&link), "symbolic link");
    assert_err_contains(load_secret_key(&link), "symbolic link");
    assert_err_contains(load_secret_key_async(&link).await, "symbolic link");

    std::fs::set_permissions(&sk, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_secret_key(&sk).unwrap_err().contains("0644"), "load_secret_key must reject 0644 mode");
    assert!(load_secret_key_async(&sk).await.unwrap_err().contains("0644"), "load_secret_key_async must reject 0644 mode");
    std::fs::set_permissions(&sk, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_secret_key(&sk).is_ok());
    assert!(load_secret_key_async(&sk).await.is_ok());
  }

  // 3. Expanded dangerous env key filtering (while preserving safe CARGO_PKG_NAME).
  for k in ["SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "CARGO", "CARGO_PROFILE_RELEASE_OPT_LEVEL", "CARGO_ALIAS_X", "RUSTUP_TOOLCHAIN"] {
    assert!(is_dangerous_env_key(k), "{k} must be classified as dangerous");
  }
  assert!(!is_dangerous_env_key("CARGO_PKG_NAME"));

  // 4. `cordis build` trust flags & `cordis wit --world wasi-http` parsing + export.
  let parsed_build = parse_args(&sv(&["build", "--trust-key", "a.pk", "--trust-store", "b.store", "--allow-unsigned-wasm", "--world", "wasi-http"]), WorkerConfig::default()).unwrap();
  match parsed_build {
    CliAction::Build(o) => {
      assert_eq!(o.trust_keys, vec!["a.pk".to_owned(), "b.store".to_owned()]);
      assert!(o.allow_unsigned_wasm);
      assert_eq!(o.build.world.as_deref(), Some("wasi-http"));
    }
    other => panic!("expected Build action, got {other:?}"),
  }
  let parsed_wit = parse_args(&sv(&["wit", "--world", "wasi-http"]), WorkerConfig::default()).unwrap();
  assert_eq!(parsed_wit, CliAction::Wit { version: "0.2.0".into(), world: "wasi-http".into(), out_path: None });
  let (v, wit_src) = resolve_wit_contract_for_world("0.2.0", "wasi-http").unwrap();
  assert_eq!(v, "0.2.0");
  assert!(wit_src.contains("package wasi:http@0.2.0;"));
  assert!(run_wit_for_world("0.2.0", "wasi-http", None).unwrap().contains("world proxy"));
  assert_err_contains(resolve_wit_contract_for_world("9.9.9", "wasi-http"), "9.9.9");

  // 5. `--world` honored in resolve_plugin_builds & exported as CORDIS_WIT_WORLD to build command.
  #[cfg(unix)]
  {
    let src_dir = dir.path().join("world-plug");
    std::fs::create_dir_all(&src_dir).unwrap();
    let stub = dir.path().join("stub.wasm");
    std::fs::write(&stub, VALID_COMPONENT_WASM_A).unwrap();
    let env_dump = dir.path().join("world.env");
    let out_wasm = dir.path().join("world_out.wasm");
    let cfg = PluginBuildConfig {
      id: Some("wplug".into()),
      source: src_dir.to_string_lossy().into(),
      toolchain: None,
      world: None,
      sign_key: None,
      watch: vec![],
      watch_ignore: vec![],
      ignore_dirs: vec![],
      watch_extensions: vec![],
      build: vec!["sh".into(), "-c".into(), format!("printf '%s' \"$CORDIS_WIT_WORLD\" > '{}' && cp '{}' '{}'", env_dump.display(), stub.display(), out_wasm.display())],
      output: out_wasm.to_string_lossy().into(),
      artifact: None,
    };
    let resolved = resolve_plugin_builds(dir.path(), &[cfg], &BuildRunOptions { world: Some("wasi-http".into()), ..Default::default() }).unwrap();
    assert_eq!(resolved[0].world, "wasi-http");
    build_single_plugin_with_signing_and_env(&resolved[0], None, None).await.unwrap();
    assert_eq!(std::fs::read_to_string(&env_dump).unwrap(), "wasi-http");
  }

  // 6. `cordis doctor` accepts manifest-bound embedded signature and resolves relative --trust-key against project root fallback.
  let proj_root = dir.path().join("doc-proj");
  let sub_cfg_dir = proj_root.join("configs");
  std::fs::create_dir_all(&sub_cfg_dir).unwrap();
  let kp = MlDsa65Keypair::generate().unwrap();
  let pk_dir = sub_cfg_dir.join("keys");
  std::fs::create_dir_all(&pk_dir).unwrap();
  let pk_path = pk_dir.join("root.pk");
  std::fs::write(&pk_path, kp.public_key().to_postcard().unwrap()).unwrap();
  let wasm_path = sub_cfg_dir.join("bound.wasm");
  std::fs::write(&wasm_path, VALID_COMPONENT_WASM_A).unwrap();
  let mut manifest = WasmPluginManifest::new("bound-plug");
  let sig_env = sign_wasm_artifact(kp.secret_key(), VALID_COMPONENT_WASM_A, Some("bound-plug".into()), Some(&manifest)).unwrap();
  manifest = manifest.with_signature(sig_env);
  std::fs::write(sub_cfg_dir.join("bound.wasm.postcard"), encode_postcard(&manifest).unwrap()).unwrap();
  let cfg_path = sub_cfg_dir.join("cordis.yml");
  std::fs::write(&cfg_path, "- id: bound-plug\n  name: ./bound.wasm\n").unwrap();
  let report = run_doctor(
    &DoctorOptions { path: cfg_path.to_string_lossy().into(), trust_keys: vec!["keys/root.pk".into()], env: crate::common::no_env_opts(), ..Default::default() },
    Some(&BTreeMap::new()),
    None,
  );
  let pcheck = report.checks.iter().find(|c| c.name == "plugin:./bound.wasm").expect("plugin check present");
  assert_eq!(pcheck.status, CheckStatus::Pass, "manifest-bound embedded signature must pass doctor: {pcheck:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn dev_auto_trusts_explicit_sign_key_under_strict_policy() {
  let dir = TestProject::new("dev-sign-key-autotrust");
  let (sk, pk) = (dir.path().join("dev.sk"), dir.path().join("dev.pk"));
  run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), role: Default::default(), out_trust_store: None, force: true }).unwrap();
  let src_dir = dir.path().join("plug-src");
  std::fs::create_dir_all(&src_dir).unwrap();
  let stub = dir.path().join("stub.wasm");
  std::fs::write(&stub, build_static_plugin_wasm(&[], &[])).unwrap();
  let out_wasm = dir.path().join("plug.wasm");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, format!("- id: signed-dev-plug\n  name: \"./plug.wasm\"\n  source: \"{}\"\n  build: [sh, -c, \"cp '{}' '{}'\"]\n", src_dir.display(), stub.display(), out_wasm.display()))
    .unwrap();

  // Note: allow_unsigned_wasm = false and trust_keys = [] — `--sign-key` alone must auto-trust its derived public key.
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), env: crate::common::no_env_opts(), allow_unsigned_wasm: false, trust_keys: vec![], ..WorkerConfig::default() };
  let env = load_cli_env_for_config(&cfg.path, &cfg.env, Some(&BTreeMap::new())).unwrap();
  let dev_opts = DevOptions {
    config: cfg,
    build: BuildRunOptions { sign_key: Some(sk.to_string_lossy().into()), ..Default::default() },
    debounce_ms: 20,
    no_hmr: true,
    env: crate::common::no_env_opts(),
    ..Default::default()
  };
  let code =
    run_dev(dev_opts, DevExec { cli_env: Some(&env), ..Default::default() }, std::future::ready(())).await.expect("cordis dev with --sign-key must auto-trust its derived pubkey under strict policy");
  assert_eq!(code, 0);
  assert!(out_wasm.is_file());
  assert!(dir.path().join("plug.wasm.sig").is_file());
}

#[tokio::test]
async fn validate_rust_plugin_source_does_not_panic_in_current_thread_tokio_runtime() {
  let dir = TestProject::new("validate-rust-async-ct");
  let src = dir.path().join("src");
  std::fs::create_dir_all(&src).unwrap();
  std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"async-plug\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n").unwrap();
  std::fs::write(src.join("lib.rs"), "pub fn ok() {}\n").unwrap();

  cordis_cli::validate_rust_plugin_source(dir.path(), "async-plug").expect("validate_rust_plugin_source must succeed without panicking inside current_thread Tokio runtime");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn validate_rust_plugin_source_does_not_panic_in_multi_thread_tokio_runtime() {
  let dir = TestProject::new("validate-rust-async-mt");
  let src = dir.path().join("src");
  std::fs::create_dir_all(&src).unwrap();
  std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"async-plug-mt\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n").unwrap();
  std::fs::write(src.join("lib.rs"), "pub fn ok() {}\n").unwrap();

  cordis_cli::validate_rust_plugin_source(dir.path(), "async-plug-mt").expect("validate_rust_plugin_source must succeed without panicking inside multi_thread Tokio runtime");
}

#[test]
fn resolve_plugin_builds_resolves_cli_sign_key_from_cwd_and_config_sign_key_from_config_dir() {
  let dir = TestProject::new("sign-key-path-resolution");
  let sub = dir.create_dir("nested");
  let src = sub.join("plug-src");
  std::fs::create_dir_all(&src).unwrap();
  std::fs::write(src.join("Cargo.toml"), "[package]\nname = \"p\"\nversion = \"0.1.0\"\n").unwrap();
  let cfg_path = sub.join("cordis.yml");
  std::fs::write(&cfg_path, "builds:\n  - id: p1\n    source: ./plug-src\n    output: ./p1.wasm\n    sign_key: ./cfg.sk\n  - id: p2\n    source: ./plug-src\n    output: ./p2.wasm\n").unwrap();

  let doc = cordis_cli::parse_yaml(&std::fs::read_to_string(&cfg_path).unwrap());
  assert!(doc.errors.is_empty());
  let cfgs = cordis_cli::extract_plugin_builds(&doc.value).expect("extract plugin builds");
  let cwd = std::env::current_dir().unwrap();

  // Config-level sign_key resolves relative to the config directory (`sub`); CLI --sign-key resolves relative to CWD.
  let specs_cli = cordis_cli::resolve_plugin_builds(&sub, &cfgs, &BuildRunOptions { sign_key: Some("cli-rel.sk".into()), ..Default::default() }).expect("resolve with cli sign_key");
  assert_eq!(specs_cli.len(), 2);
  assert_eq!(specs_cli[0].sign_key_path.as_deref(), Some(sub.join("cfg.sk").as_path()));
  assert_eq!(specs_cli[1].sign_key_path.as_deref(), Some(cwd.join("cli-rel.sk").as_path()));

  // Without CLI --sign-key, config-level sign_key still resolves relative to `sub` and p2 has None.
  let specs_cfg = cordis_cli::resolve_plugin_builds(&sub, &cfgs, &BuildRunOptions::default()).expect("resolve with config sign_key");
  assert_eq!(specs_cfg[0].sign_key_path.as_deref(), Some(sub.join("cfg.sk").as_path()));
  assert_eq!(specs_cfg[1].sign_key_path, None);
}

#[cfg(not(feature = "json"))]
#[tokio::test]
async fn run_build_json_fails_fast_without_json_feature() {
  let dir = TestProject::new("build-json-disabled");
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  for watch in [false, true] {
    let opts = BuildOptions { path: cfg_path.to_string_lossy().into_owned(), json: true, watch, env: crate::common::no_env_opts(), ..Default::default() };
    let err = run_build(&opts, cordis_cli::BuildExec::default(), std::future::ready(())).await.expect_err("build --json must fail fast without json feature").to_string();
    assert!(err.contains("`cordis build --json` requires the `json` feature"), "watch={watch} got: {err}");
  }
}

#[cfg(unix)]
#[test]
fn run_command_bounded_sync_enforces_timeout_and_output_cap() {
  let mut cap_cmd = std::process::Command::new("/bin/sh");
  cap_cmd.args(["-c", "printf '0123456789abcdef'"]);
  let (st, out, _) = cordis_cli::run_command_bounded_sync(&mut cap_cmd, "sh-cap", Duration::from_secs(5), 8).expect("bounded sync command");
  assert!(st.success());
  assert_eq!(out, b"01234567");

  let mut timeout_cmd = std::process::Command::new("/bin/sh");
  timeout_cmd.args(["-c", "exec sleep 10"]);
  let err = cordis_cli::run_command_bounded_sync(&mut timeout_cmd, "sh-timeout", Duration::from_millis(40), 1024).expect_err("long command must time out").to_string();
  assert!(err.contains("timed out"), "unexpected timeout error: {err}");
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn doctor_fix_inside_current_thread_tokio_runtime_reuses_single_runtime() {
  use std::os::unix::fs::PermissionsExt;

  let dir = TestProject::new("doctor-fix-ct-rt");
  let wasm_bytes = crate::common::build_static_plugin_wasm(&[], &[]);
  let src_wasm = dir.path().join("fixture.wasm");
  std::fs::write(&src_wasm, &wasm_bytes).unwrap();
  for id in ["p1", "p2"] {
    let pdir = dir.path().join(id);
    std::fs::create_dir_all(&pdir).unwrap();
    let script = pdir.join("build.sh");
    std::fs::write(&script, format!("#!/bin/sh\nset -e\ncp '{}' '{}'\n", src_wasm.display(), dir.path().join(format!("{id}.wasm")).display())).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
  }
  let cfg_path = dir.write_file(
    "cordis.yml",
    "plugins:\n  - id: p1\n    name: ./p1.wasm\n  - id: p2\n    name: ./p2.wasm\nbuilds:\n  - id: p1\n    source: ./p1\n    output: ./p1.wasm\n    build: [./build.sh]\n  - id: p2\n    source: ./p2\n    output: ./p2.wasm\n    build: [./build.sh]\n",
  );
  let opts = cordis_cli::DoctorOptions { path: cfg_path.to_string_lossy().into_owned(), allow_unsigned_wasm: true, env: crate::common::no_env_opts(), fix: true, ..Default::default() };
  let report = cordis_cli::run_doctor(&opts, Some(&BTreeMap::new()), Some(dir.path()));
  assert_eq!(report.fixes.len(), 2, "expected 2 BuildPlugin fixes, got: {:?}", report.fixes);
  assert!(report.fixes.iter().all(|f| f.status == cordis_cli::DoctorFixStatus::Applied), "all fixes must apply: {:?}", report.fixes);
  assert!(dir.path().join("p1.wasm").is_file() && dir.path().join("p2.wasm").is_file());
}

#[cfg(all(unix, feature = "hmr"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_config_reload_refreshes_live_wasm_trust_store_on_sign_key_rotation() {
  use std::os::unix::fs::PermissionsExt;

  let dir = TestProject::new("dev-trust-rotate");
  let src_dir = dir.path().join("plug-src");
  std::fs::create_dir_all(&src_dir).unwrap();

  // Generate two distinct ML-DSA-65 keypairs A and B.
  let (sk_a, pk_a) = (dir.path().join("key_a.sk"), dir.path().join("key_a.pk"));
  let (sk_b, pk_b) = (dir.path().join("key_b.sk"), dir.path().join("key_b.pk"));
  for (sk, pk) in [(&sk_a, &pk_a), (&sk_b, &pk_b)] {
    cordis_cli::run_keygen(&cordis_cli::KeygenOptions {
      out_secret: sk.to_string_lossy().into_owned(),
      out_public: pk.to_string_lossy().into_owned(),
      role: cordis_cli::KeygenRole::WasmPlugin,
      out_trust_store: None,
      force: true,
    })
    .expect("keygen");
  }

  let wasm_bytes = crate::common::build_static_plugin_wasm(&[], &[]);
  let fixture = dir.path().join("fixture.wasm");
  std::fs::write(&fixture, &wasm_bytes).unwrap();
  let script = src_dir.join("build.sh");
  let out_wasm = dir.path().join("plug.wasm");
  std::fs::write(&script, format!("#!/bin/sh\nset -e\ncp '{}' '{}'\n", fixture.display(), out_wasm.display())).unwrap();
  std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

  let mk_cfg = |sk_rel: &str| format!("- id: plug\n  name: \"./plug.wasm\"\n  source: \"./plug-src\"\n  sign_key: \"{sk_rel}\"\n  build: [./build.sh]\n");
  let cfg_path = dir.write_file("cordis.yml", mk_cfg("./key_a.sk"));
  let env = cordis_cli::load_cli_env_for_config(cfg_path.to_str().unwrap(), &crate::common::no_env_opts(), Some(&BTreeMap::new())).unwrap();

  let dev_opts = DevOptions {
    config: WorkerConfig {
      path: cfg_path.to_string_lossy().into_owned(),
      base_url: Some(dir.path().to_string_lossy().into_owned()),
      allow_unsigned_wasm: false,
      env: crate::common::no_env_opts(),
      ..WorkerConfig::default()
    },
    build: BuildRunOptions::default(),
    plugins: vec![],
    skip_build: false,
    debounce_ms: 40,
    hmr_port: 0,
    hmr_port_explicit: false,
    no_hmr: false,
    env: crate::common::no_env_opts(),
  };

  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
  let (shut_tx, shut_rx) = tokio::sync::oneshot::channel::<()>();
  let dev_handle = tokio::spawn(async move {
    run_dev(dev_opts, DevExec { cli_env: Some(&env), ready: Some(ready_tx), output: cordis_cli::CliOutputOptions { quiet: true, ..Default::default() }, ..Default::default() }, async move {
      let _ = shut_rx.await;
    })
    .await
  });

  if tokio::time::timeout(Duration::from_secs(15), ready_rx).await.expect("dev ready timeout").is_err() {
    let res = dev_handle.await.expect("dev task join");
    panic!("run_dev exited before ready: {res:?}");
  }
  let sig_path = dir.path().join("plug.wasm.sig");
  let initial_sig = std::fs::read(&sig_path).expect("initial signature exists");
  let initial_env = cordis_package_wasm::decode_wasm_envelope(&initial_sig).expect("decode initial sig");
  let key_a_id = cordis_cli::load_secret_key(&sk_a).unwrap().public_key().key_id();
  let key_b_id = cordis_cli::load_secret_key(&sk_b).unwrap().public_key().key_id();
  assert_eq!(initial_env.key_id, key_a_id, "initial build must be signed by key A");

  // Rotate sign_key in cordis.yml from key A to key B while cordis dev is running.
  std::fs::write(&cfg_path, mk_cfg("./key_b.sk")).unwrap();

  // Wait deterministically for plug.wasm.sig to be re-signed by key B.
  let rotated = tokio::time::timeout(Duration::from_secs(10), async {
    loop {
      if let Ok(bytes) = std::fs::read(&sig_path)
        && let Ok(env) = cordis_package_wasm::decode_wasm_envelope(&bytes)
        && env.key_id == key_b_id
      {
        return true;
      }
      tokio::task::yield_now().await;
    }
  })
  .await
  .unwrap_or(false);
  assert!(rotated, "cordis dev must rebuild and re-sign plug.wasm with rotated key B");

  let _ = shut_tx.send(());
  let code = tokio::time::timeout(Duration::from_secs(10), dev_handle).await.expect("dev shutdown timeout").expect("dev join").expect("dev ok");
  assert_eq!(code, 0);
}
