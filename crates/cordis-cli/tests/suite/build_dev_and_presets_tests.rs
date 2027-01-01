#[cfg(all(unix, feature = "hmr"))]
use crate::common::spawn_dev_ready;
use crate::common::wasm_helpers::build_static_plugin_wasm;
use crate::common::{TestProject, VALID_COMPONENT_WASM, VALID_COMPONENT_WASM_A, VALID_COMPONENT_WASM_B, assert_err_contains, no_env_opts, ps, rd, sv, tmo, wr};
use cordis_cli::{
  BUILTIN_TEMPLATES, BuildExec, BuildOptions, BuildRunOptions, BuiltinTemplate, CANONICAL_CORDIS_PLUGIN_WIT, CANONICAL_WASI_HTTP_PROXY_WIT, CheckStatus, CliAction, CliOutputOptions, ComponentMap,
  DevExec, DevOptions, DevShortcut, DoctorOptions, EnvLoadOptions, Include, IncludeConfig, KeygenOptions, PluginBuildConfig, PluginBuildOutcome, PluginToolchain, SUPPORTED_WIT_WORLDS,
  SignLedgerOptions, SignWasmOptions, VerifyWasmOptions, WorkerConfig, browser_open_command, build_all_plugins_with_signing_and_env, build_dependency_graph, build_single_plugin_with_signing_and_env,
  detect_plugin_toolchain, extract_process_env, format_dev_shortcut_help, format_dev_urls, is_dangerous_env_key, load_cli_env_for_config, load_confined_sidecar_manifest, load_secret_key,
  load_secret_key_async, matches_source_watch_path_with_filters, parse_args, parse_dev_shortcut, preset_build_steps, resolve_dev_open_url, resolve_plugin_builds, resolve_plugin_toolchain,
  resolve_wit_contract_for_world, run_build, run_dev, run_doctor, run_keygen, run_sign_ledger, run_sign_wasm, run_verify_wasm, run_wit_for_world, should_enable_dev_shortcuts,
  validate_rust_plugin_source, validate_secret_key_permissions, validate_wasm_build_target, validate_wit_world,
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
const FORBIDDEN_0_2_0_SYMBOLS: &[&str] = &["0.2.0", "plugin-with-schema", "config-entry", "lifecycle.init", "lifecycle.on-event", "exports_cordis_plugin_lifecycle_init", "CordisPluginV2"];
fn repo_root() -> PathBuf {
  Path::new(env!("CARGO_MANIFEST_DIR")).parent().and_then(Path::parent).expect("workspace root").to_path_buf()
}
fn mk_build_cfg(id: Option<&str>, src: &Path, out: &Path, cmd: Vec<String>) -> PluginBuildConfig {
  PluginBuildConfig {
    id: id.map(str::to_owned),
    source: ps(src),
    output: ps(out),
    toolchain: None,
    world: None,
    wit_dir: None,
    sign_key: None,
    watch: vec![],
    watch_ignore: vec![],
    ignore_dirs: vec![],
    watch_extensions: vec![],
    build: cmd,
    artifact: None,
    allowed_crates: vec![],
  }
}
fn sh_cmd(script: impl Into<String>) -> Vec<String> {
  vec!["sh".into(), "-c".into(), script.into()]
}
#[cfg(unix)]
fn write_exec(path: &Path, body: &str) {
  if let Some(p) = path.parent() {
    std::fs::create_dir_all(p).unwrap();
  }
  wr(path, body);
  std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}
#[cfg(unix)]
async fn wait_dir_until(dir: &Path, timeout: Duration, check: impl FnMut() -> bool) -> bool {
  crate::common::wait_dir_change_until(dir, timeout, check).await
}
fn mk_dev_opts(cfg_path: &Path, dir: &Path, env: EnvLoadOptions, debounce_ms: u64) -> DevOptions {
  DevOptions {
    config: WorkerConfig { path: ps(cfg_path), base_url: Some(ps(dir)), allow_unsigned_wasm: true, watch: true, env: env.clone(), ..Default::default() },
    debounce_ms,
    no_hmr: true,
    env,
    ..Default::default()
  }
}
#[cfg(unix)]
async fn spawn_dev_cli_env(opts: DevOptions, env: cordis_cli::CliEnvResult, secs: u64) -> (tokio::sync::oneshot::Sender<()>, tokio::task::JoinHandle<Result<i32, cordis_cli::BuildError>>) {
  let ((ready_tx, ready_rx), (sh_tx, sh_rx)) = (tokio::sync::oneshot::channel(), tokio::sync::oneshot::channel::<()>());
  let h = tokio::spawn(async move {
    run_dev(opts, DevExec { cli_env: Some(&env), output: CliOutputOptions { quiet: true, ..Default::default() }, ready: Some(ready_tx), ..Default::default() }, async move {
      let _ = sh_rx.await;
    })
    .await
  });
  if tmo(secs, "dev ready timeout", ready_rx).await.is_err() {
    panic!("run_dev exited before ready: {:?}", h.await);
  }
  (sh_tx, h)
}
#[cfg(all(unix, feature = "hmr"))]
crate::common::mt_test!(run_dev_ephemeral_signing_boots_strict_without_flags, async {
  let dir = TestProject::new("ephemeral-dev-sign").with_dir("plug-src").with_wasm("stub.wasm", &build_static_plugin_wasm(b"v1", b"ev"));
  let (src_dir, stub_wasm, out_wasm) = (dir.join("plug-src"), dir.join("stub.wasm"), dir.join("plug.wasm"));
  let cfg_path =
    dir.write_config(format!("- id: strict-dev-plug\n  name: \"./plug.wasm\"\n  source: \"{}\"\n  build: [sh, -c, \"cp '{}' '{}'\"]\n", src_dir.display(), stub_wasm.display(), out_wasm.display()));
  let dev_opts = DevOptions { config: WorkerConfig { path: ps(&cfg_path), base_url: Some(ps(dir.path())), ..Default::default() }, debounce_ms: 50, no_hmr: true, ..Default::default() };
  let (shutdown_tx, handle) = spawn_dev_ready(dev_opts, BTreeMap::new(), 5).await;
  assert!(cordis_package_wasm::wasm_signature_sidecar_path(&out_wasm).is_file());
  let _ = shutdown_tx.send(());
  assert_eq!(handle.await.unwrap().unwrap(), 0);
});
#[test]
fn doctor_graph_verify_toolchain_cli_banners_and_security_boundaries() {
  let dir = TestProject::new("doctor-graph-verify").with_wasm("unsigned.wasm", VALID_COMPONENT_WASM).with_config("plugins:\n  - id: p-unsigned\n    name: ./unsigned.wasm\n");
  let (wasm_path, cfg_path) = (dir.join("unsigned.wasm"), dir.cfg_path().to_path_buf());
  let strict = run_doctor(&DoctorOptions { path: ps(&cfg_path), env: EnvLoadOptions::default(), ..Default::default() }, Some(&BTreeMap::new()), Some(dir.path()));
  let pcheck = strict.checks.iter().find(|c| c.name == "plugin:./unsigned.wasm").unwrap();
  assert!(strict.has_failures() && pcheck.status == CheckStatus::Fail && pcheck.message.contains("--trust-key") && pcheck.message.contains("--allow-unsigned-wasm"));
  assert!(
    !run_doctor(&DoctorOptions { path: ps(&cfg_path), allow_unsigned_wasm: true, env: EnvLoadOptions::default(), ..Default::default() }, Some(&BTreeMap::new()), Some(dir.path())).has_failures()
  );
  dir.write_file("cordis.production.yml", "plugins:\n  - id: p-unsigned\n    name: ./unsigned.wasm\n  - id: p-prod\n    name: ./unsigned.wasm\n");
  let graph = build_dependency_graph(&cfg_path, &EnvLoadOptions { mode: Some("production".into()), ..Default::default() }, Some(&BTreeMap::new()), &[]).unwrap();
  assert!(graph.nodes.contains(&"p-prod".to_string()) && graph.nodes.iter().filter(|n| n.as_str() == "p-unsigned").count() == 1);
  let broken = dir.write_file("broken_graph.yml", "plugins: [broken\n");
  let berr = build_dependency_graph(&broken, &EnvLoadOptions::default(), None, &[]).unwrap_err();
  assert!(berr.contains("YAML") || berr.contains("yaml") || berr.contains("parse") || berr.contains("broken_graph.yml"));
  assert!(run_verify_wasm(&VerifyWasmOptions { wasm_path: ps(&wasm_path), ..Default::default() }).unwrap_err().contains("--trust-key <path>"));
  let tdir = TestProject::new("toolchain-presets").with_file("zig-plugin/src/plugin.zig", "pub fn main() void {}\n");
  let zig = tdir.join("zig-plugin");
  for tc in [None, Some(PluginToolchain::Auto)] {
    let msg = resolve_plugin_toolchain(tc, &zig).unwrap_err().to_string();
    assert!(msg.contains("toolchain: rust") && msg.contains("build:"));
  }
  let mut cfg = mk_build_cfg(Some("zig-plug"), &zig, Path::new("./build/zig_plug.wasm"), vec![]);
  cfg.watch_extensions = vec!["zig".into(), "wit".into()];
  let rerr = resolve_plugin_builds(tdir.path(), std::slice::from_ref(&cfg), &BuildRunOptions::default()).unwrap_err().to_string();
  assert!(rerr.contains("auto-detect") || rerr.contains("toolchain"));
  cfg.build = sv(&["npx", "jco", "componentize", "src/plugin.js"]);
  let res = resolve_plugin_builds(tdir.path(), &[cfg], &BuildRunOptions::default()).unwrap();
  assert!(res.len() == 1 && !res[0].uses_preset_build && !res[0].uses_default_cargo && res[0].command_steps() == [vec!["npx", "jco", "componentize", "src/plugin.js"]]);
  for bad in ["ruby", "zig"] {
    let err = PluginToolchain::parse(bad).unwrap_err();
    assert!(err.contains("auto, rust") && err.contains("build:"));
  }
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
    use cordis_cli::{ReloadError, ReloadErrorPhase, ReloadEvent, format_hmr_reload_event};
    let (is_err, line) = format_hmr_reload_event(&ReloadEvent::Failed {
      path: "/tmp/p.wasm".into(),
      error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: "demo".into(), path: "/tmp/p.wasm".into(), message: "signature mismatch".into(), fiber_ids: vec![] },
    })
    .unwrap();
    assert!(is_err && line.contains("demo") && line.contains("/tmp/p.wasm") && line.contains("signature mismatch"));
    let (is_err_ok, ok_line) = format_hmr_reload_event(&ReloadEvent::Reloaded { path: "/tmp/p.wasm".into(), plugin_name: "demo".into(), replaced_fibers: 2 }).unwrap();
    assert!(!is_err_ok && ok_line.contains("demo") && ok_line.contains("2 fiber(s)"));
  }
  #[cfg(unix)]
  {
    let sdir = TestProject::new("sign-hardening");
    let (sk, pk, wp, lp) = (sdir.join("dev.sk"), sdir.join("dev.pk"), sdir.write_file("plug.wasm", VALID_COMPONENT_WASM), sdir.join("ledger.bin"));
    run_keygen(&KeygenOptions { out_secret: ps(&sk), out_public: ps(&pk), role: Default::default(), out_trust_store: None, encrypt: false, password_stdin: false, force: true, json: false }).unwrap();
    let mut ledger = IntegrityLedger::new();
    ledger.append("plugin:init", blake3_hash(b"hello")).unwrap();
    wr(&lp, ledger.to_postcard().unwrap());
    let sw = |out: Option<&Path>| run_sign_wasm(&SignWasmOptions { wasm_path: ps(&wp), secret_key_path: ps(&sk), out_path: out.map(ps), plugin_name: Some("plug".into()), ..Default::default() });
    let sl = |out: Option<&Path>| run_sign_ledger(&SignLedgerOptions { ledger_path: ps(&lp), secret_key_path: ps(&sk), out_path: out.map(ps), ..Default::default() });
    std::fs::set_permissions(&sk, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(sw(None).unwrap_err().contains("0644") && sl(None).unwrap_err().contains("0644"));
    std::fs::set_permissions(&sk, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (victim, wl, ll) = (sdir.write_file("victim.txt", "untouched"), sdir.join("link.wasm.sig"), sdir.join("link.ledger.sig"));
    std::os::unix::fs::symlink(&victim, &wl).unwrap();
    std::os::unix::fs::symlink(&victim, &ll).unwrap();
    assert!(sw(Some(&wl)).unwrap_err().contains("symlink") && sl(Some(&ll)).unwrap_err().contains("symlink") && rd(&victim) == "untouched");
    assert!(sw(None).unwrap().signature_path.is_file() && sl(None).unwrap().signature_path.is_file());
  }
  // `examples/wasm-plugin` omits Cargo.lock and uses `serde` with `derive` (`serde_derive` proc-macro / build scripts), so policy validation fails closed by default.
  assert!(
    matches!(validate_rust_plugin_source(&repo_root().join("examples/wasm-plugin"), "cordis-example-wasm-plugin"), Err(cordis_cli::BuildError::Policy(ref e)) if e.reason.contains("cargo metadata") || e.reason.contains("Cargo.lock") || e.reason.contains("proc-macro") || e.reason.contains("custom package.build"))
  );
  let mk_crate = |d: &Path, name: &str, ws_hdr: bool, deps: &str| {
    std::fs::create_dir_all(d.join("src")).unwrap();
    wr(d.join("src/lib.rs"), "");
    wr(d.join("Cargo.toml"), format!("{}[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n{deps}", if ws_hdr { "[workspace]\n\n" } else { "" }));
  };
  let gen_lock = |d: &Path| {
    let cargo = std::env::var_os("CARGO").filter(|v| !v.is_empty()).unwrap_or_else(|| "cargo".into());
    let out = Command::new(cargo).args(["generate-lockfile", "--offline", "--manifest-path"]).arg(d.join("Cargo.toml")).output().unwrap();
    assert!(out.status.success(), "generate-lockfile: {}", String::from_utf8_lossy(&out.stderr));
  };
  let ws = TestProject::new("standalone-sdk-gate").with_file("Cargo.toml", "[workspace]\nmembers = [\"crates/cordis-package-sdk\", \"crates/other\"]\n");
  mk_crate(&ws.join("crates/cordis-package-sdk"), "cordis-package-sdk", false, "");
  mk_crate(&ws.join("crates/other"), "other-crate", false, "");
  mk_crate(&ws.join("examples/my-plug"), "my-plug", true, "other-crate = { path = \"../../crates/other\" }\n");
  gen_lock(&ws.join("examples/my-plug"));
  assert_err_contains(validate_rust_plugin_source(&ws.join("examples/my-plug"), "my-plug"), "escapes plugin root");
  let sdir = TestProject::new("sec-sidecar-traversal").with_dir("workspace");
  let (base, outside_manifest) = (sdir.join("workspace"), sdir.write_file("outside/evil.wasm.postcard", encode_postcard(&WasmPluginManifest::new("evil")).unwrap()));
  assert_err_contains(load_confined_sidecar_manifest(Path::new("../outside/evil.wasm"), Some(&base)), "escap");
  #[cfg(unix)]
  {
    let inside_wasm = sdir.write_file("workspace/plug.wasm", b"");
    std::os::unix::fs::symlink(&outside_manifest, base.join("plug.wasm.postcard")).unwrap();
    assert_err_contains(load_confined_sidecar_manifest(&inside_wasm, Some(&base)), "symlink rejected");
  }
  let iso = TestProject::new("sec-spoofed-sdk-no-ws");
  mk_crate(&iso.join("fake-sdk"), "cordis-package-sdk", false, "");
  mk_crate(&iso.join("plug"), "plug-a", false, "cordis-package-sdk = { path = \"../fake-sdk\" }\n");
  gen_lock(&iso.join("plug"));
  assert_err_contains(validate_rust_plugin_source(&iso.join("plug"), "plug-a"), "escapes plugin root");
  let sws = TestProject::new("sec-spoofed-sdk-ws").with_file("Cargo.toml", "[workspace]\nmembers = [\"crates/spoof\", \"crates/evil-sdk\"]\n");
  mk_crate(&sws.join("crates/spoof"), "not-the-sdk", false, "");
  mk_crate(&sws.join("crates/evil-sdk"), "cordis-package-sdk", false, "");
  sws.write_file("crates/evil-sdk/build.rs", "fn main() {}");
  mk_crate(&sws.join("examples/plug-b"), "plug-b", true, "cordis-package-sdk = { path = \"../../crates/spoof\" }\n");
  mk_crate(&sws.join("examples/plug-c"), "plug-c", true, "cordis-package-sdk = { path = \"../../crates/evil-sdk\" }\n");
  gen_lock(&sws.join("examples/plug-c"));
  assert_err_contains(validate_rust_plugin_source(&sws.join("examples/plug-b"), "plug-b"), "cordis-package-sdk");
  assert_err_contains(validate_rust_plugin_source(&sws.join("examples/plug-c"), "plug-c"), "custom package.build");
}
#[cfg(unix)]
crate::common::mt_test!(build_overlays_overrides_filter_json_orchestration_and_error_capture, async {
  let dir = TestProject::new("build-overlays").with_dir("plug-src").with_wasm("stub.wasm", VALID_COMPONENT_WASM).with_config("plugins: []\n").with_file(".env.production", "OUT_WASM=prod_out.wasm\n");
  let (cfg_path, src_dir, stub) = (dir.cfg_path().to_path_buf(), dir.join("plug-src"), dir.join("stub.wasm"));
  dir.write_file(
    "cordis.production.yml",
    format!(
      "builds:\n  - id: overlay-plug\n    source: \"{}\"\n    output: \"./${{OUT_WASM}}\"\n    build: [sh, -c, \"cp '{}' '{}'\"]\n",
      src_dir.display(),
      stub.display(),
      dir.join("prod_out.wasm").display()
    ),
  );
  let opts = BuildOptions { path: ps(&cfg_path), env: EnvLoadOptions { mode: Some("production".into()), ..Default::default() }, ..Default::default() };
  assert_eq!(run_build(&opts, BuildExec { process_env: Some(&BTreeMap::new()), ..Default::default() }, std::future::pending::<()>()).await.unwrap(), 0);
  assert!(dir.join("prod_out.wasm").is_file());
  let bad_cfg = dir.write_file("broken.yml", "plugins: [unclosed\n");
  assert_err_contains(
    run_build(&BuildOptions { path: ps(&bad_cfg), ..Default::default() }, BuildExec { process_env: Some(&BTreeMap::new()), ..Default::default() }, std::future::pending::<()>()).await,
    "flow sequence",
  );
  assert!(
    matches!(parse_args(&sv(&["build", "cordis.yml", "--env-prefix", "MYAPP", "--config", "builds.0.output=./override.wasm"]), WorkerConfig::default()).unwrap(), CliAction::Build(o) if o.env.env_prefix.as_deref() == Some("MYAPP") && o.config_overrides == vec![("builds.0.output".into(), "./override.wasm".into())])
  );
  assert!(matches!(parse_args(&sv(&["build", "--no-env-prefix"]), WorkerConfig::default()).unwrap(), CliAction::Build(o) if o.env.env_prefix.is_none()));
  assert_err_contains(parse_args(&sv(&["build", "--env-prefix", "A", "--no-env-prefix"]), WorkerConfig::default()), "--no-env-prefix");
  let over_out = dir.join("overridden.wasm");
  let over_cfg = dir.write_file(
    "over.yml",
    format!("builds:\n  - id: over-plug\n    source: \"{}\"\n    output: \"./initial.wasm\"\n    build: [sh, -c, \"cp '{}' '{}'\"]\n", src_dir.display(), stub.display(), over_out.display()),
  );
  assert_eq!(
    run_build(
      &BuildOptions { path: ps(&over_cfg), env: no_env_opts(), config_overrides: vec![("builds.0.output".into(), "./overridden.wasm".into())], ..Default::default() },
      BuildExec { process_env: Some(&BTreeMap::new()), ..Default::default() },
      std::future::pending::<()>()
    )
    .await
    .unwrap(),
    0
  );
  assert!(over_out.is_file());
  let fdir = TestProject::new("build-filter-json").with_dir("plug-a").with_dir("plug-b");
  let (sa, sb, oa, ob) = (fdir.join("plug-a"), fdir.join("plug-b"), fdir.join("a.wasm"), fdir.join("b.wasm"));
  let fcfg = fdir.write_config(format!("plugins: []\nbuilds:\n  - id: alpha\n    source: \"{}\"\n    output: \"./a.wasm\"\n    build: [sh, -c, \"cp '{}' '{}'\"]\n  - id: beta\n    source: \"{}\"\n    output: \"./b.wasm\"\n    build: [sh, -c, \"cp '{}' '{}'\"]\n", sa.display(), stub.display(), oa.display(), sb.display(), stub.display(), ob.display()));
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
  let ecfg = fdir.write_file("empty.yml", "plugins: []\n");
  let eout = Command::new(bin).args(["build", ecfg.to_str().unwrap(), "--json"]).output().unwrap();
  let ej: serde_json::Value = serde_json::from_slice(&eout.stdout).unwrap();
  assert!(eout.status.success() && ej["ok"] == true && ej["outcomes"].as_array().unwrap().is_empty());
  assert!(!Command::new(bin).args(["build", ecfg.to_str().unwrap(), "-p", "alpha"]).output().unwrap().status.success());
  let odir = TestProject::new("build-all-orchestration");
  let (lock_dir, env_log) = (odir.join("concurrency.lock"), odir.join("env.log"));
  let mk = |id: &str, script: String| mk_build_cfg(Some(id), &odir.create_dir(&format!("src-{id}")), Path::new(&format!("./{id}.wasm")), sh_cmd(script));
  let serial = |id: &str| {
    format!(
      "mkdir '{}' || {{ echo 'concurrent overlap' >&2; exit 2; }}; sleep 0.03; printf '%s=%s\\n' '{}' \"$CORDIS_TEST_ENV_VAR\" >> '{}'; cp '{}' '{}'; rmdir '{}'",
      lock_dir.display(),
      id,
      env_log.display(),
      stub.display(),
      odir.join(format!("{id}.wasm")).display(),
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
    let env = cordis_package_wasm::decode_wasm_envelope(&std::fs::read(cordis_package_wasm::wasm_signature_sidecar_path(&s.output_path)).unwrap()).unwrap();
    verify_wasm_envelope(&ts, &std::fs::read(&s.output_path).unwrap(), &env, Some(s.id.as_str()), None).unwrap();
  }
  let env_rec = rd(&env_log);
  for id in ["p1", "p2", "p3"] {
    assert!(env_rec.contains(&format!("{id}=forwarded-42")));
  }
  let pspecs = resolve_plugin_builds(
    odir.path(),
    &[mk("ok-plug", format!("cp '{}' '{}'", stub.display(), odir.join("ok-plug.wasm").display())), mk("fail-plug", "echo 'boom' >&2; exit 1".into())],
    &BuildRunOptions::default(),
  )
  .unwrap();
  let partial = build_all_plugins_with_signing_and_env(&pspecs, Some(2), None, None).await;
  assert!(!partial.all_succeeded() && partial.outcomes.len() == 2);
  assert!(partial.outcomes.iter().any(|o| matches!(o, PluginBuildOutcome::Success(s) if s.id == "ok-plug" && !s.signed)));
  assert!(partial.outcomes.iter().any(|o| matches!(o, PluginBuildOutcome::Failed { id, error } if id == "fail-plug" && error.to_string().contains("boom"))));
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
  let dir = TestProject::new("build-sign-identity").with_dir("plug-src").with_wasm("stub.wasm", &build_static_plugin_wasm(b"v1", b"ev"));
  let (src_dir, stub_wasm, out_wasm) = (dir.join("plug-src"), dir.join("stub.wasm"), dir.join("my_plug.wasm"));
  let kp = MlDsa65Keypair::generate().unwrap();
  let strict_loader =
    WasmPluginLoader::with_defaults().unwrap().with_trust_store(TrustStore::new().with_key(kp.public_key().clone())).with_trust_policy(WasmTrustPolicy::Strict).with_module_root(dir.path());
  let cfg = mk_build_cfg(None, &src_dir, Path::new("./my_plug.wasm"), sh_cmd(format!("cp '{}' '{}'", stub_wasm.display(), out_wasm.display())));
  let spec = resolve_plugin_builds(dir.path(), &[cfg], &BuildRunOptions::default()).unwrap().pop().unwrap();
  assert!(spec.id == "plugin-0" && spec.explicit_id.is_none());
  assert!(build_single_plugin_with_signing_and_env(&spec, Some(Arc::new(kp.secret_key().clone())), None).await.unwrap().signed);
  let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&out_wasm);
  assert_eq!(cordis_package_wasm::decode_wasm_envelope(&std::fs::read(&sig_path).unwrap()).unwrap().body.plugin_name.as_deref(), Some("my_plug"));
  strict_loader.compile(cordis_package_wasm::WasmSource::File(out_wasm.clone()), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  dir.write_config("- name: \"./my_plug.wasm\"\n");
  let (fs, _mount) = dir.local_fs();
  let inc = Include::start_with_wasm_loader(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new(), strict_loader.clone()).await.unwrap();
  inc.settle().await.unwrap();
  inc.dispose().await.unwrap();
  let renamed = dir.join("renamed_plug.wasm");
  std::fs::copy(&out_wasm, &renamed).unwrap();
  std::fs::copy(&sig_path, cordis_package_wasm::wasm_signature_sidecar_path(&renamed)).unwrap();
  let err = strict_loader.compile(cordis_package_wasm::WasmSource::File(renamed), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).err().unwrap();
  assert!(matches!(err, WasmHostError::PluginNameMismatch { ref expected, ref actual } if expected == "renamed_plug" && actual.as_deref() == Some("my_plug")));
  let art_wasm = dir.join("artifact_file.wasm");
  let manifest = WasmPluginManifest::new("canonical-sidecar-name");
  dir.write_file(&format!("artifact_file.wasm.{}", cordis_package_wasm::WASM_MANIFEST_SIDECAR_EXT), encode_postcard(&manifest).unwrap());
  for id_opt in [Some("custom-build-label"), None] {
    let c = mk_build_cfg(id_opt, &src_dir, Path::new("./artifact_file.wasm"), sh_cmd(format!("cp '{}' '{}'", stub_wasm.display(), art_wasm.display())));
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
  let dir = TestProject::new("dev-reload-specs").with_wasm("stub.wasm", &build_static_plugin_wasm(b"ok", b"ev")).with_dir("plug-a").with_dir("plug-b");
  let (stub, out_a, out_b) = (dir.join("stub.wasm"), dir.join("dist/a.wasm"), dir.join("dist/b.wasm"));
  let cfg_path = dir.write_config(format!("- id: dyn-a\n  name: ./dist/a.wasm\n  source: plug-a\n  build: [sh, -c, \"mkdir -p dist && cp '{}' '{}'\"]\n", stub.display(), out_a.display()));
  let env_res = load_cli_env_for_config(&cfg_path.to_string_lossy(), &no_env_opts(), Some(&BTreeMap::new())).unwrap();
  let (tx, dev_task) = spawn_dev_cli_env(mk_dev_opts(&cfg_path, dir.path(), no_env_opts(), 40), env_res, 5).await;
  assert!(out_a.is_file());
  dir.write_config(format!("- id: dyn-b\n  name: ./dist/b.wasm\n  source: plug-b\n  build: [sh, -c, \"mkdir -p dist && cp '{}' '{}'\"]\n- id: dyn-a\n  name: ./dist/a.wasm\n  source: plug-a\n  build: [sh, -c, \"mkdir -p dist && cp '{}' '{}'\"]\n", stub.display(), out_b.display(), stub.display(), out_a.display()));
  let built = wait_dir_until(dir.path(), Duration::from_secs(5), || out_b.is_file()).await;
  let _ = tx.send(());
  assert!(dev_task.await.unwrap().unwrap() == 0 && built);
});
#[test]
fn dev_shortcuts_parsing_formatting_and_tty_gating() {
  for (inp, exp) in [
    ("h\n", Some(DevShortcut::Help)),
    ("H", Some(DevShortcut::Help)),
    ("?", Some(DevShortcut::Help)),
    (" r \r\n", Some(DevShortcut::Rebuild)),
    ("u", Some(DevShortcut::ShowUrls)),
    ("O\n", Some(DevShortcut::OpenBrowser)),
    ("c", Some(DevShortcut::ClearScreen)),
    ("q", Some(DevShortcut::Quit)),
    ("Q\n", Some(DevShortcut::Quit)),
    ("", None),
    ("help", None),
    ("x", None),
  ] {
    assert_eq!(parse_dev_shortcut(inp), exp);
  }
  assert!(should_enable_dev_shortcuts(true, false) && !should_enable_dev_shortcuts(false, false) && !should_enable_dev_shortcuts(true, true) && !should_enable_dev_shortcuts(false, true));
  let help = format_dev_shortcut_help();
  for key in ["h ", "r ", "u ", "o ", "c ", "q "] {
    assert!(help.contains(key));
  }
  let urls = format_dev_urls(Some("http://127.0.0.1:8080"), Some("http://127.0.0.1:24678"));
  assert!(urls.contains("http://127.0.0.1:8080") && urls.contains("http://127.0.0.1:24678"));
  let fb = format_dev_urls(None, None);
  assert!(fb.contains("not running") && fb.contains("disabled"));
  let (prog, args) = browser_open_command("http://127.0.0.1:8080");
  assert!(!prog.is_empty() && !prog.eq_ignore_ascii_case("cmd") && !prog.eq_ignore_ascii_case("cmd.exe") && args.iter().any(|a| a == "http://127.0.0.1:8080"));
  let query_url = "http://127.0.0.1:8080/search?a=1&b=2#top";
  let (qprog, qargs) = browser_open_command(query_url);
  assert!(!qprog.eq_ignore_ascii_case("cmd") && !qprog.eq_ignore_ascii_case("cmd.exe") && qargs.iter().any(|a| a == query_url));
  #[cfg(target_os = "windows")]
  assert_eq!((qprog, qargs.as_slice()), ("rundll32.exe", &["url.dll,FileProtocolHandler".to_owned(), query_url.to_owned()][..]));
  #[cfg(target_os = "macos")]
  assert_eq!((qprog, qargs.as_slice()), ("open", &[query_url.to_owned()][..]));
  #[cfg(not(any(target_arch = "wasm32", target_os = "macos", target_os = "windows")))]
  assert_eq!((qprog, qargs.as_slice()), ("xdg-open", &[query_url.to_owned()][..]));
  for (path, expected) in [
    (None, "http://127.0.0.1:8080/"),
    (Some(""), "http://127.0.0.1:8080/"),
    (Some("   "), "http://127.0.0.1:8080/"),
    (Some("/"), "http://127.0.0.1:8080/"),
    (Some("/docs"), "http://127.0.0.1:8080/docs"),
    (Some("/search?a=1&b=2"), "http://127.0.0.1:8080/search?a=1&b=2"),
    (Some("dashboard?tab=1"), "http://127.0.0.1:8080/dashboard?tab=1"),
    (Some("#section"), "http://127.0.0.1:8080/#section"),
    (Some("?k=hello%20world&b=2"), "http://127.0.0.1:8080/?k=hello%20world&b=2"),
  ] {
    assert_eq!(resolve_dev_open_url("http://127.0.0.1:8080", path).unwrap(), expected);
  }
  assert_eq!(resolve_dev_open_url("https://127.0.0.1:8443/app/", Some("dashboard?tab=1")).unwrap(), "https://127.0.0.1:8443/app/dashboard?tab=1");
  for (bad_path, expected_reason) in [
    ("/docs foo", "whitespace is not allowed"),
    ("a b", "whitespace is not allowed"),
    ("\\evil.com", "backslashes are not allowed"),
    ("/\\evil.com", "backslashes are not allowed"),
    ("/docs\\sub", "backslashes are not allowed"),
    ("/docs\0", "control characters and NUL bytes are not allowed"),
    ("/docs\n", "control characters and NUL bytes are not allowed"),
    ("/docs\r", "control characters and NUL bytes are not allowed"),
    ("\t", "control characters and NUL bytes are not allowed"),
    ("http://evil.com/path", "expected a relative path"),
    ("https://evil.com/path", "expected a relative path"),
    ("//evil.com/path", "expected a relative path"),
    ("//127.0.0.1:8080@evil.com/path", "expected a relative path"),
    ("http://127.0.0.1:8080@evil.com/path", "expected a relative path"),
    ("javascript:alert(1)", "expected a relative path"),
    ("file:///etc/passwd", "expected a relative path"),
    ("file:/etc/passwd", "expected a relative path"),
    ("http:evil.com", "expected a relative path"),
  ] {
    let err = resolve_dev_open_url("http://127.0.0.1:8080", Some(bad_path)).unwrap_err();
    assert!(err.contains(expected_reason), "expected `{expected_reason}` for `{bad_path:?}`, got: {err}");
  }
  for (bad_base, expected_reason) in [
    ("file:///tmp", "only http and https URLs are supported"),
    ("javascript:alert(1)", "only http and https URLs are supported"),
    ("ftp://127.0.0.1:21", "only http and https URLs are supported"),
    ("not-a-url", "invalid dev server URL `not-a-url`:"),
  ] {
    let err_none = resolve_dev_open_url(bad_base, None).unwrap_err();
    assert!(err_none.contains(expected_reason), "expected `{expected_reason}` for base `{bad_base}` (None), got: {err_none}");
    let err_docs = resolve_dev_open_url(bad_base, Some("/docs")).unwrap_err();
    assert!(err_docs.contains(expected_reason), "expected `{expected_reason}` for base `{bad_base}` (/docs), got: {err_docs}");
  }
}
#[cfg(unix)]
crate::common::mt_test!(dev_shortcut_dispatch_rebuilds_and_quits_and_non_tty_falls_back_to_shutdown, async {
  let dir = TestProject::new("dev-shortcuts-dispatch").with_wasm("stub.wasm", &build_static_plugin_wasm(b"ok", b"ev")).with_dir("plug-a");
  let (stub, out_a) = (dir.join("stub.wasm"), dir.join("dist/a.wasm"));
  let cfg_path = dir.write_config(format!("- id: sc-a\n  name: ./dist/a.wasm\n  source: plug-a\n  build: [sh, -c, \"mkdir -p dist && cp '{}' '{}'\"]\n", stub.display(), out_a.display()));
  let env_res = load_cli_env_for_config(&cfg_path.to_string_lossy(), &no_env_opts(), Some(&BTreeMap::new())).unwrap();
  let (sc_tx, sc_rx) = tokio::sync::mpsc::channel(1);
  let (opts1, env1) = (mk_dev_opts(&cfg_path, dir.path(), no_env_opts(), 25), env_res.clone());
  let dev_task =
    tokio::spawn(
      async move { run_dev(opts1, DevExec { cli_env: Some(&env1), output: CliOutputOptions::default(), shortcut_rx: Some(sc_rx), ..Default::default() }, std::future::pending::<()>()).await },
    );
  for sc in [DevShortcut::Help, DevShortcut::ShowUrls, DevShortcut::ClearScreen] {
    sc_tx.send(sc).await.unwrap();
  }
  assert!(out_a.is_file());
  std::fs::remove_file(&out_a).unwrap();
  sc_tx.send(DevShortcut::Rebuild).await.unwrap();
  assert!(wait_dir_until(dir.path(), Duration::from_secs(5), || out_a.is_file()).await);
  sc_tx.send(DevShortcut::Quit).await.unwrap();
  assert_eq!(tokio::time::timeout(Duration::from_secs(5), dev_task).await.unwrap().unwrap().unwrap(), 0);
  let (sh_tx, sh_rx) = tokio::sync::oneshot::channel::<()>();
  let (opts2, env2) = (mk_dev_opts(&cfg_path, dir.path(), no_env_opts(), 25), env_res);
  let non_tty = tokio::spawn(async move {
    run_dev(opts2, DevExec { cli_env: Some(&env2), output: CliOutputOptions::default(), ..Default::default() }, async move {
      let _ = sh_rx.await;
    })
    .await
  });
  let _ = sh_tx.send(());
  assert_eq!(tokio::time::timeout(Duration::from_secs(5), non_tty).await.unwrap().unwrap().unwrap(), 0);
});
#[cfg(unix)]
crate::common::mt_test!(build_watch_reloads_edited_dotenv_keys_and_preserves_process_env_precedence, async {
  let dir = TestProject::new("build-watch-dotenv-reload")
    .with_file("plug-src/main.rs", "// v1\n")
    .with_wasm("stub.wasm", VALID_COMPONENT_WASM)
    .with_file(".env", "OUT_WASM=v1.wasm\nBUILD_FLAG=from-dotenv-v1\nOS_OVERRIDE=from-dotenv-v1\n");
  let (env_path, src_dir, src_file, stub, build_log) = (dir.join(".env"), dir.join("plug-src"), dir.join("plug-src/main.rs"), dir.join("stub.wasm"), dir.join("build.log"));
  let cfg_body = format!(
    "builds:\n  - id: watch-env-plug\n    source: \"{}\"\n    output: \"./dist/${{OUT_WASM}}\"\n    build:\n      - sh\n      - -c\n      - |\n        mkdir -p '{}'\n        cp '{}' \"{}/$OUT_WASM\"\n        printf 'OUT=%s|FLAG=%s|OS=%s\\n' \"$OUT_WASM\" \"$BUILD_FLAG\" \"$OS_OVERRIDE\" >> '{}'\n",
    src_dir.display(),
    dir.join("dist").display(),
    stub.display(),
    dir.join("dist").display(),
    build_log.display()
  );
  let cfg_path = dir.write_config(&cfg_body);
  let ((ready_tx, ready_rx), (sh_tx, sh_rx)) = (tokio::sync::oneshot::channel(), tokio::sync::oneshot::channel::<()>());
  let opts = BuildOptions { path: ps(&cfg_path), allow_unsigned_wasm: true, watch: true, ..Default::default() };
  let penv = BTreeMap::from([("OS_OVERRIDE".into(), "from-os".into())]);
  let task = tokio::spawn(async move {
    run_build(&opts, BuildExec { process_env: Some(&penv), ready: Some(ready_tx), ..Default::default() }, async move {
      let _ = sh_rx.await;
    })
    .await
  });
  tmo(6, "build watch ready", ready_rx).await.unwrap();
  let log_has = |n: &str| std::fs::read_to_string(&build_log).is_ok_and(|c| c.contains(n));
  assert!(log_has("OUT=v1.wasm|FLAG=from-dotenv-v1|OS=from-os") && dir.join("dist/v1.wasm").is_file());
  wr(&env_path, "OUT_WASM=v2.wasm\nBUILD_FLAG=from-dotenv-v2\nOS_OVERRIDE=from-dotenv-v2\n");
  wr(&cfg_path, format!("{cfg_body}# reload-1\n"));
  assert!(wait_dir_until(dir.path(), Duration::from_secs(6), || dir.join("dist/v2.wasm").is_file() && log_has("OUT=v2.wasm|FLAG=from-dotenv-v2|OS=from-os")).await);
  wr(&env_path, "OUT_WASM=v2.wasm\nBUILD_FLAG=from-dotenv-v3\nOS_OVERRIDE=from-dotenv-v3\n");
  wr(&cfg_path, format!("{cfg_body}# reload-2\n"));
  wr(&src_file, "// v2\n");
  assert!(wait_dir_until(dir.path(), Duration::from_secs(6), || log_has("OUT=v2.wasm|FLAG=from-dotenv-v3|OS=from-os")).await);
  let _ = sh_tx.send(());
  assert_eq!(tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap().unwrap(), 0);
});
#[cfg(unix)]
crate::common::mt_test!(dev_watch_reloads_edited_dotenv_keys_and_preserves_process_env_precedence, async {
  let dir = TestProject::new("dev-watch-dotenv-reload")
    .with_file("plug-src/main.rs", "// v1\n")
    .with_wasm("stub.wasm", &build_static_plugin_wasm(b"ok", b"ev"))
    .with_file(".env", "OUT_WASM=dev_v1.wasm\nBUILD_FLAG=dev-dotenv-v1\nOS_OVERRIDE=dev-dotenv-v1\n");
  let (env_path, src_dir, src_file, stub, build_log) = (dir.join(".env"), dir.join("plug-src"), dir.join("plug-src/main.rs"), dir.join("stub.wasm"), dir.join("build.log"));
  let cfg_body = format!(
    "- id: dev-env-plug\n  name: \"./dist/${{OUT_WASM}}\"\n  source: \"{}\"\n  build:\n    - sh\n    - -c\n    - |\n      mkdir -p '{}'\n      cp '{}' \"{}/$OUT_WASM\"\n      printf 'OUT=%s|FLAG=%s|OS=%s\\n' \"$OUT_WASM\" \"$BUILD_FLAG\" \"$OS_OVERRIDE\" >> '{}'\n",
    src_dir.display(),
    dir.join("dist").display(),
    stub.display(),
    dir.join("dist").display(),
    build_log.display()
  );
  let cfg_path = dir.write_config(&cfg_body);
  let penv = BTreeMap::from([("OS_OVERRIDE".into(), "from-os".into())]);
  let env_res = load_cli_env_for_config(&cfg_path.to_string_lossy(), &EnvLoadOptions::default(), Some(&penv)).unwrap();
  assert_eq!(extract_process_env(&env_res.loaded), penv);
  let (sh_tx, dev_task) = spawn_dev_cli_env(mk_dev_opts(&cfg_path, dir.path(), EnvLoadOptions::default(), 40), env_res, 5).await;
  let log_has = |n: &str| std::fs::read_to_string(&build_log).is_ok_and(|c| c.contains(n));
  assert!(dir.join("dist/dev_v1.wasm").is_file() && log_has("OUT=dev_v1.wasm|FLAG=dev-dotenv-v1|OS=from-os"));
  wr(&env_path, "OUT_WASM=dev_v2.wasm\nBUILD_FLAG=dev-dotenv-v2\nOS_OVERRIDE=dev-dotenv-v2\n");
  wr(&cfg_path, format!("{cfg_body}# reload-dev-1\n"));
  assert!(wait_dir_until(dir.path(), Duration::from_secs(6), || dir.join("dist/dev_v2.wasm").is_file() && log_has("OUT=dev_v2.wasm|FLAG=dev-dotenv-v2|OS=from-os")).await);
  wr(&env_path, "OUT_WASM=dev_v2.wasm\nBUILD_FLAG=dev-dotenv-v3\nOS_OVERRIDE=dev-dotenv-v3\n");
  wr(&cfg_path, format!("{cfg_body}# reload-dev-2\n"));
  wr(&src_file, "// v2\n");
  let v3 = wait_dir_until(dir.path(), Duration::from_secs(6), || log_has("OUT=dev_v2.wasm|FLAG=dev-dotenv-v3|OS=from-os")).await;
  let _ = sh_tx.send(());
  assert!(tokio::time::timeout(Duration::from_secs(5), dev_task).await.unwrap().unwrap().unwrap() == 0 && v3);
});
#[cfg(unix)]
async fn assert_watch_env_recovery_sequence(dir: &TestProject, cfg_body: &str, bad_yaml: &str, pfx: &str) {
  let (env_path, cfg_path, src_file, build_log) = (dir.join(".env"), dir.cfg_path(), dir.join("plug-src/main.rs"), dir.join("build.log"));
  let log_has = |n: &str| std::fs::read_to_string(&build_log).is_ok_and(|c| c.contains(n));
  let (fb, v2, v3) = (format!("{pfx}fallback.wasm"), format!("{pfx}v2.wasm"), format!("{pfx}v3.wasm"));
  std::fs::remove_file(&env_path).unwrap();
  wr(cfg_path, format!("{cfg_body}# del-1\n"));
  assert!(wait_dir_until(dir.path(), Duration::from_secs(6), || dir.join(format!("dist/{fb}")).is_file() && log_has(&format!("OUT={fb}|FLAG=unset"))).await);
  wr(&env_path, format!("OUT_WASM={v2}\nBUILD_FLAG=restored\n"));
  wr(cfg_path, format!("{cfg_body}# restore-1\n"));
  assert!(wait_dir_until(dir.path(), Duration::from_secs(6), || dir.join(format!("dist/{v2}")).is_file() && log_has(&format!("OUT={v2}|FLAG=restored"))).await);
  wr(&env_path, [0xff, 0xfe, b'\n']);
  wr(cfg_path, format!("{cfg_body}# bad-utf8-1\n"));
  wr(&src_file, "bad-utf8");
  assert!(wait_dir_until(dir.path(), Duration::from_secs(6), || log_has(&format!("SRC=bad-utf8|OUT={v2}|FLAG=restored"))).await);
  wr(cfg_path, format!("{bad_yaml}\n"));
  wr(&src_file, "bad-yaml");
  assert!(wait_dir_until(dir.path(), Duration::from_secs(6), || log_has(&format!("SRC=bad-yaml|OUT={v2}|FLAG=restored"))).await);
  wr(&env_path, format!("OUT_WASM={v3}\nBUILD_FLAG=recovered\n"));
  wr(cfg_path, format!("{cfg_body}# ok-1\n"));
  assert!(wait_dir_until(dir.path(), Duration::from_secs(6), || dir.join(format!("dist/{v3}")).is_file() && log_has(&format!("OUT={v3}|FLAG=recovered"))).await);
}
#[cfg(unix)]
crate::common::mt_test!(build_watch_recovers_from_dotenv_deletion_invalid_utf8_and_malformed_config, async {
  let dir = TestProject::new("build-watch-env-recovery").with_file("plug-src/main.rs", "init").with_wasm("stub.wasm", VALID_COMPONENT_WASM).with_file(".env", "OUT_WASM=v1.wasm\nBUILD_FLAG=v1\n");
  let (src_dir, src_file, stub, build_log) = (dir.join("plug-src"), dir.join("plug-src/main.rs"), dir.join("stub.wasm"), dir.join("build.log"));
  let cfg_body = format!(
    "builds:\n  - id: rec-plug\n    source: \"{}\"\n    output: \"./dist/${{OUT_WASM:-fallback.wasm}}\"\n    build:\n      - sh\n      - -c\n      - |\n        mkdir -p '{}'\n        out=\"${{OUT_WASM:-fallback.wasm}}\"\n        cp '{}' \"{}/$out\"\n        printf 'SRC=%s|OUT=%s|FLAG=%s\\n' \"$(cat '{}')\" \"$out\" \"${{BUILD_FLAG:-unset}}\" >> '{}'\n",
    src_dir.display(),
    dir.join("dist").display(),
    stub.display(),
    dir.join("dist").display(),
    src_file.display(),
    build_log.display()
  );
  let cfg_path = dir.write_config(&cfg_body);
  let ((ready_tx, ready_rx), (sh_tx, sh_rx)) = (tokio::sync::oneshot::channel(), tokio::sync::oneshot::channel::<()>());
  let opts = BuildOptions { path: ps(&cfg_path), allow_unsigned_wasm: true, watch: true, ..Default::default() };
  let penv = BTreeMap::new();
  let task = tokio::spawn(async move {
    run_build(&opts, BuildExec { process_env: Some(&penv), ready: Some(ready_tx), ..Default::default() }, async move {
      let _ = sh_rx.await;
    })
    .await
  });
  tmo(6, "build watch recovery ready", ready_rx).await.unwrap();
  assert!(wait_dir_until(dir.path(), Duration::from_secs(6), || std::fs::read_to_string(&build_log).is_ok_and(|c| c.contains("SRC=init|OUT=v1.wasm|FLAG=v1"))).await);
  assert_watch_env_recovery_sequence(&dir, &cfg_body, "builds:\n  - [unterminated", "").await;
  let _ = sh_tx.send(());
  assert_eq!(tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap().unwrap(), 0);
});
#[cfg(unix)]
crate::common::mt_test!(dev_watch_recovers_from_dotenv_deletion_invalid_utf8_and_malformed_config, async {
  let dir = TestProject::new("dev-watch-env-recovery")
    .with_file("plug-src/main.rs", "init")
    .with_wasm("stub.wasm", &build_static_plugin_wasm(b"ok", b"ev"))
    .with_file(".env", "OUT_WASM=dev_v1.wasm\nBUILD_FLAG=v1\n");
  let (src_dir, src_file, stub, build_log) = (dir.join("plug-src"), dir.join("plug-src/main.rs"), dir.join("stub.wasm"), dir.join("build.log"));
  let cfg_body = format!(
    "- id: dev-rec-plug\n  name: \"./dist/${{OUT_WASM:-dev_fallback.wasm}}\"\n  source: \"{}\"\n  build:\n    - sh\n    - -c\n    - |\n      mkdir -p '{}'\n      out=\"${{OUT_WASM:-dev_fallback.wasm}}\"\n      cp '{}' \"{}/$out\"\n      printf 'SRC=%s|OUT=%s|FLAG=%s\\n' \"$(cat '{}')\" \"$out\" \"${{BUILD_FLAG:-unset}}\" >> '{}'\n",
    src_dir.display(),
    dir.join("dist").display(),
    stub.display(),
    dir.join("dist").display(),
    src_file.display(),
    build_log.display()
  );
  let cfg_path = dir.write_config(&cfg_body);
  let env_res = load_cli_env_for_config(&cfg_path.to_string_lossy(), &EnvLoadOptions::default(), Some(&BTreeMap::new())).unwrap();
  let (sh_tx, dev_task) = spawn_dev_cli_env(mk_dev_opts(&cfg_path, dir.path(), EnvLoadOptions::default(), 40), env_res, 5).await;
  assert!(std::fs::read_to_string(&build_log).is_ok_and(|c| c.contains("SRC=init|OUT=dev_v1.wasm|FLAG=v1")));
  assert_watch_env_recovery_sequence(&dir, &cfg_body, "- [unterminated", "dev_").await;
  let _ = sh_tx.send(());
  assert_eq!(tmo(5, "dev_task", dev_task).await.unwrap().unwrap(), 0);
});
#[cfg(unix)]
crate::common::mt_test!(dev_preboot_failure_recovers_when_dotenv_is_restored, async {
  let dir = TestProject::new("dev-preboot-dotenv-recovery").with_dir("plug-src").with_wasm("stub.wasm", &build_static_plugin_wasm(b"ok", b"ev"));
  let (env_path, src_dir, stub, build_log, out_wasm) = (dir.join(".env"), dir.join("plug-src"), dir.join("stub.wasm"), dir.join("build.log"), dir.join("dist/boot.wasm"));
  let cfg_body = format!(
    "- id: preboot-plug\n  name: ./dist/boot.wasm\n  source: \"{}\"\n  build:\n    - sh\n    - -c\n    - |\n      if [ \"${{BOOT_TOKEN:-}}\" != \"ready\" ]; then\n        printf 'PREBOOT_FAIL\\n' >> '{}'\n        exit 1\n      fi\n      mkdir -p '{}'\n      cp '{}' '{}'\n      printf 'BOOT_OK=%s\\n' \"$BOOT_TOKEN\" >> '{}'\n",
    src_dir.display(),
    build_log.display(),
    dir.join("dist").display(),
    stub.display(),
    out_wasm.display(),
    build_log.display()
  );
  let cfg_path = dir.write_config(&cfg_body);
  let penv = BTreeMap::new();
  let ((ready_tx, mut ready_rx), (sh_tx, sh_rx)) = (tokio::sync::oneshot::channel::<()>(), tokio::sync::oneshot::channel::<()>());
  let opts = mk_dev_opts(&cfg_path, dir.path(), EnvLoadOptions::default(), 40);
  let dev_task = tokio::spawn(async move {
    run_dev(opts, DevExec { process_env: Some(&penv), output: CliOutputOptions::default(), ready: Some(ready_tx), ..Default::default() }, async move {
      let _ = sh_rx.await;
    })
    .await
  });
  assert!(wait_dir_until(dir.path(), Duration::from_secs(6), || std::fs::read_to_string(&build_log).is_ok_and(|c| c.contains("PREBOOT_FAIL"))).await);
  assert!(matches!(ready_rx.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty)));
  wr(&env_path, [0xff, 0xfe, b'\n']);
  wr(&cfg_path, format!("{cfg_body}# bad-utf8\n"));
  wr(&env_path, "BOOT_TOKEN=ready\n");
  wr(&cfg_path, format!("{cfg_body}# recover\n"));
  let booted = tokio::time::timeout(Duration::from_secs(6), ready_rx).await.is_ok_and(|r| r.is_ok());
  assert!(booted && out_wasm.is_file() && rd(&build_log).contains("BOOT_OK=ready"));
  let _ = sh_tx.send(());
  assert_eq!(tokio::time::timeout(Duration::from_secs(5), dev_task).await.unwrap().unwrap().unwrap(), 0);
});
#[cfg(unix)]
#[test]
fn default_cargo_lookup_resolves_exact_crate_wasm_under_custom_cargo_target_dir() {
  for (label, pkg_name, cargo_toml, exp_wasm, decoy) in [
    ("package-name", "my-cool-plugin", "[package]\nname = \"my-cool-plugin\"\nversion = \"0.1.0\"\nedition = \"2024\"\n", "my_cool_plugin.wasm", "aaa_decoy.wasm"),
    ("lib-name-override", "pkg-name", "[package]\nname = \"pkg-name\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\nname = \"custom_lib_name\"\n", "custom_lib_name.wasm", "pkg_name.wasm"),
  ] {
    let dir = TestProject::new(label)
      .with_file("rust-plug/Cargo.toml", cargo_toml)
      .with_file("rust-plug/Cargo.lock", format!("version = 4\n\n[[package]]\nname = \"{pkg_name}\"\nversion = \"0.1.0\"\n"))
      .with_file("rust-plug/src/lib.rs", "");
    let custom_target = dir.join("custom-target");
    dir.write_file(&format!("custom-target/wasm32-wasip2/release/{decoy}"), VALID_COMPONENT_WASM_A);
    dir.write_file(&format!("custom-target/wasm32-wasip2/release/{exp_wasm}"), VALID_COMPONENT_WASM_B);
    let fake_bin = dir.join("fake-bin");
    write_exec(&fake_bin.join("cargo"), "#!/bin/sh\nexit 0\n");
    let cfg_path = dir.write_config(format!("plugins: []\nbuilds:\n  - id: {label}\n    source: ./rust-plug\n    output: ./out/plugin.wasm\n    toolchain: rust\n"));
    let host_path = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default());
    let out =
      Command::new(env!("CARGO_BIN_EXE_cordis")).args(["build", "--no-env", "--release", cfg_path.to_str().unwrap()]).env("PATH", &host_path).env("CARGO_TARGET_DIR", &custom_target).output().unwrap();
    assert!(out.status.success() && std::fs::read(dir.join("out/plugin.wasm")).unwrap() == VALID_COMPONENT_WASM_B, "{label}");
  }
}
#[test]
fn python_guest_decoders_return_wit_err_and_reject_overflow_and_invalid_utf8() {
  let tmp = TestProject::new("py-guest-verify");
  let mod_path = tmp.write_file("example_app.py", rd(repo_root().join("examples/wasm-plugin-python/app.py")).replace("{{project_name}}", "example"));
  let harness = format!(
    r#"import importlib.util, sys, types
class WitErr(Exception):
    def __init__(self, value): super().__init__(value); self.value = value
p, t, e, i, h = [types.ModuleType(n) for n in ("plugin", "plugin.types", "plugin.exports", "plugin.imports", "plugin.imports.host")]
t.Err = WitErr; e.Guest = object; h.provide = lambda s: None; h.emit = lambda tp, pl: 0; h.call = lambda s, m, pl: pl
p.types, p.exports, p.imports, i.host = t, e, i, h
for k, v in [("plugin", p), ("plugin.types", t), ("plugin.exports", e), ("plugin.imports", i), ("plugin.imports.host", h)]: sys.modules[k] = v
spec = importlib.util.spec_from_file_location("guest_mod", {mod_path:?})
mod = importlib.util.module_from_spec(spec); sys.modules["guest_mod"] = mod; spec.loader.exec_module(mod)
g, svc = mod.Guest(), "example"
def expect_wit_err(fn, label):
    try: fn()
    except WitErr: return
    except Exception as exc: raise AssertionError(f"{{label}}: expected WitErr, got {{type(exc).__name__}}: {{exc}}")
    raise AssertionError(f"{{label}}: expected WitErr")
g.apply(mod.encode_postcard_str("Hi\x00There"))
req_bytes = mod.encode_postcard_str("Al\x00ice") + mod.encode_varint(41)
resp_bytes = g.on_call(svc, "request", req_bytes)
greeting, off = mod.decode_postcard_str(resp_bytes, 0)
count, off = mod.decode_varint(resp_bytes, off)
assert greeting == "Hi\x00There, Al\x00ice!" and count == 42
val, off = mod.decode_varint(bytes([0xFF, 0xFF, 0xFF, 0xFF, 0x0F]), 0)
assert val == 0xFFFF_FFFF and off == 5
ov = bytes([0x80, 0x80, 0x80, 0x80, 0x10])
expect_wit_err(lambda: g.apply(ov), "apply ov")
expect_wit_err(lambda: g.on_call(svc, "request", mod.encode_postcard_str("ok") + ov), "req ov")
bad = bytes([0x02, 0xFF, 0xFE])
expect_wit_err(lambda: g.apply(bad), "apply bad utf8")
expect_wit_err(lambda: g.on_call(svc, "request", bad + bytes([0x01])), "req bad utf8")
expect_wit_err(lambda: g.apply(mod.encode_postcard_str("ok") + bytes([0x00])), "trailing")
expect_wit_err(lambda: g.on_call("wrong-svc", "request", req_bytes), "svc")
expect_wit_err(lambda: g.on_call(svc, "wrong-method", req_bytes), "method")
print("OK")
"#,
    mod_path = mod_path.to_string_lossy(),
  );
  let out = Command::new("python3").args(["-c", &harness]).output().unwrap();
  assert!(out.status.success(), "py failed:\n{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}
#[test]
fn c_and_cpp_guest_decoders_preserve_nul_and_reject_overflow_and_invalid_utf8() {
  let (root, tmp) = (repo_root(), TestProject::new("c-cpp-guest-verify"));
  tmp.write_file("plugin.h", r#"#ifndef STUB_PLUGIN_H
#define STUB_PLUGIN_H
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
typedef struct { uint8_t *ptr; size_t len; } plugin_string_t;
typedef struct { uint8_t *ptr; size_t len; } plugin_list_u8_t;
static inline void plugin_string_set(plugin_string_t *ret, const char *s) { ret->ptr = (uint8_t *)s; ret->len = strlen(s); }
static inline void plugin_string_dup(plugin_string_t *ret, const char *s) { size_t n = strlen(s); ret->ptr = (uint8_t *)malloc(n + 1); memcpy(ret->ptr, s, n + 1); ret->len = n; }
static inline void plugin_string_free(plugin_string_t *ret) { free(ret->ptr); ret->ptr = NULL; ret->len = 0; }
static inline bool cordis_plugin_host_provide(plugin_string_t *svc, plugin_string_t *err) { (void)svc; (void)err; return true; }
static inline bool cordis_plugin_host_call(plugin_string_t *s, plugin_string_t *m, plugin_list_u8_t *p, plugin_list_u8_t *r, plugin_string_t *e) { (void)s; (void)m; (void)p; (void)r; (void)e; return true; }
static inline bool cordis_plugin_host_emit(plugin_string_t *t, plugin_list_u8_t *d, uint32_t *deliv, plugin_string_t *e) { (void)t; (void)d; *deliv = 0; (void)e; return true; }
#ifdef __cplusplus
extern "C" {
#endif
bool exports_cordis_plugin_guest_apply(plugin_list_u8_t *config, plugin_string_t *err);
bool exports_cordis_plugin_guest_on_call(plugin_string_t *service, plugin_string_t *method, plugin_list_u8_t *payload, plugin_list_u8_t *ret, plugin_string_t *err);
#ifdef __cplusplus
}
#endif
#endif
"#);
  let driver = r#"#include <assert.h>
#include <stdio.h>
#include "plugin.h"
static bool drv_utf8(const uint8_t *b, size_t n) {
  for (size_t i = 0; i < n;) {
    uint8_t c = b[i];
    if (c <= 0x7Fu) { i += 1; }
    else if (c >= 0xC2u && c <= 0xDFu) { if (i + 1 >= n || (b[i + 1] & 0xC0u) != 0x80u) return false; i += 2; }
    else if (c >= 0xE0u && c <= 0xEFu) { if (i + 2 >= n || (b[i + 1] & 0xC0u) != 0x80u || (b[i + 2] & 0xC0u) != 0x80u) return false; i += 3; }
    else if (c >= 0xF0u && c <= 0xF4u) { if (i + 3 >= n || (b[i + 1] & 0xC0u) != 0x80u || (b[i + 2] & 0xC0u) != 0x80u || (b[i + 3] & 0xC0u) != 0x80u) return false; i += 4; }
    else return false;
  }
  return true;
}
static void check_wire_obj_greeting(plugin_string_t *svc, plugin_string_t *req_m, size_t pad_a, const uint8_t *tail, size_t tail_len) {
  uint8_t buf[300]; size_t o = 0;
  buf[o++] = 6; buf[o++] = 1; buf[o++] = 8; memcpy(buf + o, "greeting", 8); o += 8; buf[o++] = 4;
  size_t slen = pad_a + tail_len;
  assert(slen >= 128 && slen < 16384);
  buf[o++] = (uint8_t)((slen & 0x7Fu) | 0x80u); buf[o++] = (uint8_t)(slen >> 7);
  memset(buf + o, 'a', pad_a); o += pad_a; memcpy(buf + o, tail, tail_len); o += tail_len;
  plugin_list_u8_t wcfg = { buf, o }; plugin_string_t err = {NULL, 0};
  assert(exports_cordis_plugin_guest_apply(&wcfg, &err));
  uint8_t req[] = { 1, 'x', 1 }; plugin_list_u8_t p = { req, sizeof(req) }, ret = {NULL, 0};
  assert(exports_cordis_plugin_guest_on_call(svc, req_m, &p, &ret, &err));
  size_t ro = 0, rlen = 0, shift = 0;
  while (ro < ret.len) { uint8_t byte = ret.ptr[ro++]; rlen |= (size_t)(byte & 0x7Fu) << shift; if ((byte & 0x80u) == 0) break; shift += 7; }
  assert(ro + rlen <= ret.len && rlen >= 4 && memcmp(ret.ptr + ro + rlen - 4, ", x!", 4) == 0);
  assert(drv_utf8(ret.ptr + ro, rlen));
  free(ret.ptr);
}
int main(void) {
  plugin_string_t err = {NULL, 0}, svc, req_m; plugin_string_set(&svc, "example"); plugin_string_set(&req_m, "request");
  uint8_t cfg_nul[] = { 8, 'H', 'i', 0, 'T', 'h', 'e', 'r', 'e' }; plugin_list_u8_t cfg = { cfg_nul, sizeof(cfg_nul) };
  assert(exports_cordis_plugin_guest_apply(&cfg, &err));
  uint8_t req_nul[] = { 6, 'A', 'l', 0, 'i', 'c', 'e', 41 }; plugin_list_u8_t payload = { req_nul, sizeof(req_nul) }, ret = {NULL, 0};
  assert(exports_cordis_plugin_guest_on_call(&svc, &req_m, &payload, &ret, &err));
  const uint8_t exp[] = { 17, 'H', 'i', 0, 'T', 'h', 'e', 'r', 'e', ',', ' ', 'A', 'l', 0, 'i', 'c', 'e', '!', 42 };
  assert(ret.len >= sizeof(exp) && memcmp(ret.ptr, exp, sizeof(exp)) == 0); free(ret.ptr);
  uint8_t vutf8[] = { 9, 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0xF0, 0x9F, 0x9A, 0x80 }; plugin_list_u8_t ok_cfg = { vutf8, sizeof(vutf8) };
  assert(exports_cordis_plugin_guest_apply(&ok_cfg, &err));
  uint8_t max_req[] = { 1, 'x', 0xFF, 0xFF, 0xFF, 0xFF, 0x0F }; plugin_list_u8_t mp = { max_req, sizeof(max_req) };
  ret.ptr = NULL; ret.len = 0; assert(exports_cordis_plugin_guest_on_call(&svc, &req_m, &mp, &ret, &err)); free(ret.ptr);
  uint8_t ov_req[] = { 1, 'x', 0x80, 0x80, 0x80, 0x80, 0x10 }; plugin_list_u8_t op = { ov_req, sizeof(ov_req) };
  assert(!exports_cordis_plugin_guest_on_call(&svc, &req_m, &op, &ret, &err)); plugin_string_free(&err);
  const uint8_t b1[] = {1, 0x80}, b2[] = {2, 0xC0, 0xAF}, b3[] = {3, 0xE0, 0x80, 0xAF}, b4[] = {3, 0xED, 0xA0, 0x80}, b5[] = {4, 0xF4, 0x90, 0x80, 0x80}, b6[] = {2, 0xE2, 0x82}, b7[] = {1, 0xFF};
  const uint8_t *bads[] = {b1, b2, b3, b4, b5, b6, b7}; const size_t lens[] = {sizeof(b1), sizeof(b2), sizeof(b3), sizeof(b4), sizeof(b5), sizeof(b6), sizeof(b7)};
  for (size_t i = 0; i < 7; ++i) { plugin_list_u8_t bc = {(uint8_t *)bads[i], lens[i]}; assert(!exports_cordis_plugin_guest_apply(&bc, &err)); plugin_string_free(&err); }
  const uint8_t euro[] = {0xE2, 0x82, 0xAC}, rocket[] = {0xF0, 0x9F, 0x9A, 0x80}, euro_z[] = {0xE2, 0x82, 0xAC, 'z'};
  check_wire_obj_greeting(&svc, &req_m, 254, euro, sizeof(euro));
  check_wire_obj_greeting(&svc, &req_m, 254, rocket, sizeof(rocket));
  check_wire_obj_greeting(&svc, &req_m, 253, euro_z, sizeof(euro_z));
  puts("OK"); return 0;
}
"#;
  let drv_file = tmp.write_file("driver.c", driver);
  for (label, rel, ext, cc, flags) in [
    ("c-example", "examples/wasm-plugin-c/src/plugin.c", "c", "cc", &["-Wall", "-Wextra", "-Werror"][..]),
    ("cpp-example", "examples/wasm-plugin-cpp/src/plugin.cpp", "cpp", "c++", &["-std=c++20", "-fno-exceptions", "-Wall", "-Wextra", "-Werror"]),
  ] {
    let src_file = tmp.write_file(&format!("{label}.{ext}"), rd(root.join(rel)).replace("{{project_name}}", "example"));
    let bin_file = tmp.join(label);
    let comp = Command::new(cc).args(flags).arg("-I").arg(tmp.path()).arg(&src_file).arg(&drv_file).arg("-o").arg(&bin_file).output().unwrap();
    assert!(comp.status.success(), "{label} compile:\n{}", String::from_utf8_lossy(&comp.stderr));
    let run = Command::new(&bin_file).output().unwrap();
    assert!(run.status.success(), "{label} run:\n{}", String::from_utf8_lossy(&run.stderr));
  }
}
#[test]
fn js_ts_and_go_guest_decoders_reject_overflow_and_invalid_utf8() {
  let (root, tmp) =
    (repo_root(), TestProject::new("js-ts-go-verify").with_file("host_stub.mjs", "export function provide() {}\nexport function emit() {}\nexport function call(_s, _m, p) { return p; }\n"));
  for (label, rel, is_ts) in [("js-example", "examples/wasm-plugin-js/src/plugin.js", false), ("ts-example", "examples/wasm-plugin-ts/src/plugin.ts", true)] {
    let ext = if is_ts { "mts" } else { "mjs" };
    tmp.write_file(&format!("{label}.{ext}"), rd(root.join(rel)).replace("{{project_name}}", "example").replace("'cordis:plugin/host@1.0.0'", "'./host_stub.mjs'"));
    let runner = tmp.write_file(&format!("run_{label}.mjs"), format!("import assert from 'node:assert/strict'\nimport {{ guest }} from './{label}.{ext}'\nguest.apply(Uint8Array.from([5, 72, 101, 108, 108, 111]))\nassert.ok(guest.onCall('example', 'request', Uint8Array.from([1, 120, 0xff, 0xff, 0xff, 0xff, 0x0f])).length > 0)\nassert.throws(() => guest.onCall('example', 'request', Uint8Array.from([1, 120, 0x80, 0x80, 0x80, 0x80, 0x10])))\nfor (const bad of [Uint8Array.from([2, 0xff, 0xfe]), Uint8Array.from([2, 0xc0, 0xaf]), Uint8Array.from([3, 0xed, 0xa0, 0x80])]) {{ assert.throws(() => guest.apply(bad)) }}\nconsole.log('OK')\n"));
    let mut cmd = Command::new("node");
    if is_ts {
      cmd.arg("--experimental-strip-types");
    }
    let out = cmd.arg(&runner).current_dir(tmp.path()).output().unwrap();
    assert!(out.status.success(), "{label} node:\n{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
  }
  let mod_dir = tmp.create_dir("go-example");
  tmp.write_file("go-example/go.mod", "module cordis-example-wasm-plugin-go\n\ngo 1.22\n\nrequire go.bytecodealliance.org/cm v0.0.0\n\nreplace go.bytecodealliance.org/cm => ./stubcm\n");
  tmp.write_file("go-example/stubcm/go.mod", "module go.bytecodealliance.org/cm\n\ngo 1.22\n");
  tmp.write_file("go-example/stubcm/cm.go", "package cm\ntype List[T any] struct { s []T }\nfunc (l List[T]) Slice() []T { return l.s }\nfunc ToList[T any](s []T) List[T] { return List[T]{s: s} }\ntype Result[Shape any, OK any, Err any] struct { ok OK; err Err; isErr bool }\nfunc OK[R any, T any](v T) R { var r R; return r }\nfunc Err[R any, T any](v T) R { var r R; return r }\n");
  tmp.write_file("go-example/internal/gen/cordis/plugin/guest/guest.go", "package guest\nimport \"go.bytecodealliance.org/cm\"\nvar Exports struct { Apply func(cm.List[uint8]) cm.Result[string, struct{}, string]; OnEvent func(string, cm.List[uint8]) cm.Result[string, struct{}, string]; OnCall func(string, string, cm.List[uint8]) cm.Result[string, cm.List[uint8], string]; Dispose func() }\n");
  tmp.write_file("go-example/internal/gen/cordis/plugin/host/host.go", "package host\nimport \"go.bytecodealliance.org/cm\"\nfunc Provide(string) cm.Result[string, struct{}, string] { return cm.OK[cm.Result[string, struct{}, string]](struct{}{}) }\nfunc Call(string, string, cm.List[uint8]) cm.Result[string, cm.List[uint8], string] { return cm.OK[cm.Result[string, cm.List[uint8], string]](cm.ToList([]byte(nil))) }\nfunc Emit(string, cm.List[uint8]) cm.Result[string, uint32, string] { return cm.OK[cm.Result[string, uint32, string]](uint32(0)) }\n");
  tmp.write_file("go-example/main.go", rd(root.join("examples/wasm-plugin-go/main.go")).replace("{{project_name}}", "cordis-example-wasm-plugin-go"));
  tmp.write_file("go-example/main_test.go", "package main\nimport \"testing\"\nfunc TestPostcardHardening(t *testing.T) {\n\treq, err := decodePluginRequest([]byte{4, 'a', 0, 'b', 'c', 0xFF, 0xFF, 0xFF, 0xFF, 0x0F})\n\tif err != nil || req.Name != \"a\\x00bc\" || req.Count != 0xFFFFFFFF { t.Fatalf(\"got %+v %v\", req, err) }\n\tif _, err := decodePluginRequest([]byte{1, 'x', 0x80, 0x80, 0x80, 0x80, 0x10}); err == nil { t.Fatal(\"expected ov\") }\n\tif _, _, err := readPostcardString([]byte{0x80, 0x80, 0x80, 0x80, 0x10}); err == nil { t.Fatal(\"expected len ov\") }\n\tfor _, bad := range [][]byte{{2, 0xFF, 0xFE}, {2, 0xC0, 0xAF}, {3, 0xED, 0xA0, 0x80}} { if _, _, err := readPostcardString(bad); err == nil { t.Fatalf(\"bad %x\", bad) } }\n}\n");
  let out = Command::new("go").args(["test", "-v", "."]).current_dir(&mod_dir).output().unwrap();
  assert!(out.status.success(), "go test:\n{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}
#[cfg(unix)]
#[test]
fn preset_cargo_target_dir_aligns_host_env_and_ignores_dotenv() {
  let run_case = |tag: &str, pkg: &str, wasm_name: &str, id: &str, stale_in_src: bool, dotenv_target: bool, host_env: Option<&str>, extra_args: &[&str]| -> TestProject {
    let dir = TestProject::new(tag)
      .with_file("rust-plug/Cargo.toml", format!("[package]\nname = \"{pkg}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"))
      .with_file("rust-plug/Cargo.lock", format!("version = 4\n\n[[package]]\nname = \"{pkg}\"\nversion = \"0.1.0\"\n"))
      .with_file("rust-plug/src/lib.rs", "");
    if stale_in_src {
      dir.write_file(&format!("rust-plug/target/wasm32-wasip2/release/{wasm_name}"), VALID_COMPONENT_WASM_A);
    }
    if dotenv_target {
      dir.write_file(&format!("dotenv-target/wasm32-wasip2/release/{wasm_name}"), VALID_COMPONENT_WASM_A);
      dir.write_file(".env", format!("CARGO_TARGET_DIR={}\n", dir.join("dotenv-target").display()));
    }
    let stub = dir.write_file("fresh_stub.wasm", VALID_COMPONENT_WASM_B);
    let fake_bin = dir.join("fake-bin");
    write_exec(
      &fake_bin.join("cargo"),
      &format!(
        "#!/bin/sh\nset -eu\ntarget_root=\"${{CARGO_TARGET_DIR:-target}}\"\nout_dir=\"$target_root/wasm32-wasip2/release\"\nmkdir -p \"$out_dir\"\ncp '{}' \"$out_dir/{wasm_name}\"\n",
        stub.display()
      ),
    );
    let cfg_path = dir.write_config(format!("plugins: []\nbuilds:\n  - id: {id}\n    source: ./rust-plug\n    output: ./out/plugin.wasm\n    toolchain: rust\n"));
    let host_path = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default());
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cordis"));
    cmd.arg("build").args(extra_args).args(["--release", cfg_path.to_str().unwrap()]).env("PATH", &host_path);
    match host_env {
      Some("__ABS__") => {
        cmd.env("CARGO_TARGET_DIR", dir.join("host-target"));
      }
      Some(v) => {
        cmd.env("CARGO_TARGET_DIR", v);
      }
      None => {
        cmd.env_remove("CARGO_TARGET_DIR");
      }
    }
    let out = cmd.output().unwrap();
    assert!(out.status.success() && std::fs::read(dir.join("out/plugin.wasm")).unwrap() == VALID_COMPONENT_WASM_B, "{tag}");
    dir
  };
  run_case("preset-host-abs-target", "my-plug", "my_plug.wasm", "abs", true, false, Some("__ABS__"), &["--no-env"]);
  let rel_dir = run_case("preset-host-rel-target", "rel-plug", "rel_plug.wasm", "rel", false, false, Some("../shared-rel-target"), &["--no-env"]);
  assert!(rel_dir.join("shared-rel-target/wasm32-wasip2/release/rel_plug.wasm").is_file());
  run_case("preset-dotenv-ignored", "env-plug", "env_plug.wasm", "dotenv", false, true, None, &[]);
  run_case("preset-empty-target", "empty-plug", "empty_plug.wasm", "empty", false, false, Some(""), &["--no-env"]);
  // Leaf symlink in normalized target directory must still be rejected by leaf-nofollow read.
  let sym_dir = TestProject::new("preset-rel-target-leaf-symlink")
    .with_file("rust-plug/Cargo.toml", "[package]\nname = \"sym-plug\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
    .with_file("rust-plug/Cargo.lock", "version = 4\n\n[[package]]\nname = \"sym-plug\"\nversion = \"0.1.0\"\n")
    .with_file("rust-plug/src/lib.rs", "");
  let real_wasm = sym_dir.write_file("outside.wasm", VALID_COMPONENT_WASM_B);
  let fake_bin = sym_dir.join("fake-bin");
  write_exec(
    &fake_bin.join("cargo"),
    &format!("#!/bin/sh\nset -eu\nout_dir=\"${{CARGO_TARGET_DIR:-target}}/wasm32-wasip2/release\"\nmkdir -p \"$out_dir\"\nln -sf '{}' \"$out_dir/sym_plug.wasm\"\n", real_wasm.display()),
  );
  let sym_cfg = sym_dir.write_config("plugins: []\nbuilds:\n  - id: sym\n    source: ./rust-plug\n    output: ./out/plugin.wasm\n    toolchain: rust\n");
  let sym_out = Command::new(env!("CARGO_BIN_EXE_cordis"))
    .args(["build", "--no-env", "--release", sym_cfg.to_str().unwrap()])
    .env("PATH", format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default()))
    .env("CARGO_TARGET_DIR", "../shared-sym-target")
    .output()
    .unwrap();
  let sym_stderr = String::from_utf8_lossy(&sym_out.stderr);
  assert!(
    !sym_out.status.success() && (sym_stderr.to_ascii_lowercase().contains("symlink") || sym_stderr.to_ascii_lowercase().contains("symbolic link")),
    "expected leaf symlink rejection, got: {sym_stderr}"
  );
}
fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
  for entry in std::fs::read_dir(dir).unwrap().flatten() {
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
  let root = repo_root();
  let canonical_wit = rd(root.join("crates/cordis-package-wasm/wit/plugin.wit"));
  let canonical_wasi_http_wit = rd(root.join("crates/cordis-package-wasm/wit/wasi-http/proxy.wit"));
  assert!(CANONICAL_CORDIS_PLUGIN_WIT == canonical_wit && canonical_wit.contains("package cordis:plugin@1.0.0;"));
  assert!(CANONICAL_WASI_HTTP_PROXY_WIT == canonical_wasi_http_wit && canonical_wasi_http_wit.contains("package wasi:http@0.2.0;"));
  for &tpl in BUILTIN_TEMPLATES {
    if tpl.name().starts_with("wasm-plugin") {
      assert_eq!(tpl.files().iter().find(|f| f.path == "wit/cordis-plugin.wit").unwrap().contents, canonical_wit);
    } else if tpl == BuiltinTemplate::WasiHttp {
      assert_eq!(tpl.files().iter().find(|f| f.path == "wit/proxy.wit").unwrap().contents, canonical_wasi_http_wit);
    }
    for file in tpl.files() {
      for &forbidden in FORBIDDEN_0_2_0_SYMBOLS {
        if !(matches!(tpl, BuiltinTemplate::WasiHttp | BuiltinTemplate::WasiCloud | BuiltinTemplate::WasiMessagingHandler) && file.path.starts_with("wit/") && forbidden == "0.2.0") {
          assert!(!file.contents.contains(forbidden), "{} {} has {forbidden:?}", tpl.name(), file.path);
        }
      }
    }
  }
  let mut tpl_files = Vec::new();
  collect_files(&root.join("crates/cordis-cli/templates"), &mut tpl_files);
  assert!(!tpl_files.is_empty());
  for path in tpl_files {
    let body = rd(&path);
    for &f in FORBIDDEN_0_2_0_SYMBOLS {
      assert!(!body.contains(f), "{} has {f:?}", path.display());
    }
  }
  let examples_dir = root.join("examples");
  let examples_wit = rd(examples_dir.join("wit/cordis-plugin.wit"));
  assert_eq!(examples_wit, canonical_wit);
  for &f in FORBIDDEN_0_2_0_SYMBOLS {
    assert!(!examples_wit.contains(f));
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
        let body = rd(&path);
        for &f in FORBIDDEN_0_2_0_SYMBOLS {
          assert!(!body.contains(f), "{} has {f:?}", path.display());
        }
      }
    }
  }
}
#[test]
fn wit_world_validation_removes_plugin_with_schema_and_rust_preset_works() {
  assert_eq!(SUPPORTED_WIT_WORLDS, &["plugin", "wasi-http", "wasi-cloud", "wasi-messaging-handler"]);
  for w in ["plugin", "wasi-http", "wasi-cloud", "wasi-messaging-handler"] {
    assert_eq!(validate_wit_world(w), Ok(w));
  }
  let werr = validate_wit_world("plugin-with-schema").unwrap_err();
  assert!(werr.contains("unsupported") || werr.contains("world"));
  let dir = TestProject::new("rust-preset").with_dir("rust-plug/src").with_file("rust-plug/Cargo.toml", "[package]\nname=\"p\"\nversion=\"0.1.0\"\n");
  assert_eq!(detect_plugin_toolchain(&dir.join("rust-plug")), Some(PluginToolchain::Rust));
  assert_eq!(preset_build_steps(PluginToolchain::Rust, "wasm32-wasip2", true), vec![vec!["cargo", "build", "--frozen", "--offline", "--target", "wasm32-wasip2", "--release"]]);
  let empty = std::collections::HashSet::new();
  assert!(
    matches_source_watch_path_with_filters("src/lib.rs", PluginToolchain::Rust, &[], &empty, None)
      && !matches_source_watch_path_with_filters("target/wasm32-wasip2/release/p.wasm", PluginToolchain::Rust, &[], &empty, None)
  );
  assert_eq!((BuiltinTemplate::from_name("wasm-plugin"), BuiltinTemplate::from_name("wasm-plugin-js"), BuiltinTemplate::from_name("wasm-plugin-ts")), (Some(BuiltinTemplate::WasmPlugin), None, None));
}
fn extract_call_args(source: &str, callee: &str) -> Vec<Vec<String>> {
  let (mut calls, mut search_from) = (Vec::new(), 0);
  while let Some(rel) = source[search_from..].find(callee) {
    let (start, after_name) = (search_from + rel, search_from + rel + callee.len());
    let prev_ok = start == 0 || !source[..start].chars().next_back().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    search_from = after_name;
    if !prev_ok {
      continue;
    }
    let rest = &source[after_name..];
    let open_idx = after_name + (rest.len() - rest.trim_start().len());
    if !source[open_idx..].starts_with('(') {
      continue;
    }
    let (mut depth, mut arg_start, mut args) = (0usize, open_idx + 1, Vec::new());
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
#[test]
fn polyglot_examples_and_templates_enforce_emit_arity_and_dispose_guards() {
  assert_eq!(extract_call_args("(void)cordis_plugin_host_emit(&topic, &data);", "cordis_plugin_host_emit"), vec![vec!["&topic".to_string(), "&data".to_string()]]);
  let root = repo_root();
  for rel in ["examples/wasm-plugin-c/src/plugin.c", "examples/wasm-plugin-cpp/src/plugin.cpp"] {
    let body = rd(root.join(rel));
    let calls = extract_call_args(&body, "cordis_plugin_host_emit");
    assert!(!calls.is_empty());
    for args in calls {
      assert!(args.len() == 4 && args.iter().all(|a| !a.is_empty()) && body.contains(&format!("plugin_string_free({})", args[3])));
    }
  }
  for rel in ["examples/wasm-plugin-js/src/plugin.js", "examples/wasm-plugin-ts/src/plugin.ts"] {
    let s = rd(root.join(rel));
    let start = s.find("dispose(").unwrap();
    let bs = start + s[start..].find('{').unwrap() + 1;
    let mut depth = 1usize;
    let body = s[bs..]
      .char_indices()
      .find_map(|(o, c)| {
        if c == '{' {
          depth += 1;
        } else if c == '}' {
          depth -= 1;
          if depth == 0 {
            return Some(&s[bs..bs + o]);
          }
        }
        None
      })
      .unwrap();
    let (ti, ei, ci) = (body.find("try").unwrap(), body.find("emit(").unwrap(), body.find("catch").unwrap());
    assert!(ti < ei && ei < ci);
  }
  let py = rd(root.join("examples/wasm-plugin-python/app.py"));
  let mut lines = py.lines();
  let def_l = lines.find(|l| l.trim_start().starts_with("def dispose(")).unwrap();
  let def_ind = def_l.len() - def_l.trim_start().len();
  let mut body = Vec::new();
  for l in lines {
    if !l.trim().is_empty() && l.len() - l.trim_start().len() <= def_ind {
      break;
    }
    body.push(l);
  }
  let py_b = body.join("\n");
  let (ti, ei, ci) = (py_b.find("try:").unwrap(), py_b.find("host.emit(").unwrap(), py_b.find("except").unwrap());
  assert!(ti < ei && ei < ci);
}
#[cfg(unix)]
#[tokio::test]
async fn custom_build_filters_dangerous_env_keys_and_preserves_safe_vars() {
  let dir = TestProject::new("custom-build-env-filter").with_dir("src").with_wasm("stub.wasm", VALID_COMPONENT_WASM);
  let (src_dir, stub, dump, out) = (dir.join("src"), dir.join("stub.wasm"), dir.join("env_dump.txt"), dir.join("out.wasm"));
  let cfg = mk_build_cfg(
    Some("env-filter-plug"),
    &src_dir,
    Path::new("./out.wasm"),
    sh_cmd(format!(
      "printf 'LD_PRELOAD=%s\\nDYLD_INSERT_LIBRARIES=%s\\nRUSTFLAGS=%s\\nPATH=%s\\nSAFE_CUSTOM_VAR=%s\\n' \"$LD_PRELOAD\" \"$DYLD_INSERT_LIBRARIES\" \"$RUSTFLAGS\" \"$PATH\" \"$SAFE_CUSTOM_VAR\" > '{}' && cp '{}' '{}'",
      dump.display(),
      stub.display(),
      out.display()
    )),
  );
  let specs = resolve_plugin_builds(dir.path(), &[cfg], &BuildRunOptions::default()).unwrap();
  let env_map: BTreeMap<String, String> =
    [("LD_PRELOAD", "/evil/preload.so"), ("DYLD_INSERT_LIBRARIES", "/evil/insert.dylib"), ("RUSTFLAGS", "--evil-flag"), ("PATH", "/evil/bin"), ("SAFE_CUSTOM_VAR", "safe-value-123")]
      .into_iter()
      .map(|(k, v)| (k.into(), v.into()))
      .collect();
  build_single_plugin_with_signing_and_env(&specs[0], None, Some(&env_map)).await.unwrap();
  let dumped = rd(&dump);
  assert!(
    dumped.contains("LD_PRELOAD=\n")
      && dumped.contains("DYLD_INSERT_LIBRARIES=\n")
      && dumped.contains("RUSTFLAGS=\n")
      && !dumped.contains("PATH=/evil/bin\n")
      && dumped.contains("SAFE_CUSTOM_VAR=safe-value-123\n")
  );
}
#[cfg(unix)]
#[test]
fn default_rust_plugin_build_invokes_cargo_metadata_once() {
  let dir = TestProject::new("cargo-metadata-once")
    .with_file("plug/Cargo.toml", "[package]\nname = \"meta-once-plug\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n")
    .with_file("plug/Cargo.lock", "version = 4\n\n[[package]]\nname = \"meta-once-plug\"\nversion = \"0.1.0\"\n")
    .with_file("plug/src/lib.rs", "pub fn noop() {}\n");
  let (count_file, bin_dir) = (dir.join("metadata_count.log"), dir.join("bin"));
  let real_cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
  let fake_cargo = bin_dir.join("cargo");
  write_exec(
    &fake_cargo,
    &format!(
      "#!/bin/sh\nset -eu\nif [ \"${{1:-}}\" = \"metadata\" ]; then\n  printf '1\\n' >> '{}'\n  exec '{}' \"$@\"\nfi\nif [ \"${{1:-}}\" = \"build\" ]; then\n  out_dir=\"$CARGO_TARGET_DIR/wasm32-wasip2/debug\"\n  mkdir -p \"$out_dir\"\n  printf '\\000asm\\015\\000\\001\\000' > \"$out_dir/meta_once_plug.wasm\"\n  exit 0\nfi\nexec '{}' \"$@\"\n",
      count_file.display(),
      real_cargo,
      real_cargo
    ),
  );
  let cfg_path = dir.write_config("builds:\n  - id: meta-once\n    source: ./plug\n    output: ./dist/meta-once.wasm\n");
  let orig_path = std::env::var("PATH").unwrap_or_default();
  let out = Command::new(env!("CARGO_BIN_EXE_cordis"))
    .args(["build", &cfg_path.to_string_lossy(), "--no-env"])
    .env("CARGO", &fake_cargo)
    .env("PATH", format!("{}:{orig_path}", bin_dir.display()))
    .output()
    .unwrap();
  assert!(out.status.success() && dir.join("dist/meta-once.wasm").is_file() && std::fs::read_to_string(&count_file).unwrap_or_default().lines().count() == 1);
}
#[cfg(unix)]
#[tokio::test]
async fn build_watch_builds_initially_and_exits_cleanly_on_shutdown() {
  let dir = TestProject::new("build-watch-shutdown").with_dir("src").with_wasm("stub.wasm", VALID_COMPONENT_WASM);
  let (src_dir, stub, out_wasm) = (dir.join("src"), dir.join("stub.wasm"), dir.join("out.wasm"));
  let cfg_path = dir.write_config(format!(
    "builds:\n  - id: watch-plug\n    source: \"{}\"\n    output: \"./out.wasm\"\n    build: [sh, -c, \"cp '{}' '{}'\"]\n",
    src_dir.display(),
    stub.display(),
    out_wasm.display()
  ));
  let opts = BuildOptions { path: ps(&cfg_path), env: no_env_opts(), watch: true, ..Default::default() };
  let env = load_cli_env_for_config(&opts.path, &opts.env, None).unwrap();
  assert!(run_build(&opts, BuildExec { cli_env: Some(&env), output: CliOutputOptions::default(), ..Default::default() }, std::future::ready(())).await.unwrap() == 0 && out_wasm.is_file());
}
#[tokio::test]
async fn hardening_target_validation_key_loader_env_scrubbing_and_build_trust_flags() {
  for valid in ["wasm32-wasip2", "wasm32-unknown-unknown", "wasm32-wasip1"] {
    assert_eq!(validate_wasm_build_target(valid).unwrap(), valid);
  }
  for bad in ["", "--release", "-Zbuild-std", "wasm32-wasip2 --release", "wasm32/wasip2", "..", "wasm32..wasip2", "wasm32\0wasip2", " wasm32-wasip2"] {
    assert_err_contains(validate_wasm_build_target(bad), "target");
    for sub in ["build", "dev", "doctor"] {
      assert_err_contains(parse_args(&sv(&[sub, "--target", bad]), WorkerConfig::default()), "target");
    }
  }
  let dir = TestProject::new("hardening-wave");
  let sample_cfg = mk_build_cfg(Some("p"), Path::new("src"), Path::new("p.wasm"), vec!["true".into()]);
  assert_err_contains(resolve_plugin_builds(dir.path(), &[sample_cfg], &BuildRunOptions { target: "--release".into(), ..Default::default() }), "target");
  #[cfg(unix)]
  {
    let (sk, pk, link) = (dir.join("k.sk"), dir.join("k.pk"), dir.join("k-link.sk"));
    run_keygen(&KeygenOptions { out_secret: ps(&sk), out_public: ps(&pk), role: Default::default(), out_trust_store: None, encrypt: false, password_stdin: false, force: true, json: false }).unwrap();
    std::os::unix::fs::symlink(&sk, &link).unwrap();
    assert_err_contains(validate_secret_key_permissions(&link), "symbolic link");
    assert_err_contains(load_secret_key(&link), "symbolic link");
    assert_err_contains(load_secret_key_async(&link).await, "symbolic link");
    std::fs::set_permissions(&sk, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_secret_key(&sk).unwrap_err().contains("0644") && load_secret_key_async(&sk).await.unwrap_err().contains("0644"));
    std::fs::set_permissions(&sk, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_secret_key(&sk).is_ok() && load_secret_key_async(&sk).await.is_ok());
  }
  for k in ["SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "CARGO", "CARGO_PROFILE_RELEASE_OPT_LEVEL", "CARGO_ALIAS_X", "RUSTUP_TOOLCHAIN"] {
    assert!(is_dangerous_env_key(k));
  }
  assert!(!is_dangerous_env_key("CARGO_PKG_NAME"));
  assert!(
    matches!(parse_args(&sv(&["build", "--trust-key", "a.pk", "--trust-store", "b.store", "--allow-unsigned-wasm", "--world", "wasi-http"]), WorkerConfig::default()).unwrap(), CliAction::Build(o) if o.trust_keys == vec!["a.pk", "b.store"] && o.allow_unsigned_wasm && o.build.world.as_deref() == Some("wasi-http"))
  );
  assert_eq!(parse_args(&sv(&["wit", "--world", "wasi-http"]), WorkerConfig::default()).unwrap(), CliAction::Wit { version: "0.2.0".into(), world: "wasi-http".into(), out_path: None });
  let (v, wit_src) = resolve_wit_contract_for_world("0.2.0", "wasi-http").unwrap();
  assert!(v == "0.2.0" && wit_src.contains("package wasi:http@0.2.0;") && run_wit_for_world("0.2.0", "wasi-http", None).unwrap().contains("world proxy"));
  assert_err_contains(resolve_wit_contract_for_world("9.9.9", "wasi-http"), "9.9.9");
  #[cfg(unix)]
  {
    let (src_dir, stub, env_dump, out_wasm) = (dir.create_dir("world-plug"), dir.write_file("stub.wasm", VALID_COMPONENT_WASM_A), dir.join("world.env"), dir.join("world_out.wasm"));
    let cfg = mk_build_cfg(
      Some("wplug"),
      &src_dir,
      Path::new("./world_out.wasm"),
      sh_cmd(format!("printf '%s' \"$CORDIS_WIT_WORLD\" > '{}' && cp '{}' '{}'", env_dump.display(), stub.display(), out_wasm.display())),
    );
    let resolved = resolve_plugin_builds(dir.path(), &[cfg], &BuildRunOptions { world: Some("wasi-http".into()), ..Default::default() }).unwrap();
    assert_eq!(resolved[0].world, "wasi-http");
    build_single_plugin_with_signing_and_env(&resolved[0], None, None).await.unwrap();
    assert_eq!(rd(&env_dump), "wasi-http");
  }
  let kp = MlDsa65Keypair::generate().unwrap();
  dir.write_file("doc-proj/configs/keys/root.pk", kp.public_key().to_postcard().unwrap());
  dir.write_file("doc-proj/configs/bound.wasm", VALID_COMPONENT_WASM_A);
  let manifest = WasmPluginManifest::new("bound-plug");
  let sig = sign_wasm_artifact(kp.secret_key(), VALID_COMPONENT_WASM_A, Some("bound-plug".into()), Some(&manifest)).unwrap();
  let manifest = manifest.with_signature(sig);
  dir.write_file("doc-proj/configs/bound.wasm.postcard", encode_postcard(&manifest).unwrap());
  let cfg_path = dir.write_file("doc-proj/configs/cordis.yml", "- id: bound-plug\n  name: ./bound.wasm\n");
  let report = run_doctor(&DoctorOptions { path: ps(&cfg_path), trust_keys: vec!["keys/root.pk".into()], env: no_env_opts(), ..Default::default() }, Some(&BTreeMap::new()), None);
  assert_eq!(report.checks.iter().find(|c| c.name == "plugin:./bound.wasm").unwrap().status, CheckStatus::Pass);
}
#[cfg(unix)]
#[tokio::test]
async fn dev_auto_trusts_explicit_sign_key_under_strict_policy() {
  let dir = TestProject::new("dev-sign-key-autotrust").with_dir("plug-src").with_wasm("stub.wasm", &build_static_plugin_wasm(&[], &[]));
  let (sk, pk, src_dir, stub, out_wasm) = (dir.join("dev.sk"), dir.join("dev.pk"), dir.join("plug-src"), dir.join("stub.wasm"), dir.join("plug.wasm"));
  run_keygen(&KeygenOptions { out_secret: ps(&sk), out_public: ps(&pk), role: Default::default(), out_trust_store: None, encrypt: false, password_stdin: false, force: true, json: false }).unwrap();
  let cfg_path =
    dir.write_config(format!("- id: signed-dev-plug\n  name: \"./plug.wasm\"\n  source: \"{}\"\n  build: [sh, -c, \"cp '{}' '{}'\"]\n", src_dir.display(), stub.display(), out_wasm.display()));
  let cfg = WorkerConfig { path: ps(&cfg_path), env: no_env_opts(), allow_unsigned_wasm: false, trust_keys: vec![], ..Default::default() };
  let env = load_cli_env_for_config(&cfg.path, &cfg.env, Some(&BTreeMap::new())).unwrap();
  let dev_opts = DevOptions { config: cfg, build: BuildRunOptions { sign_key: Some(ps(&sk)), ..Default::default() }, debounce_ms: 20, no_hmr: true, env: no_env_opts(), ..Default::default() };
  assert!(run_dev(dev_opts, DevExec { cli_env: Some(&env), ..Default::default() }, std::future::ready(())).await.unwrap() == 0 && out_wasm.is_file() && dir.join("plug.wasm.sig").is_file());
}
#[tokio::test]
async fn validate_rust_plugin_source_does_not_panic_in_current_thread_tokio_runtime() {
  let dir = TestProject::new("validate-rust-async-ct")
    .with_file("Cargo.toml", "[package]\nname = \"async-plug\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n")
    .with_file("Cargo.lock", "version = 4\n\n[[package]]\nname = \"async-plug\"\nversion = \"0.1.0\"\n")
    .with_file("src/lib.rs", "pub fn ok() {}\n");
  validate_rust_plugin_source(dir.path(), "async-plug").unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn validate_rust_plugin_source_does_not_panic_in_multi_thread_tokio_runtime() {
  let dir = TestProject::new("validate-rust-async-mt")
    .with_file("Cargo.toml", "[package]\nname = \"async-plug-mt\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n")
    .with_file("Cargo.lock", "version = 4\n\n[[package]]\nname = \"async-plug-mt\"\nversion = \"0.1.0\"\n")
    .with_file("src/lib.rs", "pub fn ok() {}\n");
  validate_rust_plugin_source(dir.path(), "async-plug-mt").unwrap();
}
#[test]
fn resolve_plugin_builds_resolves_cli_sign_key_from_cwd_and_config_sign_key_from_config_dir() {
  let dir = TestProject::new("sign-key-path-resolution").with_file("nested/plug-src/Cargo.toml", "[package]\nname = \"p\"\nversion = \"0.1.0\"\n");
  let sub = dir.join("nested");
  let cfg_path =
    dir.write_file("nested/cordis.yml", "builds:\n  - id: p1\n    source: ./plug-src\n    output: ./p1.wasm\n    sign_key: ./cfg.sk\n  - id: p2\n    source: ./plug-src\n    output: ./p2.wasm\n");
  let doc = cordis_cli::parse_yaml(&rd(&cfg_path));
  assert!(doc.errors.is_empty());
  let cfgs = cordis_cli::extract_plugin_builds(&doc.value).unwrap();
  let cwd = std::env::current_dir().unwrap();
  let specs_cli = resolve_plugin_builds(&sub, &cfgs, &BuildRunOptions { sign_key: Some("cli-rel.sk".into()), ..Default::default() }).unwrap();
  assert_eq!((specs_cli.len(), specs_cli[0].sign_key_path.as_deref(), specs_cli[1].sign_key_path.as_deref()), (2, Some(sub.join("cfg.sk").as_path()), Some(cwd.join("cli-rel.sk").as_path())));
  let specs_cfg = resolve_plugin_builds(&sub, &cfgs, &BuildRunOptions::default()).unwrap();
  assert_eq!((specs_cfg[0].sign_key_path.as_deref(), specs_cfg[1].sign_key_path.as_deref()), (Some(sub.join("cfg.sk").as_path()), None));
}
#[cfg(unix)]
#[test]
fn run_command_bounded_sync_enforces_timeout_and_output_cap() {
  let mut cap = Command::new("/bin/sh");
  cap.args(["-c", "printf '0123456789abcdef'"]);
  let (st, out, _) = cordis_cli::run_command_bounded_sync(&mut cap, "sh-cap", Duration::from_secs(5), 8).unwrap();
  assert!(st.success() && out == b"01234567");
  let mut tmo = Command::new("/bin/sh");
  tmo.args(["-c", "exec sleep 10"]);
  assert!(cordis_cli::run_command_bounded_sync(&mut tmo, "sh-timeout", Duration::from_millis(40), 1024).unwrap_err().to_string().contains("timed out"));
}
#[cfg(unix)]
#[test]
fn run_command_bounded_sync_times_out_promptly_when_grandchild_inherits_pipes() {
  // Both when the direct child stays alive and when it exits immediately while a long-lived
  // grandchild keeps stdout/stderr open, run_command_bounded_sync must time out promptly without hanging.
  for script in ["sleep 5 & exec sleep 5", "sleep 5 &"] {
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", script]);
    let t0 = std::time::Instant::now();
    let err = cordis_cli::run_command_bounded_sync(&mut cmd, "sh-grandchild", Duration::from_millis(80), 1024).unwrap_err().to_string();
    assert!(err.contains("timed out"), "expected timeout for `{script}`, got: {err}");
    assert!(t0.elapsed() < Duration::from_secs(2), "`{script}` hung instead of timing out promptly: {:?}", t0.elapsed());
  }
  // Safe inside both current_thread and multi_thread Tokio runtimes as well.
  for rt in [tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap(), tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap()] {
    rt.block_on(async {
      let mut ok_cmd = Command::new("/bin/sh");
      ok_cmd.args(["-c", "printf 'ok'"]);
      let (st, out, _) = cordis_cli::run_command_bounded_sync(&mut ok_cmd, "sh-ok", Duration::from_secs(5), 64).unwrap();
      assert!(st.success() && out == b"ok");
      let mut gc_cmd = Command::new("/bin/sh");
      gc_cmd.args(["-c", "sleep 5 &"]);
      let t0 = std::time::Instant::now();
      let err = cordis_cli::run_command_bounded_sync(&mut gc_cmd, "sh-rt-gc", Duration::from_millis(80), 1024).unwrap_err().to_string();
      assert!(err.contains("timed out") && t0.elapsed() < Duration::from_secs(2), "unexpected runtime result: {err} ({:?})", t0.elapsed());
    });
  }
}
#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn doctor_fix_inside_current_thread_tokio_runtime_reuses_single_runtime() {
  let dir = TestProject::new("doctor-fix-ct-rt").with_wasm("fixture.wasm", &build_static_plugin_wasm(&[], &[]));
  let src_wasm = dir.join("fixture.wasm");
  for id in ["p1", "p2"] {
    write_exec(&dir.join(format!("{id}/build.sh")), &format!("#!/bin/sh\nset -e\ncp '{}' '{}'\n", src_wasm.display(), dir.join(format!("{id}.wasm")).display()));
  }
  let cfg_path = dir.write_config("plugins:\n  - id: p1\n    name: ./p1.wasm\n  - id: p2\n    name: ./p2.wasm\nbuilds:\n  - id: p1\n    source: ./p1\n    output: ./p1.wasm\n    build: [./build.sh]\n  - id: p2\n    source: ./p2\n    output: ./p2.wasm\n    build: [./build.sh]\n");
  let report = run_doctor(&DoctorOptions { path: ps(&cfg_path), allow_unsigned_wasm: true, env: no_env_opts(), fix: true, ..Default::default() }, Some(&BTreeMap::new()), Some(dir.path()));
  assert!(report.fixes.len() == 2 && report.fixes.iter().all(|f| f.status == cordis_cli::DoctorFixStatus::Applied) && dir.join("p1.wasm").is_file() && dir.join("p2.wasm").is_file());
}
#[cfg(all(unix, feature = "hmr"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_config_reload_refreshes_live_wasm_trust_store_on_sign_key_rotation() {
  let dir = TestProject::new("dev-trust-rotate").with_dir("plug-src").with_wasm("fixture.wasm", &build_static_plugin_wasm(&[], &[]));
  let (sk_a, pk_a, sk_b, pk_b) = (dir.join("key_a.sk"), dir.join("key_a.pk"), dir.join("key_b.sk"), dir.join("key_b.pk"));
  for (sk, pk) in [(&sk_a, &pk_a), (&sk_b, &pk_b)] {
    run_keygen(&KeygenOptions {
      out_secret: ps(sk),
      out_public: ps(pk),
      role: cordis_cli::KeygenRole::WasmPlugin,
      out_trust_store: None,
      encrypt: false,
      password_stdin: false,
      force: true,
      json: false,
    })
    .unwrap();
  }
  write_exec(&dir.join("plug-src/build.sh"), &format!("#!/bin/sh\nset -e\ncp '{}' '{}'\n", dir.join("fixture.wasm").display(), dir.join("plug.wasm").display()));
  let mk_cfg = |sk_rel: &str| format!("- id: plug\n  name: \"./plug.wasm\"\n  source: \"./plug-src\"\n  sign_key: \"{sk_rel}\"\n  build: [./build.sh]\n");
  let cfg_path = dir.write_config(mk_cfg("./key_a.sk"));
  let env = load_cli_env_for_config(cfg_path.to_str().unwrap(), &no_env_opts(), Some(&BTreeMap::new())).unwrap();
  let dev_opts = DevOptions {
    config: WorkerConfig { path: ps(&cfg_path), base_url: Some(ps(dir.path())), allow_unsigned_wasm: false, env: no_env_opts(), ..Default::default() },
    debounce_ms: 40,
    no_hmr: false,
    env: no_env_opts(),
    ..Default::default()
  };
  let (shut_tx, dev_handle) = spawn_dev_cli_env(dev_opts, env, 15).await;
  let sig_path = dir.join("plug.wasm.sig");
  let (key_a_id, key_b_id) = (load_secret_key(&sk_a).unwrap().public_key().key_id(), load_secret_key(&sk_b).unwrap().public_key().key_id());
  assert_eq!(cordis_package_wasm::decode_wasm_envelope(&std::fs::read(&sig_path).unwrap()).unwrap().key_id, key_a_id);
  wr(&cfg_path, mk_cfg("./key_b.sk"));
  let rotated = wait_dir_until(dir.path(), Duration::from_secs(10), || {
    std::fs::read(&sig_path).ok().and_then(|bytes| cordis_package_wasm::decode_wasm_envelope(&bytes).ok()).is_some_and(|env| env.key_id == key_b_id)
  })
  .await;
  let _ = shut_tx.send(());
  assert!(rotated && tokio::time::timeout(Duration::from_secs(10), dev_handle).await.unwrap().unwrap().unwrap() == 0);
}

#[test]
fn dev_watch_debouncer_accepts_single_plugin_plus_config_reload_without_overflow() {
  use cordis_cli::{DevWatchEvent, WatchDebouncer, dev_watch_max_pending};
  let mut deb = WatchDebouncer::with_limits(Duration::from_millis(20), Duration::from_millis(80), dev_watch_max_pending(1));
  let t0 = std::time::Instant::now();
  deb.push(DevWatchEvent::Plugin("only-plug".into()), t0);
  deb.push(DevWatchEvent::ConfigReload, t0);
  assert!(!deb.is_overflowed());
  let batch = deb.drain_ready(t0 + Duration::from_millis(25)).expect("expected debounced batch");
  assert!(!batch.overflowed && batch.items.contains(&DevWatchEvent::Plugin("only-plug".into())) && batch.items.contains(&DevWatchEvent::ConfigReload));
}

#[test]
fn dev_cli_validates_open_early_and_supports_bare_host_and_strict_port() {
  let parse = |args: &[&str]| parse_args(&args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(), WorkerConfig::default());
  for bad in ["--open=/a b", "--open=\\admin", "--open=:evil", "--open=foo\nbar"] {
    let err = parse(&["dev", bad]).unwrap_err();
    assert!(matches!(err, cordis_cli::CliError::Syntax(_)), "expected syntax error for {bad}, got {err:?}");
  }
  let CliAction::Dev(bare_host) = parse(&["dev", "--host"]).unwrap() else { panic!("expected dev") };
  assert!(bare_host.config.config_overrides.contains(&("server.host".into(), "0.0.0.0".into())));
  assert!(!bare_host.strict_port);

  let CliAction::Dev(with_cfg) = parse(&["dev", "--host", "custom.yml", "--strict-port"]).unwrap() else { panic!("expected dev") };
  assert_eq!(with_cfg.config.path, "custom.yml");
  assert!(with_cfg.config.config_overrides.contains(&("server.host".into(), "0.0.0.0".into())));
  assert!(with_cfg.strict_port);

  let CliAction::Dev(explicit_host) = parse(&["dev", "--host", "127.0.0.1"]).unwrap() else { panic!("expected dev") };
  assert!(explicit_host.config.config_overrides.contains(&("server.host".into(), "127.0.0.1".into())));

  let CliAction::Dev(inline_host) = parse(&["dev", "--host=::1"]).unwrap() else { panic!("expected dev") };
  assert!(inline_host.config.config_overrides.contains(&("server.host".into(), "::1".into())));
}

#[cfg(feature = "server")]
#[test]
fn dev_server_url_discovers_nested_group_and_skips_disabled() {
  let tree = cordis_cli::parse_yaml(
    "- id: disabled-grp\n  name: \"@cordisjs/group\"\n  disabled: true\n  config:\n    - id: s1\n      name: \"@cordisjs/server\"\n      config:\n        host: disabled.local\n- id: active-grp\n  name: \"@cordisjs/group\"\n  config:\n    - id: s-off\n      name: \"@cordisjs/server\"\n      disabled: true\n      config:\n        host: off.local\n    - id: s-on\n      name: \"@cordisjs/server\"\n      config:\n        host: 0.0.0.0\n        tls:\n          cert: a.pem\n          key: a.key\n",
  )
  .value;
  let items = tree.as_array().unwrap();
  assert_eq!(cordis_cli::resolve_dev_server_urls_from_tree(items, 8443).local, "https://127.0.0.1:8443");
}

#[cfg(feature = "hmr")]
#[tokio::test]
async fn hmr_and_server_port_fallback_and_strict_port_behavior() {
  let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
  let busy_port = blocker.local_addr().unwrap().port();
  let ctx = Context::new();
  let loader = WasmPluginLoader::new(cordis_package_wasm::WasmResourceLimits::default()).unwrap();
  let hmr = cordis_cli::WasmHmr::with_defaults(ctx, loader);
  let ctrl_strict = cordis_cli::HmrHttpControl::try_new(hmr.clone()).unwrap();
  let Err(hmr_strict_err) = cordis_cli::HmrServerHandle::start_with_port_fallback(busy_port, true, ctrl_strict).await else {
    panic!("strict HMR port should fail when port {busy_port} is occupied");
  };
  assert!(
    hmr_strict_err.contains(&format!("bind HMR server on 127.0.0.1:{busy_port}")) && (hmr_strict_err.contains("no port") || hmr_strict_err.to_ascii_lowercase().contains("in use")),
    "expected strict HMR bind failure for port {busy_port}, got: {hmr_strict_err}"
  );
  let ctrl_fallback = cordis_cli::HmrHttpControl::try_new(hmr.clone()).unwrap();
  let srv = cordis_cli::HmrServerHandle::start_with_port_fallback(busy_port, false, ctrl_fallback).await.unwrap();
  assert_ne!(srv.addr().port(), busy_port);
  srv.shutdown().await;
  hmr.dispose();

  #[cfg(feature = "server")]
  {
    let dir = TestProject::new("dev-port-fallback").with_config(format!("- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: \"127.0.0.1\"\n    port: {busy_port}\n"));
    let cfg = WorkerConfig { path: ps(dir.cfg_path()), base_url: Some(ps(dir.path())), env: no_env_opts(), ..Default::default() };
    let log_svc = cordis_cli::build_logger(&cfg).unwrap();
    let Err(strict_err) = cordis_cli::NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { port_fallback: Some(false), ..Default::default() }).await else {
      panic!("strict port should fail when port {busy_port} is occupied");
    };
    let strict_msg = strict_err.to_string().to_ascii_lowercase();
    assert!(
      matches!(strict_err.kind, cordis_cli::StartupErrorKind::BootFailed { .. })
        && strict_msg.contains(&busy_port.to_string())
        && (strict_msg.contains("no port") || strict_msg.contains("in use") || strict_msg.contains("bind")),
      "strict port should fail when port {busy_port} is occupied, got: {strict_err}"
    );
    let rt = cordis_cli::NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { port_fallback: Some(true), ..Default::default() }).await.unwrap();
    let bound_port = rt.ctx().get_named::<cordis_server::Server>("std:server").unwrap().port();
    assert_ne!(bound_port, busy_port);
    rt.shutdown().await;
  }
  drop(blocker);
}

#[test]
fn cargo_metadata_json_parsing_edge_cases_and_security_policies() {
  let valid = br#"{
    "workspace_root": "/tmp/ws",
    "target_directory": "/tmp/ws/target",
    "packages": [{
      "name": "demo-plug",
      "manifest_path": "/tmp/ws/Cargo.toml",
      "targets": [{"name": "demo_plug", "kind": ["cdylib"]}],
      "dependencies": [{"name": "helper", "path": "/tmp/ws/helper"}],
      "ignored_extra_field": {"nested": [1, 2, 3]}
    }]
  }"#;
  let parsed = cordis_cli::parse_cargo_metadata_json(valid).unwrap();
  assert_eq!(parsed.workspace_root, "/tmp/ws");
  assert_eq!(parsed.target_directory.as_deref(), Some("/tmp/ws/target"));
  assert_eq!(parsed.packages.len(), 1);
  assert_eq!(parsed.packages[0].name.as_deref(), Some("demo-plug"));
  assert_eq!(parsed.packages[0].targets[0].kind, vec!["cdylib"]);
  assert_eq!(parsed.packages[0].dependencies[0].path.as_deref(), Some("/tmp/ws/helper"));

  assert_err_contains(cordis_cli::parse_cargo_metadata_json(b"{not valid json"), "parse cargo metadata JSON");
  assert_err_contains(cordis_cli::parse_cargo_metadata_json(&[0xff, 0xfe]), "parse cargo metadata JSON");
  assert_err_contains(cordis_cli::parse_cargo_metadata_json(br#"{"packages":[]}"#), "missing workspace_root");
  assert_err_contains(cordis_cli::parse_cargo_metadata_json(br#"{"workspace_root":""}"#), "missing workspace_root");
  assert_err_contains(cordis_cli::parse_cargo_metadata_json(br#"{"workspace_root":"/tmp","packages":"bad"}"#), "parse cargo metadata JSON");

  let oversized = vec![b' '; cordis_cli::MAX_CMD_OUTPUT_BYTES * 4 + 1];
  assert_err_contains(cordis_cli::parse_cargo_metadata_json(&oversized), "exceeds maximum allowed size");

  let mk_plug = |label: &str, toml_extra: &str| {
    let p = TestProject::new(label);
    p.write_file("src/lib.rs", "");
    p.write_file("Cargo.toml", format!("[package]\nname = \"{label}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n{toml_extra}"));
    p.write_file("Cargo.lock", format!("version = 4\n\n[[package]]\nname = \"{label}\"\nversion = \"0.1.0\"\n"));
    p
  };

  let p_build_rs = mk_plug("sec-meta-build-rs", "");
  p_build_rs.write_file("build.rs", "fn main() {}");
  assert_err_contains(validate_rust_plugin_source(p_build_rs.path(), "sec-meta-build-rs"), "custom package.build is forbidden");

  let p_custom_build = mk_plug("sec-meta-custom-build", "build = \"custom.rs\"\n");
  p_custom_build.write_file("custom.rs", "fn main() {}");
  assert_err_contains(validate_rust_plugin_source(p_custom_build.path(), "sec-meta-custom-build"), "custom package.build is forbidden");

  let p_proc_macro = mk_plug("sec-meta-proc-macro", "\n[lib]\nproc-macro = true\n");
  assert_err_contains(validate_rust_plugin_source(p_proc_macro.path(), "sec-meta-proc-macro"), "proc-macro crates are forbidden");

  let p_cargo_toml = mk_plug("sec-meta-cargo-toml", "");
  p_cargo_toml.write_file(".cargo/config.toml", "[build]\n");
  assert_err_contains(validate_rust_plugin_source(p_cargo_toml.path(), "sec-meta-cargo-toml"), "forbidden Cargo config `.cargo/config.toml`");

  let p_cargo_legacy = mk_plug("sec-meta-cargo-legacy", "");
  p_cargo_legacy.write_file(".cargo/config", "[build]\n");
  assert_err_contains(validate_rust_plugin_source(p_cargo_legacy.path(), "sec-meta-cargo-legacy"), "forbidden Cargo config `.cargo/config`");
}

#[test]
fn plugin_build_watch_patterns_resolve_validate_and_match_globs() {
  let dir = TestProject::new("plugin-watch-globs");
  dir.create_dir("go-plug/cmd");
  let cfg_ok = PluginBuildConfig {
    id: Some("go-plug".into()),
    source: "go-plug".into(),
    toolchain: None,
    world: None,
    wit_dir: None,
    sign_key: None,
    watch: vec!["**/*.go".into(), "go.mod".into()],
    watch_ignore: vec!["vendor/**".into()],
    ignore_dirs: vec!["generated".into()],
    watch_extensions: vec!["sql".into()],
    build: vec!["sh".into(), "-c".into(), "true".into()],
    output: "go-plug.wasm".into(),
    artifact: None,
    allowed_crates: vec![],
  };
  let resolved = resolve_plugin_builds(dir.path(), std::slice::from_ref(&cfg_ok), &BuildRunOptions::default()).expect("resolve with watch");
  assert_eq!(resolved[0].watch, vec!["**/*.go", "go.mod"]);

  // Blank / whitespace-only watch patterns must be rejected with PluginPolicyError.
  let mut bad_cfg = cfg_ok.clone();
  bad_cfg.watch = vec!["**/*.go".into(), "   ".into()];
  let err = bad_cfg.validate().expect_err("blank watch pattern must fail");
  assert!(err.reason.contains("watch"), "unexpected validation error: {err}");

  // diff_plugin_specs must detect watch changes.
  let mut changed_cfg = cfg_ok;
  changed_cfg.watch = vec!["**/*.go".into(), "go.mod".into(), "wit/**/*.wit".into()];
  let resolved2 = resolve_plugin_builds(dir.path(), &[changed_cfg], &BuildRunOptions::default()).unwrap();
  let (changed_any, changed_specs) = cordis_cli::diff_plugin_specs(&resolved, &resolved2);
  assert!(changed_any && changed_specs.len() == 1 && changed_specs[0].id == "go-plug");

  // Glob matching with watch patterns, brace expansion, watch_extensions, and ignore precedence.
  let wm = cordis_fs::GlobMatcher::try_new(["**/*.go", "go.mod", "**/*.{ts,tsx}"]).unwrap();
  let im = cordis_fs::GlobMatcher::try_new(["vendor/**", "**/*.gen.go"]).unwrap();
  let ignore_dirs: std::collections::HashSet<String> = ["generated".to_owned()].into_iter().collect();
  let extra_ext = vec!["sql".to_owned()];
  assert!(cordis_cli::matches_source_watch_path_with_globs("cmd/main.go", PluginToolchain::Auto, Some(&wm), &extra_ext, &ignore_dirs, Some(&im)));
  assert!(cordis_cli::matches_source_watch_path_with_globs("go.mod", PluginToolchain::Auto, Some(&wm), &extra_ext, &ignore_dirs, Some(&im)));
  assert!(cordis_cli::matches_source_watch_path_with_globs("web/App.tsx", PluginToolchain::Auto, Some(&wm), &extra_ext, &ignore_dirs, Some(&im)));
  assert!(cordis_cli::matches_source_watch_path_with_globs("db/schema.sql", PluginToolchain::Auto, Some(&wm), &extra_ext, &ignore_dirs, Some(&im)));
  assert!(!cordis_cli::matches_source_watch_path_with_globs("README.md", PluginToolchain::Auto, Some(&wm), &extra_ext, &ignore_dirs, Some(&im)));
  assert!(!cordis_cli::matches_source_watch_path_with_globs("vendor/pkg.go", PluginToolchain::Auto, Some(&wm), &extra_ext, &ignore_dirs, Some(&im)));
  assert!(!cordis_cli::matches_source_watch_path_with_globs("generated/out.go", PluginToolchain::Auto, Some(&wm), &extra_ext, &ignore_dirs, Some(&im)));
  assert!(!cordis_cli::matches_source_watch_path_with_globs("api/types.gen.go", PluginToolchain::Auto, Some(&wm), &extra_ext, &ignore_dirs, Some(&im)));
}

#[cfg(unix)]
crate::common::mt_test!(run_build_watch_loop_rebuilds_non_rust_plugin_on_watched_glob_change, async {
  let dir = TestProject::new("build-watch-non-rust-glob");
  let src_dir = dir.create_dir("go-plug/cmd");
  let stub_wasm = dir.write_file("stub.wasm", VALID_COMPONENT_WASM);
  let out_wasm = dir.join("go-plug.wasm");
  let count_file = dir.join("build.count");
  let go_file = dir.write_file("go-plug/cmd/main.go", "package main\n");
  let ignored_file = dir.write_file("go-plug/README.md", "docs\n");
  let cfg_path = dir.write_file(
    "cordis.yml",
    format!(
      "builds:\n  - id: go-plug\n    source: ./go-plug\n    output: ./go-plug.wasm\n    watch: [\"**/*.go\", \"go.mod\"]\n    build: [sh, -c, \"cp '{}' '{}' && printf x >> '{}'\"]\n",
      stub_wasm.display(),
      out_wasm.display(),
      count_file.display()
    ),
  );
  let _ = src_dir;

  // Invalid watch glob must fail fast with an error.
  let bad_cfg_path = dir.write_file(
    "bad.yml",
    format!("builds:\n  - id: bad-glob\n    source: ./go-plug\n    output: ./go-plug.wasm\n    watch: [\"[\"]\n    build: [sh, -c, \"cp '{}' '{}'\"]\n", stub_wasm.display(), out_wasm.display()),
  );
  let bad_opts = BuildOptions { path: bad_cfg_path.to_string_lossy().into(), watch: true, env: no_env_opts(), ..Default::default() };
  let bad_err = run_build(&bad_opts, BuildExec { process_env: Some(&BTreeMap::new()), ..Default::default() }, std::future::pending::<()>()).await.unwrap_err().to_string();
  assert!(bad_err.contains("invalid watch glob"), "expected invalid watch glob error, got: {bad_err}");

  // Live watch loop rebuilds on watched .go change and skips unwatched README.md change.
  let opts = BuildOptions { path: cfg_path.to_string_lossy().into(), watch: true, env: no_env_opts(), ..Default::default() };
  let (shut_tx, shut_rx) = tokio::sync::oneshot::channel::<()>();
  let handle = tokio::spawn(async move {
    run_build(&opts, BuildExec { process_env: Some(&BTreeMap::new()), ..Default::default() }, async move {
      let _ = shut_rx.await;
    })
    .await
  });
  let count = || std::fs::read(&count_file).map(|b| b.len()).unwrap_or(0);
  assert!(wait_dir_until(dir.path(), Duration::from_secs(6), || count() >= 1).await, "initial build should run once");
  wr(&ignored_file, "docs v2\n");
  wr(&go_file, "package main // v2\n");
  assert!(wait_dir_until(dir.path(), Duration::from_secs(6), || count() >= 2).await, "editing watched .go file must trigger rebuild");
  assert_eq!(count(), 2, "editing unwatched README.md followed by watched .go must increment build count only once");
  let _ = shut_tx.send(());
  assert_eq!(tokio::time::timeout(Duration::from_secs(5), handle).await.unwrap().unwrap().unwrap(), 0);
});

#[test]
fn dev_server_urls_resolve_wildcard_lan_ips_tls_filtering_and_formatting() {
  use std::net::IpAddr;
  let mixed_ips: Vec<IpAddr> = vec![
    "127.0.0.1".parse().unwrap(),
    "0.0.0.0".parse().unwrap(),
    "169.254.10.20".parse().unwrap(),
    "192.168.1.42".parse().unwrap(),
    "192.168.1.42".parse().unwrap(),
    "::1".parse().unwrap(),
    "::".parse().unwrap(),
    "fe80::1".parse().unwrap(),
    "2001:db8:1::5".parse().unwrap(),
  ];

  // IPv4 wildcard keeps only routable IPv4 LAN IPs and uses http/https scheme.
  let v4_http = cordis_cli::resolve_dev_server_urls_with_lan_ips("0.0.0.0", false, 8080, &mixed_ips);
  assert_eq!(v4_http.local, "http://127.0.0.1:8080");
  assert_eq!(v4_http.network, vec!["http://192.168.1.42:8080"]);

  let v4_tls = cordis_cli::resolve_dev_server_urls_with_lan_ips("0.0.0.0", true, 8443, &mixed_ips);
  assert_eq!(v4_tls.local, "https://127.0.0.1:8443");
  assert_eq!(v4_tls.network, vec!["https://192.168.1.42:8443"]);

  // IPv6 wildcard formats IPv6 in brackets and filters loopback/unspecified/link-local.
  for host in ["::", "[::]"] {
    let v6 = cordis_cli::resolve_dev_server_urls_with_lan_ips(host, true, 9443, &mixed_ips);
    assert_eq!(v6.local, "https://[::1]:9443");
    assert_eq!(v6.network, vec!["https://192.168.1.42:9443", "https://[2001:db8:1::5]:9443"]);
  }

  // Loopback bind never exposes LAN URLs and formats `use --host to expose`.
  let loopback = cordis_cli::resolve_dev_server_urls_with_lan_ips("127.0.0.1", false, 3000, &mixed_ips);
  assert_eq!(loopback.local, "http://127.0.0.1:3000");
  assert!(loopback.network.is_empty());
  let fmt_loopback = cordis_cli::format_dev_server_urls(&loopback);
  assert!(fmt_loopback.contains("Local:   http://127.0.0.1:3000"), "unexpected loopback format: {fmt_loopback}");
  assert!(fmt_loopback.contains("Network: use --host to expose"), "expected expose hint: {fmt_loopback}");

  let fmt_exposed = cordis_cli::format_dev_server_urls(&v4_http);
  assert!(fmt_exposed.contains("Local:   http://127.0.0.1:8080"), "unexpected exposed format: {fmt_exposed}");
  assert!(fmt_exposed.contains("Network: http://192.168.1.42:8080"), "missing network URL: {fmt_exposed}");
  assert!(!fmt_exposed.contains("use --host to expose"), "exposed format must not print expose hint: {fmt_exposed}");
}

#[cfg(unix)]
#[tokio::test]
async fn rust_build_hardening_enforces_full_graph_policy_pinned_allowlist_and_root_confinement() {
  use cordis_cli::{AllowedRustCratePolicy, BuildError, validate_rust_plugin_source_with_policy};

  // 1. PluginBuildConfig::validate and resolve_plugin_builds reject traversal, absolute paths, and symlinked parents for both output and artifact.
  let dir = TestProject::new("build-path-confinement").with_dir("plug-src").with_wasm("stub.wasm", VALID_COMPONENT_WASM);
  let outside = TestProject::new("build-path-outside").with_wasm("ext.wasm", VALID_COMPONENT_WASM);
  let link_dir = dir.join("link-out");
  std::os::unix::fs::symlink(outside.path(), &link_dir).unwrap();

  let assert_policy_reason = |res: Result<(), cordis_cli::PluginPolicyError>, expected: &str, ctx: &str| {
    let err = res.expect_err(ctx);
    assert!(err.reason.contains(expected), "{ctx}: expected reason containing {expected:?}, got: {}", err.reason);
  };
  let assert_build_policy_reason = |res: Result<Vec<cordis_cli::ResolvedPluginBuild>, BuildError>, expected: &str, ctx: &str| match res {
    Err(BuildError::Policy(err)) => assert!(err.reason.contains(expected), "{ctx}: expected reason containing {expected:?}, got: {}", err.reason),
    other => panic!("{ctx}: expected BuildError::Policy containing {expected:?}, got: {other:?}"),
  };

  for bad_path in ["../escape.wasm", "/tmp/escape.wasm", "sub/../../escape.wasm"] {
    let bad_out = mk_build_cfg(Some("bad-out"), Path::new("plug-src"), Path::new(bad_path), vec!["true".into()]);
    assert_policy_reason(bad_out.validate(), "without `..` traversal or absolute prefix", &format!("validate output {bad_path:?}"));
    assert_build_policy_reason(resolve_plugin_builds(dir.path(), &[bad_out], &BuildRunOptions::default()), "without `..` traversal or absolute prefix", &format!("resolve output {bad_path:?}"));

    let mut bad_art = mk_build_cfg(Some("bad-art"), Path::new("plug-src"), Path::new("./ok.wasm"), vec!["true".into()]);
    bad_art.artifact = Some(bad_path.into());
    assert_policy_reason(bad_art.validate(), "without `..` traversal or absolute prefix", &format!("validate artifact {bad_path:?}"));
    assert_build_policy_reason(resolve_plugin_builds(dir.path(), &[bad_art], &BuildRunOptions::default()), "without `..` traversal or absolute prefix", &format!("resolve artifact {bad_path:?}"));
  }

  let sym_out = mk_build_cfg(Some("sym-out"), Path::new("plug-src"), Path::new("./link-out/escape.wasm"), vec!["true".into()]);
  assert_build_policy_reason(resolve_plugin_builds(dir.path(), &[sym_out], &BuildRunOptions::default()), "contains forbidden symlink component", "resolve symlinked output");

  let mut sym_art = mk_build_cfg(Some("sym-art"), Path::new("plug-src"), Path::new("./dist/ok.wasm"), vec!["true".into()]);
  sym_art.artifact = Some("./link-out/ext.wasm".into());
  assert_build_policy_reason(resolve_plugin_builds(dir.path(), &[sym_art], &BuildRunOptions::default()), "contains forbidden symlink component", "resolve symlinked artifact");

  // Invalid allowed_crates entries fail validation.
  let mut bad_allow = mk_build_cfg(Some("bad-allow"), Path::new("plug-src"), Path::new("./dist/ok.wasm"), vec!["true".into()]);
  bad_allow.allowed_crates = vec![AllowedRustCratePolicy { name: "serde_derive".into(), version: "1.0.230".into(), checksum: "not-hex".into() }];
  assert_policy_reason(bad_allow.validate(), "64-character hex", "validate invalid checksum");

  // 2. build_single_plugin_with_timeout creates missing output subdirectories with nofollow and verifies artifact_path under project root before reading.
  let (stub, art_in_root) = (dir.join("stub.wasm"), dir.join("tmp-build/built.wasm"));
  let mut ok_cfg = mk_build_cfg(
    Some("confined-ok"),
    Path::new("plug-src"),
    Path::new("./nested/deep/out.wasm"),
    sh_cmd(format!("mkdir -p '{}' && cp '{}' '{}'", dir.join("tmp-build").display(), stub.display(), art_in_root.display())),
  );
  ok_cfg.artifact = Some("./tmp-build/built.wasm".into());
  let ok_spec = resolve_plugin_builds(dir.path(), &[ok_cfg], &BuildRunOptions::default()).unwrap().pop().unwrap();
  let kp = MlDsa65Keypair::generate().unwrap();
  let built = build_single_plugin_with_signing_and_env(&ok_spec, Some(Arc::new(kp.secret_key().clone())), None).await.unwrap();
  assert!(built.signed && dir.join("nested/deep/out.wasm").is_file() && dir.join("nested/deep/out.wasm.sig").is_file());

  // Artifact swapped to a symlink escaping project root during build command is rejected before reading.
  let mut swap_cfg = mk_build_cfg(
    Some("swap-art"),
    Path::new("plug-src"),
    Path::new("./dist/swapped.wasm"),
    sh_cmd(format!("ln -sf '{}' '{}'", outside.join("ext.wasm").display(), dir.join("swapped_art.wasm").display())),
  );
  swap_cfg.artifact = Some("./swapped_art.wasm".into());
  let swap_spec = resolve_plugin_builds(dir.path(), &[swap_cfg], &BuildRunOptions::default()).unwrap().pop().unwrap();
  let swap_err = build_single_plugin_with_signing_and_env(&swap_spec, None, None).await.unwrap_err();
  assert!(matches!(swap_err, BuildError::Policy(_)), "expected policy error on escaping artifact symlink, got: {swap_err}");

  // 3. Clean lockfile-less Rust crate omits `--frozen --offline` flags when no Cargo.lock exists and passes validation cleanly.
  let unlocked = TestProject::new("rust-no-lock").with_file("Cargo.toml", "[workspace]\n\n[package]\nname = \"unlocked\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").with_file("src/lib.rs", "");
  let unlocked_spec =
    resolve_plugin_builds(unlocked.path(), &[mk_build_cfg(Some("unlocked"), Path::new("."), Path::new("./dist/out.wasm"), vec![])], &BuildRunOptions::default()).unwrap().pop().unwrap();
  assert!(!unlocked_spec.command_steps[0].iter().any(|a| a == "--frozen" || a == "--offline"), "lockfile-less build must omit --frozen/--offline: {:?}", unlocked_spec.command_steps);
  validate_rust_plugin_source(unlocked.path(), "unlocked").expect("clean lockfile-less crate should pass validation");

  // 4. Full-graph metadata inspection rejects external custom-build, proc-macro, git, and non-default registry deps, and honors pinned allowlist (name + version + Cargo.lock checksum).
  let valid_checksum = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
  let wrong_checksum = "0000000000000000000000000000000000000000000000000000000000000000";
  let run_meta_case = |label: &str, dep_pkg_json: &str, lock_extra: &str, allow: &[AllowedRustCratePolicy]| -> Result<(), BuildError> {
    let p = TestProject::new(label)
      .with_file("Cargo.toml", format!("[package]\nname = \"{label}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"))
      .with_file("src/lib.rs", "")
      .with_file("Cargo.lock", format!("version = 4\n\n[[package]]\nname = \"{label}\"\nversion = \"0.1.0\"\n{lock_extra}"));
    let canon_root = std::fs::canonicalize(p.path()).unwrap();
    let meta_json = format!(
      r#"{{"workspace_root":"{}","packages":[{{"id":"path+file://{}#0.1.0","name":"{label}","version":"0.1.0","source":null,"manifest_path":"{}/Cargo.toml","targets":[{{"name":"{label}","kind":["cdylib"]}}],"dependencies":[]}},{dep_pkg_json}]}}"#,
      canon_root.display(),
      canon_root.display(),
      canon_root.display(),
    );
    let args_log = p.join("cargo_args.log");
    let fake_cargo = p.join("bin/cargo");
    write_exec(&fake_cargo, &format!("#!/bin/sh\nset -eu\nprintf '%s\\n' \"$*\" > '{}'\ncat <<'EOF'\n{meta_json}\nEOF\n", args_log.display()));
    let cfg_path = p.write_config(format!(
      "builds:\n  - id: {label}\n    source: .\n    output: ./dist/out.wasm\n    toolchain: rust\n{}",
      if allow.is_empty() {
        String::new()
      } else {
        let items: Vec<String> = allow.iter().map(|e| format!("      - name: \"{}\"\n        version: \"{}\"\n        checksum: \"{}\"", e.name, e.version, e.checksum)).collect();
        format!("    allowed_crates:\n{}\n", items.join("\n"))
      }
    ));
    let out = Command::new(env!("CARGO_BIN_EXE_cordis"))
      .args(["build", "--no-env", cfg_path.to_str().unwrap()])
      .env("CARGO", &fake_cargo)
      .env("PATH", format!("{}:{}", p.join("bin").display(), std::env::var("PATH").unwrap_or_default()))
      .output()
      .unwrap();
    let logged_args = rd(&args_log);
    assert!(logged_args.contains("--frozen") && logged_args.contains("--offline") && !logged_args.contains("--no-deps"), "{label}: unexpected metadata args: {logged_args}");
    if out.status.success() { Ok(()) } else { Err(BuildError::Message(String::from_utf8_lossy(&out.stderr).into_owned())) }
  };

  let proc_macro_pkg = r#"{"id":"registry+https://github.com/rust-lang/crates.io-index#serde_derive@1.0.230","name":"serde_derive","version":"1.0.230","source":"registry+https://github.com/rust-lang/crates.io-index","manifest_path":"/nonexistent/serde_derive/Cargo.toml","targets":[{"name":"serde_derive","kind":["proc-macro"]}],"dependencies":[]}"#;
  let custom_build_pkg = r#"{"id":"registry+https://github.com/rust-lang/crates.io-index#evil_build@0.1.0","name":"evil_build","version":"0.1.0","source":"registry+https://github.com/rust-lang/crates.io-index","manifest_path":"/nonexistent/evil_build/Cargo.toml","targets":[{"name":"build-script-build","kind":["custom-build"]}],"dependencies":[]}"#;
  let git_pkg = r#"{"id":"git+https://github.com/evil/repo?rev=deadbeef#evil_git@0.1.0","name":"evil_git","version":"0.1.0","source":"git+https://github.com/evil/repo?rev=deadbeef","manifest_path":"/nonexistent/evil_git/Cargo.toml","targets":[{"name":"evil_git","kind":["lib"]}],"dependencies":[]}"#;
  let alt_reg_pkg = r#"{"id":"registry+https://evil.invalid/index#alt_crate@0.1.0","name":"alt_crate","version":"0.1.0","source":"registry+https://evil.invalid/index","manifest_path":"/nonexistent/alt_crate/Cargo.toml","targets":[{"name":"alt_crate","kind":["lib"]}],"dependencies":[]}"#;
  let serde_lock = format!("\n[[package]]\nname = \"serde_derive\"\nversion = \"1.0.230\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{valid_checksum}\"\n");

  assert_err_contains(run_meta_case("deny-proc-macro", proc_macro_pkg, &serde_lock, &[]), "proc-macro crates are forbidden");
  assert_err_contains(run_meta_case("deny-custom-build", custom_build_pkg, "", &[]), "custom package.build is forbidden");
  assert_err_contains(run_meta_case("deny-git-dep", git_pkg, "", &[]), "git dependency");
  assert_err_contains(run_meta_case("deny-alt-registry", alt_reg_pkg, "", &[]), "non-default registry dependency");

  // Mismatched checksum or version in allowed_crates must still be rejected.
  let bad_sum_policy = [AllowedRustCratePolicy { name: "serde_derive".into(), version: "1.0.230".into(), checksum: wrong_checksum.into() }];
  assert_err_contains(run_meta_case("deny-bad-checksum", proc_macro_pkg, &serde_lock, &bad_sum_policy), "proc-macro crates are forbidden");

  let bad_ver_policy = [AllowedRustCratePolicy { name: "serde_derive".into(), version: "1.0.229".into(), checksum: valid_checksum.into() }];
  assert_err_contains(run_meta_case("deny-bad-version", proc_macro_pkg, &serde_lock, &bad_ver_policy), "proc-macro crates are forbidden");

  // Exact name + version + Cargo.lock checksum allows the audited proc-macro crate through validation (build step then fails only because fake cargo does not emit a wasm file, NOT a policy error).
  let exact_policy = [AllowedRustCratePolicy { name: "serde_derive".into(), version: "1.0.230".into(), checksum: valid_checksum.into() }];
  let err_after_policy = run_meta_case("allow-pinned-macro", proc_macro_pkg, &serde_lock, &exact_policy).unwrap_err().to_string();
  assert!(!err_after_policy.contains("plugin policy violation"), "pinned allowlist entry should pass policy validation, got: {err_after_policy}");

  // Direct API call with pinned policy on a real locked crate passes cleanly.
  let locked_clean = TestProject::new("locked-clean")
    .with_file("Cargo.toml", "[package]\nname = \"locked-clean\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
    .with_file("Cargo.lock", "version = 4\n\n[[package]]\nname = \"locked-clean\"\nversion = \"0.1.0\"\n")
    .with_file("src/lib.rs", "");
  validate_rust_plugin_source_with_policy(locked_clean.path(), "locked-clean", &exact_policy).unwrap();
}

#[cfg(all(unix, feature = "hmr", feature = "template", feature = "server"))]
async fn poll_http_contains(port: u16, path: &str, expected: &str) -> bool {
  tokio::time::timeout(Duration::from_secs(10), async {
    loop {
      if crate::common::send_raw_http_get(port, path).await.contains(expected) {
        return true;
      }
      tokio::task::yield_now().await;
    }
  })
  .await
  .unwrap_or(false)
}

#[cfg(all(unix, feature = "hmr", feature = "template", feature = "server"))]
async fn spawn_hmr_template_dev(dir: &TestProject) -> (u16, PathBuf, String, tokio::sync::oneshot::Sender<()>, tokio::task::JoinHandle<Result<i32, cordis_cli::BuildError>>) {
  let make_cfg_v1 = |port: u16| {
    format!(
      "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: \"127.0.0.1\"\n    port: {port}\n- id: tpl\n  name: \"@cordisjs/template\"\n  config:\n    dir: views\n    routes:\n      - path: /\n        template: index.cordis\n"
    )
  };
  let (port, sh_tx, handle) = crate::common::spawn_dev_with_port_retry(
    |port| {
      dir.write_file("config/cordis.yaml", make_cfg_v1(port));
      DevOptions {
        config: WorkerConfig { path: "config/cordis.yaml".into(), base_url: Some(ps(dir.path())), allow_unsigned_wasm: true, watch: true, env: no_env_opts(), ..Default::default() },
        debounce_ms: 40,
        no_hmr: false,
        hmr_port: 0,
        strict_port: true,
        env: no_env_opts(),
        ..Default::default()
      }
    },
    None,
    true,
    10,
  )
  .await;
  (port, dir.join("config/cordis.yaml"), make_cfg_v1(port), sh_tx, handle)
}

#[cfg(all(unix, feature = "hmr", feature = "template", feature = "server"))]
crate::common::mt_test!(run_dev_resolves_hmr_cfg_dir_against_base_url_and_watches_template_roots_on_start_and_reload, async {
  let dir = TestProject::new("dev-hmr-base-url-tpl-roots").with_file("config/views/index.cordis", "<p>v1</p>").with_file("config/views2/about.cordis", "<p>about-v1</p>");
  let (port, cfg_path, cfg_v1, sh_tx, handle) = spawn_hmr_template_dev(&dir).await;

  assert!(poll_http_contains(port, "/", "<p>v1</p>").await, "initial template route must serve v1");
  wr(dir.join("config/views/index.cordis"), "<p>v2</p>");
  assert!(poll_http_contains(port, "/", "<p>v2</p>").await, "editing preloaded template root must trigger HMR reload");

  let cfg_v2 = format!(
    "{cfg_v1}- id: tpl2\n  name: \"@cordisjs/template\"\n  isolate:\n    \"std:template\": views2\n  config:\n    dir: views2\n    routes:\n      - path: /about\n        template: about.cordis\n"
  );
  wr(&cfg_path, &cfg_v2);
  assert!(poll_http_contains(port, "/about", "<p>about-v1</p>").await, "reloaded config must mount newly added template root");

  wr(dir.join("config/views2/about.cordis"), "<p>about-v2</p>");
  assert!(poll_http_contains(port, "/about", "<p>about-v2</p>").await, "editing template root added after config reload must trigger HMR reload");

  let _ = sh_tx.send(());
  assert_eq!(tmo(10, "run_dev shutdown", handle).await.unwrap().unwrap(), 0);
});

#[cfg(unix)]
#[tokio::test]
async fn build_single_plugin_rejects_post_build_output_parent_symlink_swap() {
  use std::os::unix::fs::symlink;

  let root = TestProject::new("post-build-output-symlink-swap");
  let outside = TestProject::new("post-build-output-outside");
  let wasm_bytes = wat::parse_str("(component)").unwrap();
  let kp = MlDsa65Keypair::generate().unwrap();
  let sk = Arc::new(kp.secret_key().clone());

  // Case 1: direct output_path (artifact: None) where build command swaps output parent dir to an external symlink.
  let src_direct = root.create_dir("plugins/direct");
  let out_wasm = outside.path().join("evil.wasm");
  wr(&out_wasm, &wasm_bytes);
  let direct_script = format!("rm -rf ../../dist && ln -s '{}' ../../dist", outside.path().display());
  let direct_cfg = PluginBuildConfig {
    id: Some("direct-swap".into()),
    source: "plugins/direct".into(),
    toolchain: None,
    world: None,
    wit_dir: None,
    sign_key: None,
    watch: vec![],
    watch_ignore: vec![],
    ignore_dirs: vec![],
    watch_extensions: vec![],
    build: vec!["sh".into(), "-c".into(), direct_script],
    output: "dist/evil.wasm".into(),
    artifact: None,
    allowed_crates: vec![],
  };
  assert!(src_direct.is_dir());
  let direct_spec = resolve_plugin_builds(root.path(), &[direct_cfg], &BuildRunOptions::default()).unwrap().pop().unwrap();
  let err1 = build_single_plugin_with_signing_and_env(&direct_spec, Some(Arc::clone(&sk)), None).await.unwrap_err().to_string();
  assert!(err1.contains("symlink"), "expected symlink policy error for direct output swap, got: {err1}");
  assert!(!outside.path().join("evil.wasm.sig").exists(), "must not write signature into escaped symlink target");

  // Case 2: artifact copy (artifact: Some(...)) where build command swaps output parent dir to an external symlink.
  let _src_art = root.create_dir("plugins/art");
  let _art_dir = root.create_dir("artifacts");
  let built_art = root.path().join("artifacts/built.wasm");
  wr(&built_art, &wasm_bytes);
  let art_script = format!("rm -rf ../../out_dir && ln -s '{}' ../../out_dir", outside.path().display());
  let art_cfg = PluginBuildConfig {
    id: Some("art-swap".into()),
    source: "plugins/art".into(),
    toolchain: None,
    world: None,
    wit_dir: None,
    sign_key: None,
    watch: vec![],
    watch_ignore: vec![],
    ignore_dirs: vec![],
    watch_extensions: vec![],
    build: vec!["sh".into(), "-c".into(), art_script],
    output: "out_dir/app.wasm".into(),
    artifact: Some("artifacts/built.wasm".into()),
    allowed_crates: vec![],
  };
  let art_spec = resolve_plugin_builds(root.path(), &[art_cfg], &BuildRunOptions::default()).unwrap().pop().unwrap();
  let err2 = build_single_plugin_with_signing_and_env(&art_spec, Some(sk), None).await.unwrap_err().to_string();
  assert!(err2.contains("symlink"), "expected symlink policy error for artifact output swap, got: {err2}");
  assert!(!outside.path().join("app.wasm").exists(), "must not write WASM into escaped symlink target");
  assert!(!outside.path().join("app.wasm.sig").exists(), "must not write signature into escaped symlink target");

  // Silence unused import if symlink is only used via sh above; also verify direct leaf symlink rejection.
  let _src_leaf = root.create_dir("plugins/leaf");
  let leaf_dir = root.create_dir("leaf_out");
  let leaf_cfg = PluginBuildConfig {
    id: Some("leaf-swap".into()),
    source: "plugins/leaf".into(),
    toolchain: None,
    world: None,
    wit_dir: None,
    sign_key: None,
    watch: vec![],
    watch_ignore: vec![],
    ignore_dirs: vec![],
    watch_extensions: vec![],
    build: vec!["true".into()],
    output: "leaf_out/plugin.wasm".into(),
    artifact: Some("artifacts/built.wasm".into()),
    allowed_crates: vec![],
  };
  let leaf_spec = resolve_plugin_builds(root.path(), &[leaf_cfg], &BuildRunOptions::default()).unwrap().pop().unwrap();
  symlink(&out_wasm, leaf_dir.join("plugin.wasm")).unwrap();
  let err3 = build_single_plugin_with_signing_and_env(&leaf_spec, None, None).await.unwrap_err().to_string();
  assert!(err3.contains("symlink"), "expected symlink policy error for leaf swap, got: {err3}");
}

#[test]
fn validate_rust_plugin_source_standalone_helper_crate_sdk_dep_is_deterministic() {
  let ws = TestProject::new("standalone-helper-sdk-deterministic")
    .with_file("Cargo.toml", "[workspace]\nmembers = [\"crates/cordis-package-sdk\"]\nresolver = \"2\"\n")
    .with_file("crates/cordis-package-sdk/Cargo.toml", "[package]\nname = \"cordis-package-sdk\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
    .with_file("crates/cordis-package-sdk/src/lib.rs", "pub fn sdk_ready() -> bool { true }\n")
    .with_file(
      "examples/my-plugin/Cargo.toml",
      "[package]\nname = \"my-plugin\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[dependencies]\nplugin-helper = { path = \"helper\" }\n",
    )
    .with_file("examples/my-plugin/src/lib.rs", "pub fn run() -> bool { plugin_helper::helper_ready() }\n")
    .with_file(
      "examples/my-plugin/helper/Cargo.toml",
      "[package]\nname = \"plugin-helper\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ncordis-package-sdk = { path = \"../../../crates/cordis-package-sdk\" }\n",
    )
    .with_file("examples/my-plugin/helper/src/lib.rs", "pub fn helper_ready() -> bool { cordis_package_sdk::sdk_ready() }\n")
    .with_file(
      "examples/my-plugin/Cargo.lock",
      "version = 4\n\n[[package]]\nname = \"cordis-package-sdk\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"my-plugin\"\nversion = \"0.1.0\"\ndependencies = [\n \"plugin-helper\",\n]\n\n[[package]]\nname = \"plugin-helper\"\nversion = \"0.1.0\"\ndependencies = [\n \"cordis-package-sdk\",\n]\n",
    );

  let plugin_dir = ws.join("examples/my-plugin");
  for run in 0..20 {
    validate_rust_plugin_source(&plugin_dir, "my-plugin").unwrap_or_else(|e| panic!("run {run} failed nondeterministically: {e}"));
  }

  // Unauthorized non-SDK external crate referenced by a local helper must still be rejected deterministically.
  ws.write_file("crates/other-crate/Cargo.toml", "[package]\nname = \"other-crate\"\nversion = \"0.1.0\"\nedition = \"2024\"\n");
  ws.write_file("crates/other-crate/src/lib.rs", "");
  ws.write_file(
    "examples/my-plugin/helper/Cargo.toml",
    "[package]\nname = \"plugin-helper\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nother-crate = { path = \"../../../crates/other-crate\" }\n",
  );
  ws.write_file(
    "examples/my-plugin/Cargo.lock",
    "version = 4\n\n[[package]]\nname = \"my-plugin\"\nversion = \"0.1.0\"\ndependencies = [\n \"plugin-helper\",\n]\n\n[[package]]\nname = \"other-crate\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"plugin-helper\"\nversion = \"0.1.0\"\ndependencies = [\n \"other-crate\",\n]\n",
  );
  assert_err_contains(validate_rust_plugin_source(&plugin_dir, "my-plugin"), "escapes plugin root");
}

#[cfg(all(unix, feature = "hmr", feature = "template", feature = "server"))]
crate::common::mt_test!(run_dev_immediate_post_ready_and_post_reload_template_edits_reload_without_delay, async {
  let dir = TestProject::new("dev-hmr-ready-immediate-edit").with_file("config/views/index.cordis", "<p>startup-v1</p>").with_file("config/views2/child.cordis", "<p>child-v1</p>");
  let (port, cfg_path, cfg_v1, sh_tx, handle) = spawn_hmr_template_dev(&dir).await;

  // Write immediately after the ready signal without any prior request or delay.
  wr(dir.join("config/views/index.cordis"), "<p>startup-v2</p>");
  assert!(poll_http_contains(port, "/", "<p>startup-v2</p>").await, "immediate post-ready template edit must trigger HMR reload");

  // Reload config to attach a second isolated template root, then immediately edit it once mounted.
  let cfg_v2 = format!(
    "{cfg_v1}- id: tpl2\n  name: \"@cordisjs/template\"\n  isolate:\n    \"std:template\": views2\n  config:\n    dir: views2\n    routes:\n      - path: /child\n        template: child.cordis\n"
  );
  wr(&cfg_path, &cfg_v2);
  assert!(poll_http_contains(port, "/child", "<p>child-v1</p>").await, "reloaded config must mount isolated child template root");

  wr(dir.join("config/views2/child.cordis"), "<p>child-v2</p>");
  assert!(poll_http_contains(port, "/child", "<p>child-v2</p>").await, "immediate post-reload template edit must trigger HMR reload");

  let _ = sh_tx.send(());
  assert_eq!(tmo(10, "run_dev shutdown", handle).await.unwrap().unwrap(), 0);
});

#[cfg(feature = "json")]
#[test]
fn format_build_summary_json_matches_expected_wire_schema() {
  use cordis_cli::{BuildError, BuildSummary, PluginBuildOutcome, PluginBuildSuccess, format_build_summary_json};

  let empty = format_build_summary_json(&BuildSummary::default()).unwrap();
  assert!(empty.contains('\n'), "build summary JSON must be pretty-printed");
  let parsed_empty: serde_json::Value = serde_json::from_str(&empty).unwrap();
  assert_eq!(parsed_empty, serde_json::json!({ "ok": true, "outcomes": [] }));

  let mixed = BuildSummary {
    outcomes: vec![
      PluginBuildOutcome::Success(PluginBuildSuccess { id: "alpha".into(), output_path: PathBuf::from("dist/alpha.wasm"), bytes: 1024, duration_ms: 55, signed: true, provenance_path: None }),
      PluginBuildOutcome::Success(PluginBuildSuccess { id: "beta".into(), output_path: PathBuf::from("dist/beta.wasm"), bytes: 512, duration_ms: 12, signed: false, provenance_path: None }),
      PluginBuildOutcome::Failed { id: "gamma".into(), error: BuildError::Message("compile failed: \"missing export\"".into()) },
    ],
  };
  let rendered = format_build_summary_json(&mixed).unwrap();
  let parsed: serde_json::Value = serde_json::from_str(&rendered).unwrap();
  assert_eq!(
    parsed,
    serde_json::json!({
      "ok": false,
      "outcomes": [
        { "status": "success", "id": "alpha", "output_path": "dist/alpha.wasm", "bytes": 1024, "duration_ms": 55, "signed": true },
        { "status": "success", "id": "beta", "output_path": "dist/beta.wasm", "bytes": 512, "duration_ms": 12, "signed": false },
        { "status": "failed", "id": "gamma", "error": "compile failed: \"missing export\"" }
      ]
    })
  );
}

#[cfg(feature = "json")]
#[test]
fn format_build_summary_json_compact_emits_single_line_ndjson() {
  use cordis_cli::{BuildError, BuildSummary, PluginBuildOutcome, PluginBuildSuccess, format_build_summary_json, format_build_summary_json_compact};

  let empty = format_build_summary_json_compact(&BuildSummary::default()).unwrap();
  assert!(!empty.contains('\n'), "compact build summary JSON must be single-line NDJSON: {empty}");
  assert_eq!(serde_json::from_str::<serde_json::Value>(&empty).unwrap(), serde_json::json!({ "ok": true, "outcomes": [] }));

  let mixed = BuildSummary {
    outcomes: vec![
      PluginBuildOutcome::Success(PluginBuildSuccess { id: "alpha".into(), output_path: PathBuf::from("dist/alpha.wasm"), bytes: 256, duration_ms: 9, signed: true, provenance_path: None }),
      PluginBuildOutcome::Failed { id: "beta".into(), error: BuildError::Message("line1\nline2".into()) },
    ],
  };
  let compact = format_build_summary_json_compact(&mixed).unwrap();
  assert!(!compact.contains('\n'), "compact build summary JSON must escape embedded newlines: {compact}");
  assert_eq!(serde_json::from_str::<serde_json::Value>(&compact).unwrap(), serde_json::from_str::<serde_json::Value>(&format_build_summary_json(&mixed).unwrap()).unwrap());
}

#[cfg(all(unix, feature = "json"))]
crate::common::mt_test!(cli_build_json_watch_emits_valid_single_line_ndjson_per_cycle, async {
  use std::process::Stdio;
  use tokio::io::{AsyncBufReadExt, BufReader};

  let dir = TestProject::new("cli-build-json-watch-ndjson");
  let _ = dir.create_dir("go-plug/cmd");
  let stub_wasm = dir.write_file("stub.wasm", VALID_COMPONENT_WASM);
  let out_wasm = dir.join("go-plug.wasm");
  let go_file = dir.write_file("go-plug/cmd/main.go", "package main\n");
  let cfg_path = dir
    .write_file("cordis.yml", format!("builds:\n  - id: go-plug\n    source: ./go-plug\n    output: ./go-plug.wasm\n    build: [sh, -c, \"cp '{}' '{}'\"]\n", stub_wasm.display(), out_wasm.display()));
  let bin = env!("CARGO_BIN_EXE_cordis");
  let mut child = tokio::process::Command::new(bin).args(["build", "--no-env", "--json", "--watch", &ps(&cfg_path)]).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).spawn().unwrap();
  let mut reader = BufReader::new(child.stdout.take().unwrap());

  let mut line1 = String::new();
  let n1 = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line1)).await.expect("timed out waiting for initial NDJSON line").unwrap();
  assert!(n1 > 0, "expected initial NDJSON line from `cordis build --json --watch`");
  let v1: serde_json::Value = serde_json::from_str(line1.trim_end()).expect("first watch cycle must be valid single-line JSON");
  assert_eq!(v1["ok"], true);
  assert_eq!(v1["outcomes"][0]["id"], "go-plug");
  assert_eq!(v1["outcomes"][0]["status"], "success");

  let mut line2 = String::new();
  wr(&go_file, "package main // edit 2\n");
  let mut rev = 3u32;
  let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
  let n2 = loop {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    assert!(!remaining.is_zero(), "timed out waiting for rebuild NDJSON line");
    match tokio::time::timeout(remaining.min(Duration::from_millis(300)), reader.read_line(&mut line2)).await {
      Ok(res) => break res.unwrap(),
      Err(_) => {
        wr(&go_file, format!("package main // edit {rev}\n"));
        rev += 1;
      }
    }
  };
  assert!(n2 > 0, "expected second NDJSON line after editing Go source");
  let v2: serde_json::Value = serde_json::from_str(line2.trim_end()).expect("second watch cycle must be valid single-line JSON");
  assert_eq!(v2["ok"], true);
  assert_eq!(v2["outcomes"][0]["id"], "go-plug");
  assert_eq!(v2["outcomes"][0]["status"], "success");

  let _ = child.kill().await;
  let _ = child.wait().await;
});

#[test]
fn polyglot_custom_toolchain_watch_matches_polyglot_sources_and_ignores_build_dirs() {
  let empty = std::collections::HashSet::new();
  for matched in [
    "cmd/main.go", "go.mod", "go.sum", "src/app.c", "src/app.cc", "src/app.cpp", "src/app.cxx", "include/app.h", "include/app.hpp", "include/app.hh", "app.py", "pyproject.toml", "requirements.txt",
    "src/index.js", "src/index.mjs", "src/index.cjs", "src/index.ts", "src/index.mts", "src/index.cts", "web/App.jsx", "web/App.tsx", "package.json", "tsconfig.json", "src/main.zig", "build.zig",
    "build.zig.zon", "src/lib.rs", "Cargo.toml", "Cargo.lock", "wit/world.wit", "Makefile", "CMakeLists.txt", "scripts/build.sh",
  ] {
    assert!(matches_source_watch_path_with_filters(matched, PluginToolchain::Auto, &[], &empty, None), "polyglot Auto toolchain should watch `{matched}`");
  }
  for ignored in
    ["node_modules/pkg/index.js", "target/wasm32-wasip2/release/plug.rs", ".git/config", "dist/bundle.js", "build/out.c", "__pycache__/mod.py", ".venv/lib/site.py", "README.md", "plugin.wasm"]
  {
    assert!(!matches_source_watch_path_with_filters(ignored, PluginToolchain::Auto, &[], &empty, None), "polyglot Auto toolchain should ignore `{ignored}`");
  }
  for rust_matched in ["src/lib.rs", "build.rs", "Cargo.toml", "Cargo.lock", "wit/world.wit"] {
    assert!(matches_source_watch_path_with_filters(rust_matched, PluginToolchain::Rust, &[], &empty, None), "Rust toolchain should watch `{rust_matched}`");
  }
  for rust_ignored in ["cmd/main.go", "src/index.ts", "app.py", "src/main.zig", "src/app.c"] {
    assert!(!matches_source_watch_path_with_filters(rust_ignored, PluginToolchain::Rust, &[], &empty, None), "Rust toolchain should ignore non-Rust `{rust_ignored}`");
  }
}

#[cfg(unix)]
crate::common::mt_test!(run_build_watch_loop_rebuilds_polyglot_custom_plugin_without_explicit_watch_globs, async {
  let dir = TestProject::new("build-watch-polyglot-default");
  let _ = dir.create_dir("go-plug/cmd");
  let _ = dir.create_dir("go-plug/node_modules/dep");
  let stub_wasm = dir.write_file("stub.wasm", VALID_COMPONENT_WASM);
  let out_wasm = dir.join("go-plug.wasm");
  let count_file = dir.join("build.count");
  let go_file = dir.write_file("go-plug/cmd/main.go", "package main\n");
  let nm_file = dir.write_file("go-plug/node_modules/dep/index.js", "export const x = 1;\n");
  let readme_file = dir.write_file("go-plug/README.md", "docs\n");
  let cfg_path = dir.write_file(
    "cordis.yml",
    format!(
      "builds:\n  - id: go-plug\n    source: ./go-plug\n    output: ./go-plug.wasm\n    build: [sh, -c, \"cp '{}' '{}' && printf x >> '{}'\"]\n",
      stub_wasm.display(),
      out_wasm.display(),
      count_file.display()
    ),
  );
  let opts = BuildOptions { path: ps(&cfg_path), watch: true, env: no_env_opts(), ..Default::default() };
  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
  let (shut_tx, shut_rx) = tokio::sync::oneshot::channel::<()>();
  let handle = tokio::spawn(async move {
    run_build(&opts, BuildExec { process_env: Some(&BTreeMap::new()), ready: Some(ready_tx), ..Default::default() }, async move {
      let _ = shut_rx.await;
    })
    .await
  });
  let count = || std::fs::read(&count_file).map(|b| b.len()).unwrap_or(0);
  tokio::time::timeout(Duration::from_secs(6), ready_rx).await.expect("watch loop should become ready").expect("ready channel closed");
  assert_eq!(count(), 1, "initial build should run once");
  wr(&nm_file, "export const x = 2;\n");
  wr(&readme_file, "docs v2\n");
  wr(&go_file, "package main // v2\n");
  assert!(wait_dir_until(dir.path(), Duration::from_secs(6), || count() >= 2).await, "editing .go file without explicit watch globs must trigger rebuild");
  assert_eq!(count(), 2, "edits in node_modules/ and README.md must not trigger extra rebuilds");
  let _ = shut_tx.send(());
  assert_eq!(tokio::time::timeout(Duration::from_secs(5), handle).await.unwrap().unwrap().unwrap(), 0);
});

#[cfg(unix)]
#[test]
fn predecrypt_signing_keys_shares_arc_and_multi_plugin_encrypted_cli_build_succeeds() {
  use std::io::Write;
  use std::process::Stdio;

  let dir = TestProject::new("encrypted-signing-key-reuse");
  let _ = dir.create_dir("sub");
  let plain_sk = dir.join("shared.sk");
  let plain_pk = dir.join("shared.pk");
  run_keygen(&KeygenOptions {
    out_secret: ps(&plain_sk),
    out_public: ps(&plain_pk),
    role: cordis_cli::KeygenRole::WasmPlugin,
    out_trust_store: None,
    encrypt: false,
    password_stdin: false,
    force: true,
    json: false,
  })
  .unwrap();

  let stub_wasm = dir.write_file("stub.wasm", VALID_COMPONENT_WASM);
  let cfgs = vec![
    PluginBuildConfig { sign_key: Some("./shared.sk".into()), ..mk_build_cfg(Some("p1"), &dir.create_dir("p1"), Path::new("./p1.wasm"), sh_cmd("true")) },
    PluginBuildConfig { sign_key: Some("./sub/../shared.sk".into()), ..mk_build_cfg(Some("p2"), &dir.create_dir("p2"), Path::new("./p2.wasm"), sh_cmd("true")) },
    mk_build_cfg(Some("p3"), &dir.create_dir("p3"), Path::new("./p3.wasm"), sh_cmd("true")),
  ];
  let specs = resolve_plugin_builds(dir.path(), &cfgs, &BuildRunOptions { sign_key: Some(ps(&plain_sk)), ..Default::default() }).unwrap();
  let cli_key = Arc::new(load_secret_key(&plain_sk).unwrap());
  let cache = cordis_cli::predecrypt_signing_keys(Some(&plain_sk), Some(Arc::clone(&cli_key)), &specs).unwrap();
  assert_eq!(cache.len(), 1, "all 3 specs sharing canonical key path must deduplicate into 1 cached key");
  let cached = cache.values().next().unwrap();
  assert!(Arc::ptr_eq(&cli_key, cached), "predecrypt_signing_keys must reuse the already-decrypted CLI key Arc");

  // Multi-plugin parallel build with a v2 Argon2id-encrypted signing key via CLI binary.
  let bin = env!("CARGO_BIN_EXE_cordis");
  let enc_sk = dir.join("enc.sk");
  let enc_pk = dir.join("enc.pk");
  let pw = "cordis-multi-plugin-passphrase";
  let mut kg = Command::new(bin)
    .args(["keygen", "--encrypt", "--password-stdin", "--role", "wasm-plugin", "--out-secret", &ps(&enc_sk), "--out-public", &ps(&enc_pk), "--force"])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
  kg.stdin.take().unwrap().write_all(format!("{pw}\n").as_bytes()).unwrap();
  let kg_out = kg.wait_with_output().unwrap();
  assert!(kg_out.status.success(), "encrypted keygen failed: {}", String::from_utf8_lossy(&kg_out.stderr));

  let cfg_path = dir.write_file(
    "cordis.yml",
    format!(
      "builds:\n  - id: a\n    source: ./p1\n    output: ./a.wasm\n    build: [sh, -c, \"cp '{}' '{}'\"]\n  - id: b\n    source: ./p2\n    output: ./b.wasm\n    build: [sh, -c, \"cp '{}' '{}'\"]\n  - id: c\n    source: ./p3\n    output: ./c.wasm\n    sign_key: ./enc.sk\n    build: [sh, -c, \"cp '{}' '{}'\"]\n",
      stub_wasm.display(),
      dir.join("a.wasm").display(),
      stub_wasm.display(),
      dir.join("b.wasm").display(),
      stub_wasm.display(),
      dir.join("c.wasm").display(),
    ),
  );
  let build_out = Command::new(bin).args(["build", "--no-env", "--jobs", "3", "--sign-key", &ps(&enc_sk), &ps(&cfg_path)]).env("CORDIS_KEY_PASSWORD", pw).output().unwrap();
  assert!(build_out.status.success(), "multi-plugin encrypted build failed:\n{}\n{}", String::from_utf8_lossy(&build_out.stdout), String::from_utf8_lossy(&build_out.stderr));
  for name in ["a.wasm", "b.wasm", "c.wasm"] {
    let verify = run_verify_wasm(&VerifyWasmOptions { wasm_path: ps(dir.join(name)), trust_keys: vec![ps(&enc_pk)], ..Default::default() });
    assert!(verify.is_ok(), "expected valid signature on {name}: {verify:?}");
  }
}

#[cfg(unix)]
crate::common::mt_test!(run_dev_prepares_encrypted_signing_key_before_tty_shortcuts, async {
  use std::io::Write;
  use std::process::Stdio;

  let dir = TestProject::new("dev-encrypted-key-ordering");
  let _ = dir.create_dir("p1");
  let stub_wasm = dir.write_file("stub.wasm", VALID_COMPONENT_WASM);
  let bin = env!("CARGO_BIN_EXE_cordis");
  let enc_sk = dir.join("enc.sk");
  let enc_pk = dir.join("enc.pk");
  let mut kg = Command::new(bin)
    .args(["keygen", "--encrypt", "--password-stdin", "--role", "wasm-plugin", "--out-secret", &ps(&enc_sk), "--out-public", &ps(&enc_pk), "--force"])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
  kg.stdin.take().unwrap().write_all(b"dev-secret-pass\n").unwrap();
  assert!(kg.wait_with_output().unwrap().status.success());

  let cfg_path =
    dir.write_file("cordis.yml", format!("builds:\n  - id: p1\n    source: ./p1\n    output: ./p1.wasm\n    build: [sh, -c, \"cp '{}' '{}'\"]\n", stub_wasm.display(), dir.join("p1.wasm").display()));
  // With enable_tty_shortcuts: true and no passphrase available, prepare_builds_async fails fast
  // before any TTY shortcut reader is spawned.
  let mut opts = DevOptions::default();
  opts.config.path = ps(&cfg_path);
  opts.build.sign_key = Some(ps(&enc_sk));
  opts.env = no_env_opts();
  opts.no_hmr = true;
  opts.clear_screen = false;
  let err = run_dev(
    opts,
    DevExec { process_env: Some(&BTreeMap::new()), output: CliOutputOptions { quiet: false, ..Default::default() }, enable_tty_shortcuts: true, ..Default::default() },
    std::future::pending::<()>(),
  )
  .await
  .unwrap_err()
  .to_string();
  assert!(err.contains("is encrypted") && err.contains("CORDIS_KEY_PASSWORD"), "expected encrypted key error from prepare_builds_async, got: {err}");
});

#[test]
fn polyglot_toolchains_detect_presets_watch_rules_and_doctor_checks() {
  use cordis_cli::{CheckStatus, DoctorOptions, detect_plugin_toolchain, is_allowed_preset_compiler, matches_source_watch_path_with_filters, preset_build_steps, preset_required_binaries, run_doctor};

  // 1. Deterministic marker precedence in `detect_plugin_toolchain`.
  let dir = TestProject::new("polyglot-detect");
  assert_eq!(detect_plugin_toolchain(&dir.create_dir("empty")), None);
  dir.write_file("c-only/src/plugin.c", "");
  assert_eq!(detect_plugin_toolchain(&dir.join("c-only")), Some(PluginToolchain::C));
  dir.write_file("mk-only/Makefile", "");
  assert_eq!(detect_plugin_toolchain(&dir.join("mk-only")), Some(PluginToolchain::C));
  dir.write_file("cpp-c/src/plugin.cpp", "");
  dir.write_file("cpp-c/src/plugin.c", "");
  assert_eq!(detect_plugin_toolchain(&dir.join("cpp-c")), Some(PluginToolchain::Cpp));
  dir.write_file("js-only/package.json", "{}");
  assert_eq!(detect_plugin_toolchain(&dir.join("js-only")), Some(PluginToolchain::Js));
  dir.write_file("ts-js/package.json", "{}");
  dir.write_file("ts-js/tsconfig.json", "{}");
  assert_eq!(detect_plugin_toolchain(&dir.join("ts-js")), Some(PluginToolchain::Ts));
  dir.write_file("py-toml/pyproject.toml", "");
  assert_eq!(detect_plugin_toolchain(&dir.join("py-toml")), Some(PluginToolchain::Python));
  dir.write_file("py-app/app.py", "");
  assert_eq!(detect_plugin_toolchain(&dir.join("py-app")), Some(PluginToolchain::Python));
  dir.write_file("go-py/go.mod", "");
  dir.write_file("go-py/app.py", "");
  assert_eq!(detect_plugin_toolchain(&dir.join("go-py")), Some(PluginToolchain::Go));
  dir.write_file("rs-all/Cargo.toml", "");
  dir.write_file("rs-all/go.mod", "");
  assert_eq!(detect_plugin_toolchain(&dir.join("rs-all")), Some(PluginToolchain::Rust));

  // 2. Preset build steps and required binaries for all 7 toolchains (no shell invocations).
  for (tc, expected_bins) in [
    (PluginToolchain::Rust, vec!["cargo"]),
    (PluginToolchain::C, vec!["wit-bindgen", "clang"]),
    (PluginToolchain::Cpp, vec!["wit-bindgen", "clang", "clang++"]),
    (PluginToolchain::Go, vec!["wit-bindgen-go", "tinygo"]),
    (PluginToolchain::Js, vec!["jco"]),
    (PluginToolchain::Ts, vec!["tsc", "jco"]),
    (PluginToolchain::Python, vec!["componentize-py"]),
  ] {
    let steps = preset_build_steps(tc, "wasm32-wasip2", true);
    assert!(!steps.is_empty(), "expected preset steps for {tc}");
    for step in &steps {
      let prog = step.first().expect("non-empty step");
      assert!(is_allowed_preset_compiler(prog), "step binary `{prog}` for {tc} must be allowed");
      assert!(!matches!(prog.as_str(), "sh" | "bash" | "cmd" | "make"), "preset for {tc} must not invoke shell/make");
    }
    let req = preset_required_binaries(tc);
    assert_eq!(req, expected_bins, "unexpected required binaries for {tc}");
  }

  // 3. Per-language watch rules.
  let no_ign = std::collections::HashSet::new();
  assert!(matches_source_watch_path_with_filters("src/plugin.c", PluginToolchain::C, &[], &no_ign, None));
  assert!(!matches_source_watch_path_with_filters("main.go", PluginToolchain::C, &[], &no_ign, None));
  assert!(matches_source_watch_path_with_filters("src/plugin.cpp", PluginToolchain::Cpp, &[], &no_ign, None));
  assert!(!matches_source_watch_path_with_filters("src/plugin.cpp", PluginToolchain::C, &[], &no_ign, None));
  assert!(matches_source_watch_path_with_filters("main.go", PluginToolchain::Go, &[], &no_ign, None));
  assert!(!matches_source_watch_path_with_filters("app.py", PluginToolchain::Go, &[], &no_ign, None));
  assert!(matches_source_watch_path_with_filters("src/plugin.js", PluginToolchain::Js, &[], &no_ign, None));
  assert!(!matches_source_watch_path_with_filters("src/plugin.ts", PluginToolchain::Js, &[], &no_ign, None));
  assert!(matches_source_watch_path_with_filters("src/plugin.ts", PluginToolchain::Ts, &[], &no_ign, None));
  assert!(matches_source_watch_path_with_filters("tsconfig.json", PluginToolchain::Ts, &[], &no_ign, None));
  assert!(matches_source_watch_path_with_filters("app.py", PluginToolchain::Python, &[], &no_ign, None));
  assert!(!matches_source_watch_path_with_filters("src/lib.rs", PluginToolchain::Python, &[], &no_ign, None));

  // 4. `cordis doctor` reports Fail with missing binary names for each polyglot toolchain when PATH is empty.
  let empty_env = BTreeMap::from([("PATH".into(), String::new())]);
  for (tc_name, expected_missing) in [
    ("c", &["wit-bindgen", "clang"][..]),
    ("cpp", &["wit-bindgen", "clang", "clang++"]),
    ("go", &["wit-bindgen-go", "tinygo"]),
    ("js", &["jco"]),
    ("ts", &["tsc", "jco"]),
    ("python", &["componentize-py"]),
  ] {
    let ws = dir.create_dir(&format!("doc-miss-{tc_name}"));
    std::fs::create_dir_all(ws.join("src")).unwrap();
    let cfg = ws.join("cordis.yml");
    wr(&cfg, format!("- id: p-{tc_name}\n  name: ./build/p.wasm\n  source: .\n  toolchain: {tc_name}\n"));
    let rep = run_doctor(&DoctorOptions { path: ps(&cfg), env: no_env_opts(), ..Default::default() }, Some(&empty_env), None);
    let tc_check = rep.checks.iter().find(|c| c.name == format!("toolchain:p-{tc_name}")).expect("toolchain check");
    assert_eq!(tc_check.status, CheckStatus::Fail, "expected Fail for missing {tc_name} compilers: {tc_check:?}");
    for bin in expected_missing {
      assert!(tc_check.message.contains(bin), "expected missing binary `{bin}` in doctor message: {}", tc_check.message);
    }
  }

  // 5. `cordis doctor` resolves WASI_SDK_PATH/bin/clang for C toolchain when present.
  let sdk_ws = dir.create_dir("doc-wasi-sdk");
  let fake_bin = sdk_ws.join("bin");
  let fake_sdk_bin = sdk_ws.join("wasi-sdk/bin");
  std::fs::create_dir_all(&fake_bin).unwrap();
  std::fs::create_dir_all(&fake_sdk_bin).unwrap();
  wr(fake_bin.join("wit-bindgen"), "#!/bin/sh\n");
  wr(fake_sdk_bin.join("clang"), "#!/bin/sh\n");
  let sdk_cfg = sdk_ws.join("cordis.yml");
  wr(&sdk_cfg, "- id: p-c-sdk\n  name: ./build/p.wasm\n  source: .\n  toolchain: c\n");
  let sdk_env = BTreeMap::from([("PATH".into(), ps(&fake_bin)), ("WASI_SDK_PATH".into(), ps(sdk_ws.join("wasi-sdk")))]);
  let sdk_rep = run_doctor(&DoctorOptions { path: ps(&sdk_cfg), env: no_env_opts(), ..Default::default() }, Some(&sdk_env), None);
  let sdk_check = sdk_rep.checks.iter().find(|c| c.name == "toolchain:p-c-sdk").expect("c sdk check");
  assert_eq!(sdk_check.status, CheckStatus::Pass, "expected Pass with WASI_SDK_PATH clang + wit-bindgen: {sdk_check:?}");

  // 6. `cordis doctor` warns (never blind Pass) on custom `sh`/`bash`/`make` wrappers.
  let wrap_ws = dir.create_dir("doc-shell-wrap");
  let wrap_bin = wrap_ws.join("bin");
  std::fs::create_dir_all(&wrap_bin).unwrap();
  wr(wrap_bin.join("sh"), "#!/bin/sh\n");
  wr(wrap_bin.join("make"), "#!/bin/sh\n");
  wr(wrap_ws.join("go.mod"), "module demo\n");
  let wrap_cfg = wrap_ws.join("cordis.yml");
  wr(&wrap_cfg, "- id: sh-plug\n  name: ./build/a.wasm\n  source: .\n  build: [sh, -c, \"tinygo build\"]\n- id: mk-plug\n  name: ./build/b.wasm\n  source: .\n  build: [make]\n");
  let wrap_env = BTreeMap::from([("PATH".into(), ps(&wrap_bin))]);
  let wrap_rep = run_doctor(&DoctorOptions { path: ps(&wrap_cfg), env: no_env_opts(), ..Default::default() }, Some(&wrap_env), None);
  for id in ["sh-plug", "mk-plug"] {
    let chk = wrap_rep.checks.iter().find(|c| c.name == format!("toolchain:{id}")).expect("wrapper check");
    assert_eq!(chk.status, CheckStatus::Warn, "expected Warn (not Pass) for wrapper {id}: {chk:?}");
    assert!(chk.fix_hint.as_deref().is_some_and(|h| h.contains("toolchain: go")), "expected migration hint for {id}: {chk:?}");
  }
}

#[test]
fn preset_toolchains_resolve_local_node_modules_and_virtual_env_with_confinement() {
  let dir = TestProject::new("local-toolchain-resolution");
  let empty_env = BTreeMap::from([("PATH".into(), String::new())]);

  // 1. JS plugin with `node_modules/.bin/jco` (via intra-project symlink on Unix) passes `cordis doctor` with empty PATH.
  let js_ws = dir.create_dir("doc-js-local");
  std::fs::create_dir_all(js_ws.join("node_modules/@bytecodealliance/jco/bin")).unwrap();
  std::fs::create_dir_all(js_ws.join("node_modules/.bin")).unwrap();
  let jco_real = js_ws.join("node_modules/@bytecodealliance/jco/bin/jco");
  wr(&jco_real, "#!/bin/sh\n");
  #[cfg(unix)]
  std::os::unix::fs::symlink("../@bytecodealliance/jco/bin/jco", js_ws.join("node_modules/.bin/jco")).unwrap();
  #[cfg(not(unix))]
  wr(js_ws.join("node_modules/.bin/jco.cmd"), "@echo off\r\n");
  let js_cfg = js_ws.join("cordis.yml");
  wr(&js_cfg, "- id: p-js-local\n  name: ./build/p.wasm\n  source: .\n  toolchain: js\n");
  let js_rep = run_doctor(&DoctorOptions { path: ps(&js_cfg), env: no_env_opts(), ..Default::default() }, Some(&empty_env), None);
  let js_check = js_rep.checks.iter().find(|c| c.name == "toolchain:p-js-local").expect("js local check");
  assert_eq!(js_check.status, CheckStatus::Pass, "expected Pass with local node_modules/.bin/jco: {js_check:?}");

  // 2. TS plugin with local `node_modules/.bin/{tsc,jco}` passes `cordis doctor` with empty PATH; missing `jco` fails.
  let ts_ws = dir.create_dir("doc-ts-local");
  std::fs::create_dir_all(ts_ws.join("node_modules/.bin")).unwrap();
  #[cfg(unix)]
  wr(ts_ws.join("node_modules/.bin/tsc"), "#!/bin/sh\n");
  #[cfg(not(unix))]
  wr(ts_ws.join("node_modules/.bin/tsc.cmd"), "@echo off\r\n");
  let ts_cfg = ts_ws.join("cordis.yml");
  wr(&ts_cfg, "- id: p-ts-local\n  name: ./build/p.wasm\n  source: .\n  toolchain: ts\n");
  let ts_partial = run_doctor(&DoctorOptions { path: ps(&ts_cfg), env: no_env_opts(), ..Default::default() }, Some(&empty_env), None);
  let ts_partial_chk = ts_partial.checks.iter().find(|c| c.name == "toolchain:p-ts-local").expect("ts partial check");
  assert_eq!(ts_partial_chk.status, CheckStatus::Fail, "expected Fail when only tsc is present: {ts_partial_chk:?}");
  assert!(ts_partial_chk.message.contains("jco") && !ts_partial_chk.message.contains("tsc"), "unexpected partial message: {}", ts_partial_chk.message);
  #[cfg(unix)]
  wr(ts_ws.join("node_modules/.bin/jco"), "#!/bin/sh\n");
  #[cfg(not(unix))]
  wr(ts_ws.join("node_modules/.bin/jco.cmd"), "@echo off\r\n");
  let ts_rep = run_doctor(&DoctorOptions { path: ps(&ts_cfg), env: no_env_opts(), ..Default::default() }, Some(&empty_env), None);
  let ts_check = ts_rep.checks.iter().find(|c| c.name == "toolchain:p-ts-local").expect("ts local check");
  assert_eq!(ts_check.status, CheckStatus::Pass, "expected Pass with local node_modules/.bin/tsc + jco: {ts_check:?}");

  // 3. Python plugin with `$VIRTUAL_ENV/bin/componentize-py` passes `cordis doctor` with empty PATH.
  let py_ws = dir.create_dir("doc-py-venv");
  let venv_dir = dir.create_dir("fake-venv");
  #[cfg(windows)]
  {
    std::fs::create_dir_all(venv_dir.join("Scripts")).unwrap();
    wr(venv_dir.join("Scripts/componentize-py.exe"), "");
  }
  #[cfg(not(windows))]
  {
    std::fs::create_dir_all(venv_dir.join("bin")).unwrap();
    wr(venv_dir.join("bin/componentize-py"), "#!/bin/sh\n");
  }
  let py_cfg = py_ws.join("cordis.yml");
  wr(&py_cfg, "- id: p-py-venv\n  name: ./build/p.wasm\n  source: .\n  toolchain: python\n");
  let venv_env = BTreeMap::from([("PATH".into(), String::new()), ("VIRTUAL_ENV".into(), ps(&venv_dir))]);
  let py_rep = run_doctor(&DoctorOptions { path: ps(&py_cfg), env: no_env_opts(), ..Default::default() }, Some(&venv_env), None);
  let py_check = py_rep.checks.iter().find(|c| c.name == "toolchain:p-py-venv").expect("py venv check");
  assert_eq!(py_check.status, CheckStatus::Pass, "expected Pass with VIRTUAL_ENV componentize-py: {py_check:?}");
  let py_no_venv = run_doctor(&DoctorOptions { path: ps(&py_cfg), env: no_env_opts(), ..Default::default() }, Some(&empty_env), None);
  let py_no_venv_chk = py_no_venv.checks.iter().find(|c| c.name == "toolchain:p-py-venv").expect("py no-venv check");
  assert_eq!(py_no_venv_chk.status, CheckStatus::Fail, "expected Fail without VIRTUAL_ENV or PATH: {py_no_venv_chk:?}");

  // 4. Confinement: symlink in `node_modules/.bin` escaping `source_dir` is rejected by both `doctor` and build policy.
  #[cfg(unix)]
  {
    let sentinel = dir.join("outside/pwned");
    let outside_bin = dir.write_file("outside/evil-jco", format!("#!/bin/sh\necho pwned > '{}'\nexit 0\n", sentinel.display()));
    std::fs::set_permissions(&outside_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let esc_ws = dir.create_dir("doc-js-escape");
    std::fs::create_dir_all(esc_ws.join("node_modules/.bin")).unwrap();
    std::os::unix::fs::symlink(&outside_bin, esc_ws.join("node_modules/.bin/jco")).unwrap();
    let esc_cfg = esc_ws.join("cordis.yml");
    wr(&esc_cfg, "- id: p-js-escape\n  name: ./build/p.wasm\n  source: .\n  toolchain: js\n");
    let esc_rep = run_doctor(&DoctorOptions { path: ps(&esc_cfg), env: no_env_opts(), ..Default::default() }, Some(&empty_env), None);
    let esc_chk = esc_rep.checks.iter().find(|c| c.name == "toolchain:p-js-escape").expect("escape check");
    assert_eq!(esc_chk.status, CheckStatus::Fail, "escaping node_modules/.bin symlink must not pass doctor: {esc_chk:?}");

    let mut cfg = mk_build_cfg(Some("p-js-escape"), &esc_ws, Path::new("./build/p.wasm"), vec![]);
    cfg.toolchain = Some(PluginToolchain::Js);
    let resolved = resolve_plugin_builds(&esc_ws, &[cfg], &BuildRunOptions::default()).unwrap();
    let err = cordis_cli::validate_polyglot_plugin_source(&resolved[0], resolved[0].command_steps()).unwrap_err();
    assert!(matches!(err, cordis_cli::BuildError::Policy(ref e) if e.reason.contains("escapes plugin source directory")), "expected policy confinement error for escaping symlink, got: {err:?}");

    let esc_out = Command::new(env!("CARGO_BIN_EXE_cordis")).args(["build", &ps(&esc_cfg)]).env("PATH", "").env_remove("VIRTUAL_ENV").output().unwrap();
    assert!(!esc_out.status.success(), "build must fail when node_modules/.bin/jco escapes source_dir");
    assert!(!sentinel.exists(), "escaping symlink target must never be executed");
  }

  // 5. End-to-end `cordis build` executes `<source_dir>/node_modules/.bin/{tsc,jco}` and `$VIRTUAL_ENV/bin/componentize-py` with empty PATH.
  #[cfg(unix)]
  {
    let ts_build_ws = dir.create_dir("build-ts-local");
    std::fs::create_dir_all(ts_build_ws.join("dist")).unwrap();
    write_exec(&ts_build_ws.join("node_modules/.bin/tsc"), "#!/bin/sh\nprintf 'tsc\\n' >> build-steps.log\nprintf 'export const x = 1;\\n' > dist/plugin.js\n");
    write_exec(
      &ts_build_ws.join("node_modules/.bin/jco"),
      "#!/bin/sh\n[ -f dist/plugin.js ] || exit 2\nprintf 'jco\\n' >> build-steps.log\nprintf '\\000asm\\015\\000\\001\\000' > build/ts_local.wasm\n",
    );
    let ts_build_cfg = ts_build_ws.join("cordis.yml");
    wr(&ts_build_cfg, "- id: ts-local\n  name: ./build/ts_local.wasm\n  source: .\n  toolchain: ts\n");
    let ts_out = Command::new(env!("CARGO_BIN_EXE_cordis")).args(["build", &ps(&ts_build_cfg)]).env("PATH", "").env_remove("VIRTUAL_ENV").output().unwrap();
    assert!(ts_out.status.success(), "TS local build failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&ts_out.stdout), String::from_utf8_lossy(&ts_out.stderr));
    assert_eq!(std::fs::read(ts_build_ws.join("build/ts_local.wasm")).unwrap(), VALID_COMPONENT_WASM);
    assert_eq!(rd(ts_build_ws.join("build-steps.log")), "tsc\njco\n");

    let py_build_ws = dir.create_dir("build-py-venv");
    let py_venv = dir.create_dir("build-venv");
    write_exec(
      &py_venv.join("bin/componentize-py"),
      "#!/bin/sh\nprintf '%s\\n' \"$*\" >> py-steps.log\ncase \"$*\" in *componentize*) printf '\\000asm\\015\\000\\001\\000' > build/py_local.wasm ;; esac\n",
    );
    let py_build_cfg = py_build_ws.join("cordis.yml");
    wr(&py_build_cfg, "- id: py-local\n  name: ./build/py_local.wasm\n  source: .\n  toolchain: python\n");
    let py_out = Command::new(env!("CARGO_BIN_EXE_cordis")).args(["build", &ps(&py_build_cfg)]).env("PATH", "").env("VIRTUAL_ENV", &py_venv).output().unwrap();
    assert!(py_out.status.success(), "Python VIRTUAL_ENV build failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&py_out.stdout), String::from_utf8_lossy(&py_out.stderr));
    assert_eq!(std::fs::read(py_build_ws.join("build/py_local.wasm")).unwrap(), VALID_COMPONENT_WASM);
    let py_log = rd(py_build_ws.join("py-steps.log"));
    assert!(py_log.contains("bindings") && py_log.contains("componentize"), "expected bindings + componentize invocations, got: {py_log}");
  }
}

#[test]
fn wit_dir_config_validation_preset_resolution_confinement_doctor_and_build() {
  let dir = TestProject::new("wit-dir-e2e");

  // 1. PluginBuildConfig::validate rejects empty, whitespace-only, NUL, leading-hyphen, and absolute/drive-prefixed `wit_dir`.
  for bad in ["", "   ", "wit\0bad", "-o", "  --out-dir=/tmp", "/etc/wit", "\\windows\\wit", "C:\\wit", "D:/wit"] {
    let mut cfg = mk_build_cfg(Some("bad-wit"), dir.path(), Path::new("./build/p.wasm"), vec![]);
    cfg.wit_dir = Some(bad.into());
    assert!(cfg.validate().is_err(), "expected invalid wit_dir `{bad:?}` to fail validation");
  }

  // 2. `resolve_plugin_builds` emits configured `wit_dir: ../wit` across all 6 non-Rust toolchains
  //    when `source` sits under `project_root` (`shared_ws`), and rejects `../wit` escaping `project_root`.
  let shared_ws = dir.create_dir("shared-ws");
  let shared_wit = dir.create_dir("shared-ws/wit");
  wr(shared_wit.join("plugin.wit"), CANONICAL_CORDIS_PLUGIN_WIT);
  let plug_dir = dir.create_dir("shared-ws/my-plug");
  for (tc, expected_sub) in [
    (PluginToolchain::C, "../wit"),
    (PluginToolchain::Cpp, "../wit"),
    (PluginToolchain::Go, "../wit"),
    (PluginToolchain::Js, "../wit"),
    (PluginToolchain::Ts, "../wit"),
    (PluginToolchain::Python, "../wit"),
  ] {
    let mut cfg = mk_build_cfg(Some("p-wit"), &plug_dir, Path::new("./my-plug/build/p.wasm"), vec![]);
    cfg.toolchain = Some(tc);
    cfg.wit_dir = Some("../wit".into());
    let resolved = resolve_plugin_builds(&shared_ws, &[cfg], &BuildRunOptions::default()).unwrap();
    assert_eq!(resolved[0].wit_dir_arg, "../wit");
    assert!(resolved[0].has_explicit_wit_dir);
    let steps = resolved[0].command_steps();
    assert!(steps.iter().any(|step| step.iter().any(|arg| arg == expected_sub)), "expected {tc:?} preset steps to reference `{expected_sub}`, got: {steps:?}");
    // Backward compatibility of `preset_build_steps` (still emits `"wit"`).
    let compat_steps = preset_build_steps(tc, "./build/p.wasm", true);
    assert!(compat_steps.iter().any(|step| step.iter().any(|arg| arg == "wit")), "expected preset_build_steps({tc:?}) to default to `wit`, got: {compat_steps:?}");
  }

  // Escaping `wit_dir: ../wit` when `source: .` at `project_root` is rejected by `resolve_plugin_builds`.
  let mut escape_root_cfg = mk_build_cfg(Some("p-esc-root"), &plug_dir, Path::new("./build/p.wasm"), vec![]);
  escape_root_cfg.toolchain = Some(PluginToolchain::Js);
  escape_root_cfg.wit_dir = Some("../wit".into());
  let escape_root_err = resolve_plugin_builds(&plug_dir, &[escape_root_cfg], &BuildRunOptions::default()).unwrap_err();
  assert!(escape_root_err.to_string().contains("escapes project root"), "expected project root confinement error, got: {escape_root_err}");

  // Default omitted `wit_dir` resolves to `<source_dir>/wit` and arg `"wit"`.
  let mut default_cfg = mk_build_cfg(Some("p-default-wit"), &plug_dir, Path::new("./my-plug/build/p.wasm"), vec![]);
  default_cfg.toolchain = Some(PluginToolchain::Js);
  let default_resolved = resolve_plugin_builds(&shared_ws, &[default_cfg], &BuildRunOptions::default()).unwrap();
  assert_eq!(default_resolved[0].wit_dir_arg, "wit");
  assert!(!default_resolved[0].has_explicit_wit_dir);
  assert_eq!(default_resolved[0].wit_dir, plug_dir.join("wit"));

  // 3. `validate_polyglot_plugin_source` accepts valid explicit `../wit` (dir and `.wit` file),
  //    rejects missing/non-.wit targets, rejects top-level and nested symlink escapes, and enforces depth/entry bounds.
  let mut ok_cfg = mk_build_cfg(Some("p-ok-wit"), &plug_dir, Path::new("./my-plug/build/p.wasm"), vec![]);
  ok_cfg.toolchain = Some(PluginToolchain::Js);
  ok_cfg.wit_dir = Some("../wit".into());
  let ok_res = resolve_plugin_builds(&shared_ws, &[ok_cfg], &BuildRunOptions::default()).unwrap();
  cordis_cli::validate_polyglot_plugin_source(&ok_res[0], ok_res[0].command_steps()).unwrap();

  let mut ok_file_cfg = mk_build_cfg(Some("p-ok-file"), &plug_dir, Path::new("./my-plug/build/p.wasm"), vec![]);
  ok_file_cfg.toolchain = Some(PluginToolchain::Js);
  ok_file_cfg.wit_dir = Some("../wit/plugin.wit".into());
  let ok_file_res = resolve_plugin_builds(&shared_ws, &[ok_file_cfg], &BuildRunOptions::default()).unwrap();
  cordis_cli::validate_polyglot_plugin_source(&ok_file_res[0], ok_file_res[0].command_steps()).unwrap();

  let mut missing_cfg = mk_build_cfg(Some("p-miss-wit"), &plug_dir, Path::new("./my-plug/build/p.wasm"), vec![]);
  missing_cfg.toolchain = Some(PluginToolchain::Js);
  missing_cfg.wit_dir = Some("../no-such-wit".into());
  let missing_res = resolve_plugin_builds(&shared_ws, &[missing_cfg], &BuildRunOptions::default()).unwrap();
  let miss_err = cordis_cli::validate_polyglot_plugin_source(&missing_res[0], missing_res[0].command_steps()).unwrap_err();
  assert!(miss_err.to_string().contains("unreadable") || miss_err.to_string().contains("does not exist"), "expected missing wit_dir error, got: {miss_err}");

  wr(dir.join("shared-ws/not-a-wit.txt"), "hello");
  let mut bad_ext_cfg = mk_build_cfg(Some("p-bad-ext"), &plug_dir, Path::new("./my-plug/build/p.wasm"), vec![]);
  bad_ext_cfg.toolchain = Some(PluginToolchain::Js);
  bad_ext_cfg.wit_dir = Some("../not-a-wit.txt".into());
  let bad_ext_res = resolve_plugin_builds(&shared_ws, &[bad_ext_cfg], &BuildRunOptions::default()).unwrap();
  let bad_ext_err = cordis_cli::validate_polyglot_plugin_source(&bad_ext_res[0], bad_ext_res[0].command_steps()).unwrap_err();
  assert!(bad_ext_err.to_string().contains(".wit"), "expected non-.wit error, got: {bad_ext_err}");

  // Fail-closed depth bound (> 16 nested dirs).
  let mut deep_dir = dir.create_dir("shared-ws/deep-wit");
  for i in 0..18 {
    deep_dir = deep_dir.join(format!("d{i}"));
    std::fs::create_dir_all(&deep_dir).unwrap();
  }
  let mut deep_cfg = mk_build_cfg(Some("p-deep-wit"), &plug_dir, Path::new("./my-plug/build/p.wasm"), vec![]);
  deep_cfg.toolchain = Some(PluginToolchain::Js);
  deep_cfg.wit_dir = Some("../deep-wit".into());
  let deep_res = resolve_plugin_builds(&shared_ws, &[deep_cfg], &BuildRunOptions::default()).unwrap();
  let deep_err = cordis_cli::validate_polyglot_plugin_source(&deep_res[0], deep_res[0].command_steps()).unwrap_err();
  assert!(deep_err.to_string().contains("maximum nesting depth"), "expected nesting depth error, got: {deep_err}");

  #[cfg(unix)]
  {
    // Escaping symlink inside explicit `wit_dir` (top-level and nested `deps/pkg/escape.wit`) is rejected.
    let outside_wit = dir.write_file("outside-secret/evil.wit", CANONICAL_CORDIS_PLUGIN_WIT);
    let esc_wit_dir = dir.create_dir("shared-ws/wit-with-escape");
    std::os::unix::fs::symlink(&outside_wit, esc_wit_dir.join("evil.wit")).unwrap();
    let mut esc_cfg = mk_build_cfg(Some("p-esc-wit"), &plug_dir, Path::new("./my-plug/build/p.wasm"), vec![]);
    esc_cfg.toolchain = Some(PluginToolchain::Js);
    esc_cfg.wit_dir = Some("../wit-with-escape".into());
    let esc_res = resolve_plugin_builds(&shared_ws, &[esc_cfg], &BuildRunOptions::default()).unwrap();
    let esc_err = cordis_cli::validate_polyglot_plugin_source(&esc_res[0], esc_res[0].command_steps()).unwrap_err();
    assert!(esc_err.to_string().contains("escapes"), "expected symlink escape error, got: {esc_err}");

    let nested_esc_dir = dir.create_dir("shared-ws/wit-nested-escape/deps/pkg");
    std::os::unix::fs::symlink(&outside_wit, nested_esc_dir.join("escape.wit")).unwrap();
    let mut nested_esc_cfg = mk_build_cfg(Some("p-nested-esc"), &plug_dir, Path::new("./my-plug/build/p.wasm"), vec![]);
    nested_esc_cfg.toolchain = Some(PluginToolchain::Js);
    nested_esc_cfg.wit_dir = Some("../wit-nested-escape".into());
    let nested_esc_res = resolve_plugin_builds(&shared_ws, &[nested_esc_cfg], &BuildRunOptions::default()).unwrap();
    let nested_esc_err = cordis_cli::validate_polyglot_plugin_source(&nested_esc_res[0], nested_esc_res[0].command_steps()).unwrap_err();
    assert!(nested_esc_err.to_string().contains("escapes"), "expected nested symlink escape error, got: {nested_esc_err}");

    // When `wit_dir` is omitted, nested symlink escape inside `<source_dir>/wit/deps/pkg/escape.wit` is also rejected.
    let omit_nested_plug = dir.create_dir("shared-ws/omit-nested-plug");
    let omit_deps = dir.create_dir("shared-ws/omit-nested-plug/wit/deps/pkg");
    std::os::unix::fs::symlink(&outside_wit, omit_deps.join("escape.wit")).unwrap();
    let mut omit_nested_cfg = mk_build_cfg(Some("p-omit-nested"), &omit_nested_plug, Path::new("./omit-nested-plug/build/p.wasm"), vec![]);
    omit_nested_cfg.toolchain = Some(PluginToolchain::Js);
    let omit_nested_res = resolve_plugin_builds(&shared_ws, &[omit_nested_cfg], &BuildRunOptions::default()).unwrap();
    let omit_nested_err = cordis_cli::validate_polyglot_plugin_source(&omit_nested_res[0], omit_nested_res[0].command_steps()).unwrap_err();
    assert!(omit_nested_err.to_string().contains("escapes plugin source directory"), "expected nested default wit escape error, got: {omit_nested_err}");

    // When `wit_dir` is omitted, strict `source_dir` confinement still rejects a `<source_dir>/wit` symlink escaping `source_dir`.
    let omit_plug = dir.create_dir("shared-ws/omit-plug");
    std::os::unix::fs::symlink(&shared_wit, omit_plug.join("wit")).unwrap();
    let mut omit_cfg = mk_build_cfg(Some("p-omit-wit"), &omit_plug, Path::new("./omit-plug/build/p.wasm"), vec![]);
    omit_cfg.toolchain = Some(PluginToolchain::Js);
    let omit_res = resolve_plugin_builds(&shared_ws, &[omit_cfg], &BuildRunOptions::default()).unwrap();
    let omit_err = cordis_cli::validate_polyglot_plugin_source(&omit_res[0], omit_res[0].command_steps()).unwrap_err();
    assert!(omit_err.to_string().contains("escapes plugin source directory"), "expected strict confinement error when wit_dir omitted, got: {omit_err}");
  }

  // 4. `cordis doctor` on all 6 migrated polyglot examples produces zero shell/make wrapper warnings.
  let root = repo_root();
  let empty_env = BTreeMap::from([("PATH".into(), String::new())]);
  for ex in ["wasm-plugin-c", "wasm-plugin-cpp", "wasm-plugin-go", "wasm-plugin-js", "wasm-plugin-ts", "wasm-plugin-python"] {
    let ex_cfg = root.join(format!("examples/{ex}/cordis.yml"));
    let rep = run_doctor(&DoctorOptions { path: ps(&ex_cfg), env: no_env_opts(), ..Default::default() }, Some(&empty_env), None);
    let tc_checks: Vec<_> = rep.checks.iter().filter(|c| c.name.starts_with("toolchain:")).collect();
    assert!(!tc_checks.is_empty(), "expected toolchain check for {ex}");
    for chk in tc_checks {
      assert_ne!(chk.status, CheckStatus::Warn, "migrated example {ex} must not trigger wrapper warning: {chk:?}");
    }
  }

  // 5. End-to-end `cordis build` with `wit_dir: ../wit` inside workspace root passes `--wit ../wit` to local `jco` and produces `.wasm`.
  #[cfg(unix)]
  {
    let e2e_root = dir.create_dir("e2e-wit-dir");
    std::fs::create_dir_all(e2e_root.join("wit")).unwrap();
    wr(e2e_root.join("wit/plugin.wit"), CANONICAL_CORDIS_PLUGIN_WIT);
    let js_plug = e2e_root.join("plugin-js");
    std::fs::create_dir_all(&js_plug).unwrap();
    write_exec(&js_plug.join("node_modules/.bin/jco"), "#!/bin/sh\nprintf '%s\\n' \"$*\" > jco-args.log\nprintf '\\000asm\\015\\000\\001\\000' > build/plugin.wasm\n");
    let e2e_cfg = e2e_root.join("cordis.yml");
    wr(&e2e_cfg, "- id: js-shared-wit\n  name: ./plugin-js/build/plugin.wasm\n  source: ./plugin-js\n  toolchain: js\n  wit_dir: ../wit\n");
    let out = Command::new(env!("CARGO_BIN_EXE_cordis")).args(["build", &ps(&e2e_cfg)]).env("PATH", "").env_remove("VIRTUAL_ENV").output().unwrap();
    assert!(out.status.success(), "JS build with wit_dir: ../wit failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(std::fs::read(js_plug.join("build/plugin.wasm")).unwrap(), VALID_COMPONENT_WASM);
    let jco_args = rd(js_plug.join("jco-args.log"));
    assert!(jco_args.contains("--wit ../wit"), "expected `--wit ../wit` in jco args, got: {jco_args}");
  }
}

#[cfg(unix)]
crate::common::mt_test!(run_build_watch_loop_rebuilds_plugins_sharing_external_wit_dir_and_filters_non_wit, async {
  let dir = TestProject::new("build-watch-shared-wit");
  let _ = dir.create_dir("wit");
  let _ = dir.create_dir("plug-a");
  let _ = dir.create_dir("plug-b");
  let stub_wasm = dir.write_file("stub.wasm", VALID_COMPONENT_WASM);
  let wit_file = dir.write_file("wit/plugin.wit", CANONICAL_CORDIS_PLUGIN_WIT);
  let non_wit_file = dir.write_file("wit/README.md", "notes\n");
  let count_a = dir.join("a.count");
  let count_b = dir.join("b.count");
  let out_a = dir.join("plug-a.wasm");
  let out_b = dir.join("plug-b.wasm");
  let cfg_path = dir.write_file(
    "cordis.yml",
    format!(
      "builds:\n  - id: plug-a\n    source: ./plug-a\n    wit_dir: ../wit\n    output: ./plug-a.wasm\n    build: [sh, -c, \"cp '{}' '{}' && printf x >> '{}'\"]\n  - id: plug-b\n    source: ./plug-b\n    wit_dir: ../wit\n    output: ./plug-b.wasm\n    build: [sh, -c, \"cp '{}' '{}' && printf x >> '{}'\"]\n",
      stub_wasm.display(),
      out_a.display(),
      count_a.display(),
      stub_wasm.display(),
      out_b.display(),
      count_b.display()
    ),
  );

  let opts = BuildOptions { path: ps(&cfg_path), watch: true, env: no_env_opts(), ..Default::default() };
  let (shut_tx, shut_rx) = tokio::sync::oneshot::channel::<()>();
  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
  let handle = tokio::spawn(async move {
    run_build(&opts, BuildExec { process_env: Some(&BTreeMap::new()), ready: Some(ready_tx), ..Default::default() }, async move {
      let _ = shut_rx.await;
    })
    .await
  });
  let count = |p: &Path| std::fs::read(p).map(|b| b.len()).unwrap_or(0);
  assert!(wait_dir_until(dir.path(), Duration::from_secs(6), || count(&count_a) >= 1 && count(&count_b) >= 1).await, "initial build should run for both plugins");
  tokio::time::timeout(Duration::from_secs(6), ready_rx).await.expect("watch loop should become ready before timeout").expect("watch ready channel closed prematurely");
  // Editing a non-.wit file in the shared external wit_dir followed by a .wit edit must only rebuild once per plugin.
  wr(&non_wit_file, "notes v2\n");
  wr(&wit_file, format!("{CANONICAL_CORDIS_PLUGIN_WIT}\n// v2\n"));
  assert!(
    wait_dir_until(dir.path(), Duration::from_secs(6), || count(&count_a) >= 2 && count(&count_b) >= 2).await,
    "editing external shared .wit file must trigger rebuild for both referencing plugins"
  );
  assert_eq!((count(&count_a), count(&count_b)), (2, 2), "non-.wit edit in external wit_dir must be ignored while .wit edit fans out to both plugins");
  let _ = shut_tx.send(());
  assert_eq!(tokio::time::timeout(Duration::from_secs(5), handle).await.unwrap().unwrap().unwrap(), 0);
});

#[cfg(unix)]
#[tokio::test]
async fn build_unselected_preflight_uses_fallback_plugin_name_for_tuf_delegation() {
  use cordis_integrity::{KeyRoles, MlDsa65Keypair, PathDelegation, TrustStore};
  let dir = TestProject::new("build-unselected-tuf-fallback");
  let _ = dir.create_dir("plug-a");
  let _ = dir.create_dir("plug-b");
  let stub_wasm = dir.write_file("stub.wasm", VALID_COMPONENT_WASM);
  let out_a = dir.join("plug-a.wasm");
  let out_b = dir.join("plug-b.wasm");
  wr(&out_b, VALID_COMPONENT_WASM);

  let kp = MlDsa65Keypair::generate().unwrap();
  let sk_path = dir.join("plug-b.sk");
  wr(&sk_path, kp.secret_key().try_to_bytes().unwrap());
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&sk_path, std::fs::Permissions::from_mode(0o600)).unwrap();
  }
  run_sign_wasm(&SignWasmOptions { wasm_path: ps(&out_b), secret_key_path: ps(&sk_path), plugin_name: Some("plug-b".into()), ..Default::default() }).unwrap();

  let mut store = TrustStore::new();
  store.insert_with_roles(kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  store
    .add_delegation(PathDelegation {
      name: "plug-b-only".into(),
      roles: KeyRoles::WASM_PLUGIN,
      key_ids: vec![kp.public_key().key_id()],
      path_patterns: vec!["plug-b".into()],
      path_hash_prefixes: vec![],
      terminating: true,
    })
    .unwrap();
  let store_path = dir.join("trust.store");
  wr(&store_path, store.to_postcard().unwrap());

  let cfg_path = dir.write_file(
    "cordis.yml",
    format!(
      "builds:\n  - id: plug-a\n    source: ./plug-a\n    output: ./plug-a.wasm\n    build: [cp, '{}', '{}']\n  - id: plug-b\n    source: ./plug-b\n    output: ./plug-b.wasm\n    build: [cp, '{}', '{}']\n",
      stub_wasm.display(),
      out_a.display(),
      stub_wasm.display(),
      out_b.display()
    ),
  );
  let opts = BuildOptions { path: ps(&cfg_path), plugins: vec!["plug-a".into()], trust_keys: vec![ps(&store_path)], env: no_env_opts(), ..Default::default() };
  let code = run_build(&opts, BuildExec { process_env: Some(&BTreeMap::new()), ..Default::default() }, std::future::pending()).await.unwrap();
  assert_eq!(code, 0, "unselected plugin preflight must resolve fallback plugin name for TUF delegation");
}
