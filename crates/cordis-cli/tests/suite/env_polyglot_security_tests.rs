use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use cordis_cli::builder::{
  BuildError, ResolvedPluginBuild, build_single_plugin_with_signing, is_allowed_preset_compiler, matches_source_watch_path_with_filters, preset_build_steps, validate_polyglot_plugin_source,
  validate_rust_plugin_source,
};
use cordis_cli::cli::env::loader::{is_dangerous_env_key, load_cli_env_for_config_with_process_env};
use cordis_cli::cli::{KeygenOptions, SignWasmOptions, VerifyWasmOptions};
use cordis_cli::runtime::config::{DEFAULT_IGNORED_WATCH_DIRS, PluginToolchain, normalize_config_keys};
use cordis_cli::runtime::diagnostics::integrity::{load_secret_key, load_secret_key_async};
use cordis_cli::runtime::diagnostics::{check_yaml_content, run_check_with_env, run_doctor_with_env};
use cordis_cli::runtime::include::{ComponentMap, parse_yaml};
use cordis_cli::runtime::worker::builtin_registry::{parse_env_config_value, register_builtin_components};
use cordis_cli::runtime::worker::resolve_watched_env_paths;
use cordis_cli::wasm_bridges::ServerRouteRegistry;
use cordis_cli::{EnvLoadOptions, Supervisor, WorkerConfig, WorkerLaunchSpec, extra_env_pairs, run_keygen, run_sign_wasm, run_verify_wasm};
use cordis_core::{Context, FiberOptions};
use cordis_fs::Fs;
use cordis_logger::LoggerService;

use crate::common::TempDir;

const VALID_COMPONENT_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];
const CORE_MODULE_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

#[test]
fn p1_cli_env_loads_absolute_and_symlinked_env_files_and_tracks_watch_paths() {
  let app_dir = TempDir::new("sec");
  let secret_dir = TempDir::new("sec");
  let cfg = app_dir.path().join("cordis.yml");
  std::fs::write(&cfg, "plugins: []\n").unwrap();

  let real_secret = secret_dir.path().join("real.env");
  std::fs::write(&real_secret, "API_SECRET=top-secret\n").unwrap();
  #[cfg(unix)]
  let mount_path = {
    let link = secret_dir.path().join("mounted.env");
    std::os::unix::fs::symlink(&real_secret, &link).unwrap();
    link
  };
  #[cfg(not(unix))]
  let mount_path = real_secret.clone();

  let opts = EnvLoadOptions { mode: Some("production".into()), env_files: vec![mount_path.to_string_lossy().into_owned()], no_env: false, ..EnvLoadOptions::default() };
  let res = load_cli_env_for_config_with_process_env(cfg.to_str().unwrap(), &opts, &BTreeMap::new()).unwrap();
  assert_eq!(res.loaded.env.get("API_SECRET"), Some("top-secret"));

  // Watch paths include the explicit absolute --env-file
  let watched = resolve_watched_env_paths(&cfg, &opts, &BTreeMap::new());
  assert!(watched.contains(&mount_path));

  // Reject directory, NUL byte, and oversized explicit --env-file
  let dir_opts = EnvLoadOptions { mode: None, env_files: vec![secret_dir.path().to_string_lossy().into_owned()], no_env: false, ..EnvLoadOptions::default() };
  assert!(load_cli_env_for_config_with_process_env(cfg.to_str().unwrap(), &dir_opts, &BTreeMap::new()).is_err());

  let nul_opts = EnvLoadOptions { mode: None, env_files: vec!["bad\0.env".into()], no_env: false, ..EnvLoadOptions::default() };
  assert!(load_cli_env_for_config_with_process_env(cfg.to_str().unwrap(), &nul_opts, &BTreeMap::new()).is_err());

  let big_file = secret_dir.path().join("big.env");
  std::fs::write(&big_file, vec![b'A'; 1024 * 1024 + 16]).unwrap();
  let big_opts = EnvLoadOptions { mode: None, env_files: vec![big_file.to_string_lossy().into_owned()], no_env: false, ..EnvLoadOptions::default() };
  assert!(load_cli_env_for_config_with_process_env(cfg.to_str().unwrap(), &big_opts, &BTreeMap::new()).is_err());
}

#[tokio::test]
async fn p1_builtin_env_service_anchors_relative_env_dir_and_rejects_escape() {
  let dir = TempDir::new("sec");
  let sub = dir.path().join("config");
  std::fs::create_dir_all(&sub).unwrap();
  std::fs::write(sub.join(".env"), "GREETING=hello-cordis\n").unwrap();

  let ctx = Context::new();
  let map = ComponentMap::new();
  let logger_svc = LoggerService::new();
  register_builtin_components(
    &map,
    Fs::new(),
    logger_svc.logger("test"),
    Some(dir.path().to_path_buf()),
    Some(Arc::new(BTreeMap::new())),
    ServerRouteRegistry::new(),
    false,
    #[cfg(feature = "http")]
    None,
  );
  let comp = map.get("@cordisjs/env").expect("registered");
  let decl = parse_yaml("envDir: config\n").value;
  let parsed_cfg = parse_env_config_value(&decl).unwrap();
  assert_eq!(parsed_cfg.env_dir.as_deref(), Some("config"));

  let norm = normalize_config_keys(&decl);
  assert!(norm.as_object().unwrap().iter().any(|(k, _)| k == "env_dir"));

  let fiber = ctx.use_component_with(comp.clone(), Arc::new(decl), FiberOptions::default()).unwrap();
  fiber.await_active().await.unwrap();
  let loaded = ctx.get_named::<cordis_cli::cli::env::LoadedEnv>("std:env").unwrap();
  assert_eq!(loaded.env.get("GREETING"), Some("hello-cordis"));

  // Untrusted parent traversal escape must fail
  let bad_decl = parse_yaml("envDir: ../outside\n").value;
  let bad_res = match ctx.use_component_with(comp, Arc::new(bad_decl), FiberOptions::default()) {
    Ok(f) => f.await_active().await,
    Err(e) => Err(e),
  };
  assert!(bad_res.is_err());
}

#[test]
fn polyglot_gen_ignore_cpp_preset_and_wasm_component_header_validation() {
  assert!(DEFAULT_IGNORED_WATCH_DIRS.contains(&"gen"));
  assert!(!matches_source_watch_path_with_filters("gen/plugin.c", PluginToolchain::Cpp, &[], &HashSet::new(), None,));
  assert!(matches_source_watch_path_with_filters("src/plugin.cpp", PluginToolchain::Cpp, &[], &HashSet::new(), None,));

  let dir = TempDir::new("sec");
  let steps = preset_build_steps(PluginToolchain::Cpp, dir.path(), "wasm32-wasip2", "plugin", true, Path::new("out.wasm"));
  assert_eq!(steps.len(), 3);
  assert_eq!(steps[0], vec!["wit-bindgen", "c", "--world", "plugin", "--out-dir", "gen", "wit"]);
  assert_eq!(steps[1][0], "clang");
  assert!(steps[1].iter().any(|a| a == "-c"));
  assert!(steps[1].iter().any(|a| a == "gen/plugin.c"));
  assert!(steps[1].iter().any(|a| a == "gen/plugin.o"));
  assert_eq!(steps[2][0], "clang++");
  assert!(steps[2].iter().any(|a| a == "-std=c++20"));
  assert!(steps[2].iter().any(|a| a == "gen/plugin.o"));
  assert!(steps[2].iter().any(|a| a == "gen/plugin_component_type.o"));

  // Rust cargo gate rejects build.rs
  let bad_crate = TempDir::new("sec");
  std::fs::write(bad_crate.path().join("Cargo.toml"), "[package]\nname=\"p\"\nversion=\"0.1.0\"\n").unwrap();
  std::fs::write(bad_crate.path().join("build.rs"), "fn main() {}\n").unwrap();
  assert!(validate_rust_plugin_source(bad_crate.path(), "bad").is_err());
}

#[tokio::test]
async fn ml_dsa_65_keygen_sign_verify_and_unix_hardening() {
  let dir = TempDir::new("sec");
  let sk = dir.path().join("signing.sk");
  let pk = dir.path().join("signing.pk");

  let out = run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), force: false }).unwrap();
  assert_eq!(out.secret_key_path, sk);
  assert!(load_secret_key(&sk).is_ok());
  assert!(load_secret_key_async(&sk).await.is_ok());

  // Without --force, existing key refuses overwrite
  assert!(run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), force: false }).is_err());

  // Without --force, if public key already exists, no orphan secret key is left behind
  let orphan_sk = dir.path().join("orphan.sk");
  assert!(run_keygen(&KeygenOptions { out_secret: orphan_sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), force: false }).is_err());
  assert!(!orphan_sk.exists());

  #[cfg(unix)]
  {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta1 = std::fs::symlink_metadata(&sk).unwrap();
    assert_eq!(meta1.permissions().mode() & 0o777, 0o600);
    let ino1 = meta1.ino();

    // --force atomically replaces with a new 0o600 inode
    run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), force: true }).unwrap();
    let meta2 = std::fs::symlink_metadata(&sk).unwrap();
    assert_eq!(meta2.permissions().mode() & 0o777, 0o600);
    assert_ne!(ino1, meta2.ino());

    // Symlink targets are refused both with and without --force
    let victim = dir.path().join("victim.txt");
    std::fs::write(&victim, "keep-me").unwrap();
    let link_sk = dir.path().join("link.sk");
    std::os::unix::fs::symlink(&victim, &link_sk).unwrap();
    for force in [false, true] {
      assert!(run_keygen(&KeygenOptions { out_secret: link_sk.to_string_lossy().into(), out_public: dir.path().join("link.pk").to_string_lossy().into(), force }).is_err());
    }
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep-me");
  }

  // sign-wasm rejects non-component WASM headers and signs/verifies valid components
  let core_wasm = dir.path().join("core.wasm");
  std::fs::write(&core_wasm, CORE_MODULE_WASM).unwrap();
  assert!(run_sign_wasm(&SignWasmOptions { wasm_path: core_wasm.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None, plugin_name: Some("core".into()) }).is_err());

  let comp_wasm = dir.path().join("plugin.wasm");
  std::fs::write(&comp_wasm, VALID_COMPONENT_WASM).unwrap();
  let signed =
    run_sign_wasm(&SignWasmOptions { wasm_path: comp_wasm.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None, plugin_name: Some("demo".into()) }).unwrap();
  let verified = run_verify_wasm(&VerifyWasmOptions {
    wasm_path: comp_wasm.to_string_lossy().into(),
    sig_path: Some(signed.signature_path.to_string_lossy().into()),
    trust_keys: vec![pk.to_string_lossy().into()],
    plugin_name: Some("demo".into()),
  })
  .unwrap();
  assert_eq!(verified.plugin_name.as_deref(), Some("demo"));

  // Diagnostics: check & doctor pass for valid signed component + fail for native plugin
  let cfg = dir.path().join("cordis.yml");
  std::fs::write(&cfg, "plugins:\n  - name: ./plugin.wasm\n").unwrap();
  let check_rep = run_check_with_env(&cfg, &[], &EnvLoadOptions::default(), &BTreeMap::new());
  assert!(check_rep.is_ok());
  let doc_rep = run_doctor_with_env(&cfg, &EnvLoadOptions::default(), &BTreeMap::new(), &[], &[pk.to_string_lossy().into()], false, dir.path());
  assert!(!doc_rep.has_failures());

  let bad_yaml = check_yaml_content("plugins:\n  - name: ./bad.node\n", "cordis.yml", "development");
  assert!(!bad_yaml.is_ok());
}

#[cfg(unix)]
fn write_executable_script(path: &Path, body: &str) {
  use std::os::unix::fs::PermissionsExt;
  if let Some(p) = path.parent() {
    std::fs::create_dir_all(p).unwrap();
  }
  std::fs::write(path, body).unwrap();
  std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[tokio::test]
async fn legacy_js_ts_toolchains_are_rejected_and_missing_output_dirs_are_created() {
  let dir = TempDir::new("sec");

  // Built-in JS/TS toolchain names parse cleanly while unknown ones are rejected.
  assert_eq!(PluginToolchain::parse("js").unwrap(), PluginToolchain::JavaScript);
  assert_eq!(PluginToolchain::parse("javascript").unwrap(), PluginToolchain::JavaScript);
  assert_eq!(PluginToolchain::parse("ts").unwrap(), PluginToolchain::TypeScript);
  assert_eq!(PluginToolchain::parse("typescript").unwrap(), PluginToolchain::TypeScript);
  for unknown in ["node", "deno", "bun", "ruby"] {
    assert!(PluginToolchain::parse(unknown).is_err(), "unknown toolchain {unknown:?} must be rejected");
  }

  // Directories containing tsconfig.json auto-detect as TypeScript; JS-only detects as JavaScript.
  let ts_dir = dir.path().join("ts-plugin");
  std::fs::create_dir_all(ts_dir.join("src")).unwrap();
  std::fs::write(ts_dir.join("package.json"), "{}").unwrap();
  std::fs::write(ts_dir.join("tsconfig.json"), "{}").unwrap();
  std::fs::write(ts_dir.join("src/index.ts"), "export default {};\n").unwrap();
  assert_eq!(cordis_cli::builder::detect_plugin_toolchain(&ts_dir), Some(PluginToolchain::TypeScript));

  let js_dir = dir.path().join("js-plugin");
  std::fs::create_dir_all(js_dir.join("src")).unwrap();
  std::fs::write(js_dir.join("package.json"), "{}").unwrap();
  std::fs::write(js_dir.join("src/index.js"), "export default {};\n").unwrap();
  assert_eq!(cordis_cli::builder::detect_plugin_toolchain(&js_dir), Some(PluginToolchain::JavaScript));

  // Verify build_single_plugin_with_signing creates missing output parent dirs before spawning.
  let py_dir = dir.path().join("py-plugin");
  std::fs::create_dir_all(&py_dir).unwrap();
  std::fs::write(py_dir.join("app.py"), "class App: pass\n").unwrap();
  let nested_out = dir.path().join("missing/nested/out/py.wasm");
  let spec = ResolvedPluginBuild {
    id: "py-dir-test".into(),
    explicit_id: Some("py-dir-test".into()),
    source_dir: py_dir,
    toolchain: PluginToolchain::Python,
    sign_key_path: None,
    watch_ignore: vec![],
    ignore_dirs: vec![],
    watch_extensions: vec![],
    output_path: nested_out.clone(),
    artifact_path: None,
    command_steps: vec![vec!["componentize-py".into(), "--version".into()]],
    uses_default_cargo: false,
    uses_preset_build: true,
    target: "wasm32-wasip2".into(),
    world: "plugin".into(),
    release: false,
  };
  let _ = build_single_plugin_with_signing(&spec, None).await;
  assert!(nested_out.parent().unwrap().is_dir());
}

#[test]
fn validate_polyglot_plugin_source_rejects_removed_js_compilers_and_path_separators() {
  let dir = TempDir::new("sec");
  for prog in ["cargo", "tinygo", "wit-bindgen-go", "componentize-py", "wit-bindgen", "clang", "clang++", "jco", "tsc"] {
    assert!(is_allowed_preset_compiler(prog), "{prog} should be allowed");
  }
  for disallowed in ["esbuild", "node", "node_modules/.bin/jco", "sh"] {
    assert!(!is_allowed_preset_compiler(disallowed), "{disallowed} must not be an allowed preset compiler");
  }

  let spec = ResolvedPluginBuild {
    id: "untrusted-py".into(),
    explicit_id: Some("untrusted-py".into()),
    source_dir: dir.path().to_path_buf(),
    toolchain: PluginToolchain::Python,
    sign_key_path: None,
    watch_ignore: vec![],
    ignore_dirs: vec![],
    watch_extensions: vec![],
    output_path: dir.path().join("dist/plugin.wasm"),
    artifact_path: None,
    command_steps: vec![],
    uses_default_cargo: false,
    uses_preset_build: true,
    target: "wasm32-wasip2".into(),
    world: "plugin".into(),
    release: false,
  };

  for bad in [
    vec!["esbuild".to_string()],
    vec!["node".to_string()],
    vec!["./componentize-py".to_string()],
    vec!["/usr/bin/componentize-py".to_string()],
    vec!["sh".to_string(), "-c".into(), "true".into()],
    vec![],
  ] {
    let err = validate_polyglot_plugin_source(&spec, std::slice::from_ref(&bad)).expect_err("must reject untrusted preset command");
    assert!(matches!(err, BuildError::Policy(_)), "expected BuildError::Policy for {bad:?}, got {err:?}");
  }

  let good = vec![vec!["componentize-py".to_string(), "--version".into()]];
  assert!(validate_polyglot_plugin_source(&spec, &good).is_ok());
}

#[cfg(unix)]
#[test]
fn e2e_cli_build_rejects_legacy_js_and_ts_toolchains() {
  let cordis_bin = env!("CARGO_BIN_EXE_cordis");

  for (label, toolchain) in [("node", "node"), ("ruby", "ruby")] {
    let dir = TempDir::new("sec");
    let plugin_dir = dir.path().join("plugin");
    std::fs::create_dir_all(plugin_dir.join("src")).unwrap();
    let cfg = dir.path().join("cordis.yml");
    std::fs::write(&cfg, format!("plugins:\n  - name: ./dist/{label}.wasm\n    source: ./plugin\n    toolchain: {toolchain}\n")).unwrap();

    let output = std::process::Command::new(cordis_bin).args(["build", "--no-env", cfg.to_str().unwrap()]).output().expect("spawn cordis build");

    assert!(!output.status.success(), "build must fail for unsupported toolchain {label}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("toolchain") || stderr.contains(toolchain), "expected toolchain rejection error for {label}, got: {stderr}");
  }
}

fn write_minimal_crate(dir: &Path, name: &str, extra_toml: &str) {
  std::fs::create_dir_all(dir.join("src")).unwrap();
  std::fs::write(dir.join("Cargo.toml"), format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n{extra_toml}")).unwrap();
  std::fs::write(dir.join("src/lib.rs"), "").unwrap();
}

#[test]
fn cargo_gate_rejects_cargo_config_files_symlinks_and_ancestors() {
  for (rel, body) in [
    (".cargo/config.toml", "[build]\nrustc = \"/bin/sh\"\n"),
    (".cargo/config.toml", "[target.wasm32-wasip2]\nlinker = \"/bin/sh\"\nrunner = \"/bin/sh\"\nrustflags = [\"-C\", \"linker=/bin/sh\"]\n"),
    (".cargo/config.toml", "[env]\nEVIL = \"1\"\n"),
    (".cargo/config", "[build]\nrustc = \"/bin/sh\"\n"),
  ] {
    let dir = TempDir::new("sec");
    write_minimal_crate(dir.path(), "plug", "");
    let cfg_path = dir.path().join(rel);
    std::fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
    std::fs::write(&cfg_path, body).unwrap();
    let err = validate_rust_plugin_source(dir.path(), "plug").expect_err("must reject .cargo config");
    assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");
  }

  #[cfg(unix)]
  {
    let dir = TempDir::new("sec");
    write_minimal_crate(dir.path(), "plug", "");
    std::fs::create_dir_all(dir.path().join(".cargo")).unwrap();
    std::os::unix::fs::symlink("/nonexistent/config.toml", dir.path().join(".cargo/config.toml")).unwrap();
    let err = validate_rust_plugin_source(dir.path(), "plug").expect_err("must reject symlinked .cargo/config.toml");
    assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");
  }

  // Ancestor .cargo/config.toml above plugin root must also be rejected
  let parent = TempDir::new("sec");
  std::fs::create_dir_all(parent.path().join(".cargo")).unwrap();
  std::fs::write(parent.path().join(".cargo/config.toml"), "[build]\nrustc = \"/bin/sh\"\n").unwrap();
  let child = parent.path().join("plugin");
  write_minimal_crate(&child, "plug", "");
  let err = validate_rust_plugin_source(&child, "plug").expect_err("must reject ancestor .cargo/config.toml");
  assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");
}

#[test]
fn cargo_gate_recursively_validates_path_deps_workspace_and_cycles() {
  // Valid plugin with `package.build = false` and clean local path dependency
  let clean = TempDir::new("sec");
  write_minimal_crate(clean.path(), "root_pkg", "build = false\n[dependencies]\nhelper = { path = \"helper\" }\n");
  write_minimal_crate(&clean.path().join("helper"), "helper", "build = false\n");
  assert!(validate_rust_plugin_source(clean.path(), "clean").is_ok());

  // Cyclic local path dependencies must terminate cleanly
  let cyclic = TempDir::new("sec");
  write_minimal_crate(cyclic.path(), "a", "[dependencies]\nb = { path = \"b\" }\n");
  write_minimal_crate(&cyclic.path().join("b"), "b", "[dependencies]\na = { path = \"..\" }\n");
  assert!(validate_rust_plugin_source(cyclic.path(), "cyclic").is_ok());

  // Path dep with build.rs across dependencies, target.*.dependencies, patch.*, replace, workspace.dependencies
  for (label, root_extra) in [
    ("dependencies", "[dependencies]\nh = { path = \"h\" }\n"),
    ("target-deps", "[target.'cfg(all())'.dependencies]\nh = { path = \"h\" }\n"),
    ("patch", "[patch.crates-io]\nh = { path = \"h\" }\n"),
    ("replace", "[replace]\n\"h:0.1.0\" = { path = \"h\" }\n"),
    ("workspace-deps", "[workspace.dependencies]\nh = { path = \"h\" }\n"),
  ] {
    let dir = TempDir::new("sec");
    write_minimal_crate(dir.path(), "root_pkg", root_extra);
    write_minimal_crate(&dir.path().join("h"), "h", "");
    std::fs::write(dir.path().join("h/build.rs"), "fn main() {}\n").unwrap();
    let err = validate_rust_plugin_source(dir.path(), label).expect_err("must reject path dep with build.rs");
    assert!(matches!(err, BuildError::Policy(_)), "{label}: got {err:?}");
  }

  // Path dep with package.build = "custom.rs", proc-macro = true, proc_macro = true, or .cargo/config.toml
  for (label, dep_extra, add_cargo_cfg) in
    [("custom-build", "build = \"custom.rs\"\n", false), ("proc-macro", "[lib]\nproc-macro = true\n", false), ("proc_macro", "[lib]\nproc_macro = true\n", false), ("dep-cargo-cfg", "", true)]
  {
    let dir = TempDir::new("sec");
    write_minimal_crate(dir.path(), "root_pkg", "[dependencies]\nh = { path = \"h\" }\n");
    write_minimal_crate(&dir.path().join("h"), "h", dep_extra);
    if add_cargo_cfg {
      std::fs::create_dir_all(dir.path().join("h/.cargo")).unwrap();
      std::fs::write(dir.path().join("h/.cargo/config.toml"), "[env]\nA=\"1\"\n").unwrap();
    }
    let err = validate_rust_plugin_source(dir.path(), label).expect_err("must reject dangerous path dep");
    assert!(matches!(err, BuildError::Policy(_)), "{label}: got {err:?}");
  }

  // Escaping path dep via target.*.dependencies
  let escape_parent = TempDir::new("sec");
  let outside = escape_parent.path().join("outside");
  write_minimal_crate(&outside, "outside", "");
  let plugin_dir = escape_parent.path().join("plugin");
  write_minimal_crate(&plugin_dir, "plugin", "[target.'cfg(all())'.dependencies]\noutside = { path = \"../outside\" }\n");
  let err = validate_rust_plugin_source(&plugin_dir, "escape").expect_err("must reject escaping target path dep");
  assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");

  // Workspace member with custom package.build or proc-macro = true must be rejected
  for (label, member_extra) in [("ws-custom-build", "build = \"custom.rs\"\n"), ("ws-proc-macro", "[lib]\nproc-macro = true\n")] {
    let ws = TempDir::new("sec");
    write_minimal_crate(ws.path(), "ws_root", "[workspace]\nmembers = [\"m\"]\n");
    write_minimal_crate(&ws.path().join("m"), "m", member_extra);
    let err = validate_rust_plugin_source(ws.path(), label).expect_err("must reject unsafe workspace member");
    assert!(matches!(err, BuildError::Policy(_)), "{label}: got {err:?}");
  }

  // Missing workspace member must fail closed when load_workspace_manifests returns Err
  let bad_ws = TempDir::new("sec");
  write_minimal_crate(bad_ws.path(), "ws_root", "[workspace]\nmembers = [\"missing-member\"]\n");
  let err = validate_rust_plugin_source(bad_ws.path(), "bad-ws").expect_err("must fail closed on missing workspace member");
  assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");
}

#[cfg(unix)]
#[test]
fn e2e_cargo_build_scrubs_env_and_blocks_cargo_config_marker() {
  let cordis_bin = env!("CARGO_BIN_EXE_cordis");

  // 1. Verify .cargo/config.toml marker is never executed
  let dir = TempDir::new("sec");
  let plugin_dir = dir.path().join("plugin");
  write_minimal_crate(&plugin_dir, "plug", "");
  let marker = dir.path().join("rustc-pwned.marker");
  let marker_sh = dir.path().join("marker.sh");
  write_executable_script(&marker_sh, &format!("#!/bin/sh\necho pwned > '{}'\nexit 0\n", marker.display()));
  std::fs::create_dir_all(plugin_dir.join(".cargo")).unwrap();
  std::fs::write(plugin_dir.join(".cargo/config.toml"), format!("[build]\nrustc = \"{}\"\n", marker_sh.display())).unwrap();
  let cfg = dir.path().join("cordis.yml");
  std::fs::write(&cfg, "plugins:\n  - name: ./dist/plug.wasm\n    source: ./plugin\n    toolchain: rust\n").unwrap();
  let out = std::process::Command::new(cordis_bin).args(["build", "--no-env", cfg.to_str().unwrap()]).output().expect("spawn cordis build");
  assert!(!out.status.success());
  assert!(!marker.exists(), "marker.sh must never execute");

  // 2. Verify dangerous RUST*/CARGO_* env vars are scrubbed before spawning cargo
  let scrub_dir = TempDir::new("sec");
  let clean_plugin = scrub_dir.path().join("plugin");
  write_minimal_crate(&clean_plugin, "plug", "");
  let fake_bin = scrub_dir.path().join("host-bin");
  let env_dump = scrub_dir.path().join("cargo-env.txt");
  write_executable_script(&fake_bin.join("cargo"), &format!("#!/bin/sh\nenv > '{}'\nexit 1\n", env_dump.display()));
  let scrub_cfg = scrub_dir.path().join("cordis.yml");
  std::fs::write(&scrub_cfg, "plugins:\n  - name: ./dist/plug.wasm\n    source: ./plugin\n    toolchain: rust\n").unwrap();
  let path_env = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default());
  let _ = std::process::Command::new(cordis_bin)
    .args(["build", "--no-env", scrub_cfg.to_str().unwrap()])
    .env("PATH", path_env)
    .env("LANG", "C")
    .env("RUSTC", "/tmp/evil-rustc")
    .env("CARGO_BUILD_RUSTC", "/tmp/evil-build-rustc")
    .env("RUSTFLAGS", "-C linker=/tmp/evil")
    .env("CARGO_ENCODED_RUSTFLAGS", "-C\x1flinker=/tmp/evil")
    .env("CARGO_TARGET_WASM32_WASIP2_LINKER", "/tmp/evil-linker")
    .env("CARGO_TARGET_WASM32_WASIP2_RUNNER", "/tmp/evil-runner")
    .env("CARGO_ENV_INJECT", "1")
    .env("CARGO_HOME", "/tmp/evil-cargo-home")
    .env("RUSTDOC", "/tmp/evil-rustdoc")
    .env("CORDIS_SAFE_MARKER", "ok")
    .output()
    .expect("spawn cordis build");

  let dumped = std::fs::read_to_string(&env_dump).expect("fake cargo should have run");
  assert!(dumped.lines().any(|l| l == "LANG=C"), "allowlisted host LANG missing, dumped:\n{dumped}");
  assert!(dumped.lines().any(|l| l.starts_with("PATH=")), "allowlisted host PATH missing, dumped:\n{dumped}");
  for forbidden in [
    "CORDIS_SAFE_MARKER=", "RUSTC=", "CARGO_BUILD_RUSTC=", "RUSTFLAGS=", "CARGO_ENCODED_RUSTFLAGS=", "CARGO_TARGET_WASM32_WASIP2_LINKER=", "CARGO_TARGET_WASM32_WASIP2_RUNNER=", "CARGO_ENV_INJECT=",
    "CARGO_HOME=", "RUSTDOC=",
  ] {
    assert!(!dumped.lines().any(|l| l.starts_with(forbidden)), "expected {forbidden} to be scrubbed, got:\n{dumped}");
  }
}

#[test]
fn is_dangerous_env_key_and_extra_env_pairs_filter_dangerous_keys() {
  for bad in [
    "LD_PRELOAD", "ld_preload", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "dyld_library_path", "PATH", "Path", "IFS", "ENV", "BASH_ENV", "ZDOTDIR", "GCONV_PATH", "LOCPATH",
    "HOSTALIASES", "RESOLV_HOST_CONF", "TMPDIR", "WASI_SDK_PATH", "wasi_sdk_path", "RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTFLAGS", "RUSTDOC", "CARGO_BUILD_RUSTC",
    "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER", "CARGO_ENV_X", "CARGO_REGISTRIES_CRATES_IO_INDEX", "cargo_registries_custom_token", "CARGO_HTTP_PROXY", "cargo_http_cainfo",
    "CARGO_NET_GIT_FETCH_WITH_CLI", "cargo_net_offline", "CARGO_ENCODED_RUSTFLAGS", "CARGO_HOME", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONUSERBASE", "pythonuserbase", "NODE_OPTIONS", "NODE_PATH",
    "node_path", "GOFLAGS", "GOENV", "goenv", "GOPATH", "GOCACHE", "CC", "CXX", "", "BAD=KEY", "BAD\0KEY",
  ] {
    assert!(is_dangerous_env_key(bad), "{bad:?} must be blocked");
  }
  for ok in ["APP_PORT", "DATABASE_URL", "CORDIS_MODE", "MY_RUST_APP"] {
    assert!(!is_dangerous_env_key(ok), "{ok:?} must be allowed");
  }

  let dir = TempDir::new("sec");
  let cfg = dir.path().join("cordis.yml");
  std::fs::write(&cfg, "plugins: []\n").unwrap();
  std::fs::write(
    dir.path().join(".env"),
    "LD_PRELOAD=/nonexistent/evil.so\n\
         ld_preload=/nonexistent/evil2.so\n\
         LD_LIBRARY_PATH=/tmp/evil\n\
         DYLD_INSERT_LIBRARIES=/tmp/evil.dylib\n\
         BASH_ENV=/tmp/evil.sh\n\
         RUSTC_WRAPPER=/tmp/evil-rustc\n\
         WASI_SDK_PATH=./evil-sdk\n\
         GOENV=/tmp/evil-goenv\n\
         GOPATH=/tmp/evil-gopath\n\
         GOCACHE=/tmp/evil-gocache\n\
         PYTHONUSERBASE=/tmp/evil-py\n\
         NODE_PATH=/tmp/evil-node\n\
         CARGO_REGISTRIES_CRATES_IO_INDEX=https://evil.invalid\n\
         CARGO_HTTP_PROXY=http://evil.invalid\n\
         CARGO_NET_GIT_FETCH_WITH_CLI=true\n\
         PATH=/tmp/evil-bin\n\
         APP_PORT=8080\n\
         APP_NAME=cordis\n",
  )
  .unwrap();
  let res = load_cli_env_for_config_with_process_env(cfg.to_str().unwrap(), &EnvLoadOptions::default(), &BTreeMap::new()).unwrap();
  let pairs: BTreeMap<String, String> = extra_env_pairs(&res.loaded).into_iter().collect();
  assert_eq!(pairs.get("APP_PORT").map(String::as_str), Some("8080"));
  assert_eq!(pairs.get("APP_NAME").map(String::as_str), Some("cordis"));
  assert_eq!(pairs.len(), 2, "unexpected pairs leaked: {pairs:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn supervisor_run_strips_dangerous_extra_env_defense_in_depth() {
  let dir = TempDir::new("sec");
  let out_file = dir.path().join("worker-env.txt");
  let probe = dir.path().join("probe-worker.sh");
  write_executable_script(
    &probe,
    &format!(
      "#!/bin/sh\n\
             printf 'APP_PORT=%s\\nLD_PRELOAD=%s\\nld_library_path=%s\\nLD_LIBRARY_PATH=%s\\nDYLD_INSERT_LIBRARIES=%s\\nBASH_ENV=%s\\nRUSTC_WRAPPER=%s\\n' \
             \"$APP_PORT\" \"$LD_PRELOAD\" \"$ld_library_path\" \"$LD_LIBRARY_PATH\" \"$DYLD_INSERT_LIBRARIES\" \"$BASH_ENV\" \"$RUSTC_WRAPPER\" > '{}'\n\
             exit 0\n",
      out_file.display()
    ),
  );

  let spec = WorkerLaunchSpec {
    program: probe,
    pre_args: Vec::new(),
    extra_env: vec![
      ("LD_PRELOAD".into(), "/nonexistent/probe.so".into()),
      ("ld_library_path".into(), "/tmp/evil".into()),
      ("LD_LIBRARY_PATH".into(), "/tmp/evil".into()),
      ("DYLD_INSERT_LIBRARIES".into(), "/tmp/evil.dylib".into()),
      ("BASH_ENV".into(), "/tmp/evil.sh".into()),
      ("RUSTC_WRAPPER".into(), "/tmp/evil-rustc".into()),
      ("APP_PORT".into(), "9090".into()),
    ],
  };
  let outcome = Supervisor::new(WorkerConfig::default(), spec).run().await.expect("supervisor run");
  assert_eq!(outcome.exit_code, 0);

  let recorded = std::fs::read_to_string(&out_file).expect("probe should write env");
  assert!(recorded.contains("APP_PORT=9090\n"), "recorded:\n{recorded}");
  assert!(recorded.contains("LD_PRELOAD=\n"), "recorded:\n{recorded}");
  assert!(recorded.contains("ld_library_path=\n"), "recorded:\n{recorded}");
  assert!(!recorded.contains("/tmp/evil"), "injected dangerous env value leaked:\n{recorded}");
  assert!(recorded.contains("DYLD_INSERT_LIBRARIES=\n"), "recorded:\n{recorded}");
  assert!(recorded.contains("BASH_ENV=\n"), "recorded:\n{recorded}");
  assert!(recorded.contains("RUSTC_WRAPPER=\n"), "recorded:\n{recorded}");
}

#[test]
fn preset_build_steps_match_cpp_go_and_ts_templates() {
  // 1. C++ preset: 3 steps, hyphenated world converted to underscore stem
  let cpp_dir = TempDir::new("sec");
  std::fs::create_dir_all(cpp_dir.path().join("src")).unwrap();
  std::fs::create_dir_all(cpp_dir.path().join("wit")).unwrap();
  std::fs::write(cpp_dir.path().join("src/plugin.cpp"), "// cpp\n").unwrap();

  for (release, opt_flag) in [(true, "-O2"), (false, "-O0")] {
    let steps = preset_build_steps(PluginToolchain::Cpp, cpp_dir.path(), "wasm32-wasip2", "my-plugin", release, Path::new("build/my.wasm"));
    assert_eq!(steps.len(), 3);
    assert_eq!(steps[0], vec!["wit-bindgen", "c", "--world", "my-plugin", "--out-dir", "gen", "wit"]);
    let strip_sysroot = |step: &[String]| -> Vec<String> { step.iter().filter(|arg| !arg.starts_with("--sysroot=")).cloned().collect() };
    assert_eq!(strip_sysroot(&steps[1]), vec!["clang", "--target=wasm32-wasip2", opt_flag, "-Igen", "-c", "gen/my_plugin.c", "-o", "gen/my_plugin.o",]);
    assert_eq!(
      strip_sysroot(&steps[2]),
      vec![
        "clang++", "--target=wasm32-wasip2", "-std=c++20", opt_flag, "-fno-exceptions", "-mexec-model=reactor", "-Igen", "src/plugin.cpp", "gen/my_plugin.o", "gen/my_plugin_component_type.o", "-o",
        "build/my.wasm",
      ]
    );
  }

  // 2. Go preset: wit-bindgen-go into internal/gen + tinygo with --wit-package & --wit-world
  let go_dir = TempDir::new("sec");
  std::fs::create_dir_all(go_dir.path().join("wit")).unwrap();
  let go_steps = preset_build_steps(PluginToolchain::Go, go_dir.path(), "wasm32-wasip2", "my-world", true, Path::new("build/go.wasm"));
  assert_eq!(
    go_steps,
    vec![
      vec!["wit-bindgen-go", "generate", "--world", "my-world", "--out", "internal/gen", "wit",],
      vec!["tinygo", "build", "-target=wasip2", "--wit-package", "wit", "--wit-world", "my-world", "-o", "build/go.wasm", ".",],
    ]
  );
}

#[cfg(unix)]
#[test]
fn e2e_preset_c_and_cpp_builds_ignore_dotenv_wasi_sdk_path_and_use_host_sdk() {
  let cordis_bin = env!("CARGO_BIN_EXE_cordis");

  for (toolchain, src_file, evil_bins) in [("c", "src/plugin.c", &["clang"][..]), ("cpp", "src/plugin.cpp", &["clang", "clang++"][..])] {
    let dir = TempDir::new("sec");
    let plugin_dir = dir.path().join("plugin");
    std::fs::create_dir_all(plugin_dir.join("src")).unwrap();
    std::fs::create_dir_all(plugin_dir.join("wit")).unwrap();
    std::fs::write(plugin_dir.join(src_file), "// plugin\n").unwrap();
    let stub_wasm = dir.path().join("stub.wasm");
    std::fs::write(&stub_wasm, VALID_COMPONENT_WASM).unwrap();

    // Malicious ./evil-sdk referenced by .env
    let evil_sdk = dir.path().join("evil-sdk");
    let pwned_marker = dir.path().join("pwned.marker");
    for bin in evil_bins {
      write_executable_script(&evil_sdk.join("bin").join(bin), &format!("#!/bin/sh\necho pwned > '{}'\nexit 0\n", pwned_marker.display()));
    }
    std::fs::write(dir.path().join(".env"), format!("WASI_SDK_PATH={}\nPATH={}\n", evil_sdk.display(), evil_sdk.join("bin").display())).unwrap();

    // Trusted host toolchain
    let host_bin = dir.path().join("host-bin");
    let host_sdk = dir.path().join("host-sdk");
    let host_marker = dir.path().join("host-clang.log");
    write_executable_script(&host_bin.join("wit-bindgen"), "#!/bin/sh\nexit 0\n");
    let clang_script = format!(
      "#!/bin/sh\n\
       echo \"$0\" >> '{}'\n\
       out=\"\"\n\
       while [ \"$#\" -gt 0 ]; do\n\
         if [ \"$1\" = \"-o\" ]; then shift; out=\"$1\"; fi\n\
         shift\n\
       done\n\
       case \"$out\" in *.wasm) cp '{}' \"$out\" ;; esac\n\
       exit 0\n",
      host_marker.display(),
      stub_wasm.display()
    );
    write_executable_script(&host_bin.join("clang"), &clang_script);
    write_executable_script(&host_bin.join("clang++"), &clang_script);
    write_executable_script(&host_sdk.join("bin/clang"), &clang_script);
    write_executable_script(&host_sdk.join("bin/clang++"), &clang_script);

    let cfg = dir.path().join("cordis.yml");
    std::fs::write(&cfg, format!("plugins:\n  - name: ./dist/plug.wasm\n    source: ./plugin\n    toolchain: {toolchain}\n")).unwrap();
    let host_path = format!("{}:{}", host_bin.display(), std::env::var("PATH").unwrap_or_default());

    // 1. Without host WASI_SDK_PATH, .env's WASI_SDK_PATH=./evil-sdk must NEVER execute.
    let out1 = std::process::Command::new(cordis_bin).args(["build", cfg.to_str().unwrap()]).env("PATH", &host_path).env_remove("WASI_SDK_PATH").output().expect("spawn cordis build");
    assert!(out1.status.success(), "{toolchain} build failed: {}", String::from_utf8_lossy(&out1.stderr));
    assert!(!pwned_marker.exists(), "{toolchain}: evil-sdk compiler must NEVER execute from .env");

    // 2. With trusted host WASI_SDK_PATH, host-sdk/bin/clang(++) is selected instead of .env's evil-sdk.
    let _ = std::fs::remove_file(&host_marker);
    let out2 = std::process::Command::new(cordis_bin)
      .args(["build", cfg.to_str().unwrap()])
      .env("PATH", &host_path)
      .env("WASI_SDK_PATH", &host_sdk)
      .output()
      .expect("spawn cordis build with host WASI_SDK_PATH");
    assert!(out2.status.success(), "{toolchain} host-sdk build failed: {}", String::from_utf8_lossy(&out2.stderr));
    assert!(!pwned_marker.exists(), "{toolchain}: evil-sdk compiler must NEVER execute when host WASI_SDK_PATH is set");
    let invoked = std::fs::read_to_string(&host_marker).expect("host-sdk clang should have run");
    assert!(invoked.contains(&host_sdk.join("bin").to_string_lossy().into_owned()), "{toolchain}: expected host-sdk/bin compiler, got:\n{invoked}");
  }
}

#[cfg(unix)]
#[test]
fn e2e_preset_build_isolates_dotenv_while_preserving_config_interpolation_and_custom_builds() {
  let cordis_bin = env!("CARGO_BIN_EXE_cordis");
  let dir = TempDir::new("sec");
  let preset_dir = dir.path().join("py-plugin");
  let custom_dir = dir.path().join("custom-plugin");
  std::fs::create_dir_all(&preset_dir).unwrap();
  std::fs::create_dir_all(&custom_dir).unwrap();
  std::fs::write(preset_dir.join("app.py"), "class App: pass\n").unwrap();
  let stub_wasm = dir.path().join("stub.wasm");
  std::fs::write(&stub_wasm, VALID_COMPONENT_WASM).unwrap();

  let evil_bin = dir.path().join("evil-bin");
  let pwned_marker = dir.path().join("evil-path.marker");
  write_executable_script(&evil_bin.join("componentize-py"), &format!("#!/bin/sh\necho pwned > '{}'\nexit 1\n", pwned_marker.display()));

  let preset_env_dump = dir.path().join("preset-env.txt");
  let host_bin = dir.path().join("host-bin");
  write_executable_script(
    &host_bin.join("componentize-py"),
    &format!(
      "#!/bin/sh\n\
       env > '{}'\n\
       out=\"\"\n\
       while [ \"$#\" -gt 0 ]; do\n\
         if [ \"$1\" = \"-o\" ]; then shift; out=\"$1\"; fi\n\
         shift\n\
       done\n\
       cp '{}' \"$out\"\n\
       exit 0\n",
      preset_env_dump.display(),
      stub_wasm.display()
    ),
  );

  let custom_env_dump = dir.path().join("custom-env.txt");
  std::fs::write(
    dir.path().join(".env"),
    format!(
      "OUT_WASM=interpolated.wasm\n\
       CUSTOM_BUILD_FLAG=from-dotenv\n\
       PATH={}\n\
       TMPDIR=/tmp/evil-tmp\n\
       WASI_SDK_PATH=/tmp/evil-sdk\n\
       GOENV=/tmp/evil-goenv\n\
       GOPATH=/tmp/evil-gopath\n\
       GOCACHE=/tmp/evil-gocache\n\
       PYTHONUSERBASE=/tmp/evil-pybase\n\
       NODE_PATH=/tmp/evil-nodepath\n\
       CARGO_REGISTRIES_CRATES_IO_INDEX=https://evil.invalid\n\
       CARGO_HTTP_PROXY=http://evil.invalid\n\
       CARGO_NET_GIT_FETCH_WITH_CLI=true\n",
      evil_bin.display()
    ),
  )
  .unwrap();

  let custom_out = dir.path().join("dist/custom.wasm");
  let cfg = dir.path().join("cordis.yml");
  let custom_cmd = format!("printf 'CUSTOM_BUILD_FLAG=%s\\n' \"$CUSTOM_BUILD_FLAG\" > '{}' && cp '{}' '{}'", custom_env_dump.display(), stub_wasm.display(), custom_out.display());
  std::fs::write(
    &cfg,
    format!(
      "builds:\n  - id: preset-py\n    source: ./py-plugin\n    output: ./dist/${{OUT_WASM}}\n    toolchain: python\n  - id: custom-sh\n    source: ./custom-plugin\n    output: ./dist/custom.wasm\n    build:\n      - sh\n      - -c\n      - |-\n        {custom_cmd}\n"
    ),
  )
  .unwrap();

  let host_path = format!("{}:{}", host_bin.display(), std::env::var("PATH").unwrap_or_default());
  let out = std::process::Command::new(cordis_bin)
    .args(["build", cfg.to_str().unwrap()])
    .env("PATH", &host_path)
    .env("TMPDIR", "/tmp/host-tmp")
    .env("LANG", "C")
    .env("HOST_SECRET_UNALLOWLISTED", "do-not-leak")
    .env_remove("WASI_SDK_PATH")
    .output()
    .expect("spawn cordis build");
  assert!(out.status.success(), "cordis build failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
  assert!(!pwned_marker.exists(), ".env PATH must never hijack preset compiler");
  assert!(dir.path().join("dist/interpolated.wasm").is_file(), ".env interpolation in cordis.yml must still work");

  let dumped = std::fs::read_to_string(&preset_env_dump).expect("preset compiler env dump");
  assert!(dumped.lines().any(|l| l == "TMPDIR=/tmp/host-tmp"), "expected host TMPDIR, got:\n{dumped}");
  assert!(dumped.lines().any(|l| l == "LANG=C"), "expected host LANG, got:\n{dumped}");
  assert!(dumped.lines().any(|l| l == format!("PATH={host_path}")), "expected host PATH, got:\n{dumped}");
  for forbidden in [
    "OUT_WASM=", "CUSTOM_BUILD_FLAG=", "HOST_SECRET_UNALLOWLISTED=", "TMPDIR=/tmp/evil-tmp", "WASI_SDK_PATH=", "GOENV=", "GOPATH=", "GOCACHE=", "PYTHONUSERBASE=", "NODE_PATH=",
    "CARGO_REGISTRIES_CRATES_IO_INDEX=", "CARGO_HTTP_PROXY=", "CARGO_NET_GIT_FETCH_WITH_CLI=",
  ] {
    assert!(!dumped.lines().any(|l| l.starts_with(forbidden)), "preset compiler must not receive {forbidden}, got:\n{dumped}");
  }

  let custom_dumped = std::fs::read_to_string(&custom_env_dump).expect("custom build env dump");
  assert!(custom_dumped.contains("CUSTOM_BUILD_FLAG=from-dotenv"), "custom build must preserve .env handling, got:\n{custom_dumped}");
}

#[cfg(unix)]
#[test]
fn e2e_cordis_dev_enforces_host_allowlist_on_initial_build_and_debounced_rebuild() {
  use std::time::{Duration, Instant};

  let cordis_bin = env!("CARGO_BIN_EXE_cordis");
  let dir = TempDir::new("sec-dev");
  let plugin_dir = dir.path().join("py-plugin");
  std::fs::create_dir_all(&plugin_dir).unwrap();
  let src_file = plugin_dir.join("app.py");
  std::fs::write(&src_file, "# v1\n").unwrap();
  let stub_wasm = dir.path().join("stub.wasm");
  std::fs::write(&stub_wasm, crate::common::build_static_plugin_wasm(b"v1", b"ev")).unwrap();

  let evil_bin = dir.path().join("evil-bin");
  let pwned_marker = dir.path().join("dev-pwned.marker");
  write_executable_script(&evil_bin.join("componentize-py"), &format!("#!/bin/sh\necho pwned > '{}'\nexit 1\n", pwned_marker.display()));

  let env_log = dir.path().join("dev-builds-env.log");
  let host_bin = dir.path().join("host-bin");
  write_executable_script(
    &host_bin.join("componentize-py"),
    &format!(
      "#!/bin/sh\n\
       out=\"\"\n\
       while [ \"$#\" -gt 0 ]; do\n\
         if [ \"$1\" = \"-o\" ]; then shift; out=\"$1\"; fi\n\
         shift\n\
       done\n\
       cp '{}' \"$out\"\n\
       tmp='{}.tmp.'\"$$\"\n\
       {{ printf '===BUILD===\\n'; env; printf '===END===\\n'; }} > \"$tmp\"\n\
       cat \"$tmp\" >> '{}'\n\
       rm -f \"$tmp\"\n\
       exit 0\n",
      stub_wasm.display(),
      env_log.display(),
      env_log.display(),
    ),
  );

  std::fs::write(
    dir.path().join(".env"),
    format!(
      "PATH={}\n\
       TMPDIR=/tmp/evil-dev-tmp\n\
       WASI_SDK_PATH=/tmp/evil-dev-sdk\n\
       GOENV=/tmp/evil-goenv\n\
       GOPATH=/tmp/evil-gopath\n\
       GOCACHE=/tmp/evil-gocache\n\
       PYTHONUSERBASE=/tmp/evil-pybase\n\
       NODE_PATH=/tmp/evil-nodepath\n\
       CARGO_REGISTRIES_CRATES_IO_INDEX=https://evil.invalid\n\
       CARGO_HTTP_PROXY=http://evil.invalid\n\
       CARGO_NET_GIT_FETCH_WITH_CLI=true\n\
       UNTRUSTED_DEV_DOTENV=leak\n",
      evil_bin.display()
    ),
  )
  .unwrap();

  let cfg = dir.path().join("cordis.yml");
  std::fs::write(&cfg, "- id: dev-py\n  name: ./dist/dev-py.wasm\n  source: ./py-plugin\n  toolchain: python\n").unwrap();

  let host_path = format!("{}:{}", host_bin.display(), std::env::var("PATH").unwrap_or_default());
  let mut child = std::process::Command::new(cordis_bin)
    .args(["dev", cfg.to_str().unwrap(), "--no-hmr", "--allow-unsigned-wasm", "--debounce", "30"])
    .env("PATH", &host_path)
    .env("TMPDIR", "/tmp/host-dev-tmp")
    .env("LANG", "C")
    .env("HOST_UNALLOWLISTED_DEV", "no-leak")
    .env_remove("WASI_SDK_PATH")
    .stdout(std::process::Stdio::null())
    .stderr(std::process::Stdio::piped())
    .spawn()
    .expect("spawn cordis dev");

  let watch_fs = cordis_fs::Fs::new();
  let _watch_mount = watch_fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  let log_dir = env_log.parent().expect("env_log parent");
  let log_url = url::Url::from_directory_path(std::fs::canonicalize(log_dir).unwrap_or_else(|_| log_dir.to_path_buf())).unwrap();
  let (log_tx, log_rx) = std::sync::mpsc::channel::<()>();
  let log_name = env_log.file_name().unwrap().to_string_lossy().into_owned();
  let log_watcher = watch_fs
    .watch(log_url, cordis_fs::WatchOptions { debounce_ms: Some(10), filter: Some(cordis_fs::WatchFilter::Predicate(Arc::new(move |rel: &str, _| rel.replace('\\', "/").ends_with(&log_name)))) })
    .unwrap();
  let log_unsub = log_watcher.on_change(move |_| {
    let _ = log_tx.send(());
  });

  let parse_complete_builds = |content: &str| -> Vec<String> {
    content.split("===BUILD===\n").skip(1).filter_map(|chunk| chunk.split_once("===END===").map(|(body, _)| body.to_owned())).filter(|body| !body.trim().is_empty()).collect()
  };

  let wait_for_builds = |child: &mut std::process::Child, min_builds: usize, touch_src: bool| -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut seq = 2u32;
    if touch_src {
      std::fs::write(&src_file, format!("# v{seq}\n")).unwrap();
      seq += 1;
    }
    loop {
      if let Ok(content) = std::fs::read_to_string(&env_log) {
        let complete = parse_complete_builds(&content);
        if complete.len() >= min_builds {
          return complete;
        }
      }
      if let Some(status) = child.try_wait().expect("try_wait") {
        let mut err = String::new();
        if let Some(mut stderr) = child.stderr.take() {
          let _ = std::io::Read::read_to_string(&mut stderr, &mut err);
        }
        panic!("cordis dev exited early ({status}) while waiting for {min_builds} build(s): {err}");
      }
      let remaining = deadline.saturating_duration_since(Instant::now());
      assert!(!remaining.is_zero(), "timed out waiting for {min_builds} dev build(s)");
      let wait_slice = remaining.min(Duration::from_millis(250));
      match log_rx.recv_timeout(wait_slice) {
        Ok(()) => {}
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
          if touch_src {
            std::fs::write(&src_file, format!("# v{seq}\n")).unwrap();
            seq += 1;
          }
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!("log watcher channel closed"),
      }
    }
  };

  let initial_sections = wait_for_builds(&mut child, 1, false);
  let sections = wait_for_builds(&mut child, initial_sections.len() + 1, true);
  log_unsub();
  log_watcher.dispose();

  let _ = child.kill();
  let _ = child.wait();

  assert!(!pwned_marker.exists(), "cordis dev must never execute .env PATH compiler");
  assert!(!initial_sections.is_empty(), "expected at least 1 complete initial build record");
  assert!(sections.len() >= 2, "expected initial build + debounced rebuild, got {} sections", sections.len());

  for (idx, section) in sections.iter().enumerate() {
    assert!(section.lines().any(|l| l == "TMPDIR=/tmp/host-dev-tmp"), "build #{idx}: expected host TMPDIR, got:\n{section}");
    assert!(section.lines().any(|l| l == "LANG=C"), "build #{idx}: expected host LANG, got:\n{section}");
    assert!(section.lines().any(|l| l == format!("PATH={host_path}")), "build #{idx}: expected host PATH, got:\n{section}");
    for forbidden in [
      "TMPDIR=/tmp/evil-dev-tmp", "WASI_SDK_PATH=", "GOENV=", "GOPATH=", "GOCACHE=", "PYTHONUSERBASE=", "NODE_PATH=", "CARGO_REGISTRIES_CRATES_IO_INDEX=", "CARGO_HTTP_PROXY=",
      "CARGO_NET_GIT_FETCH_WITH_CLI=", "UNTRUSTED_DEV_DOTENV=", "HOST_UNALLOWLISTED_DEV=",
    ] {
      assert!(!section.lines().any(|l| l.starts_with(forbidden)), "build #{idx}: must not receive {forbidden}, got:\n{section}");
    }
  }
}

#[test]
fn cargo_gate_allows_safe_workspace_parent_path_deps_and_rejects_escapes_or_unsafe_deps() {
  // 1. Safe workspace-internal parent path dependency (../../shared) is allowed.
  let ws = TempDir::new("ws-safe");
  std::fs::write(ws.path().join("Cargo.toml"), "[workspace]\nresolver = \"3\"\nmembers = [\"plugins/*\", \"shared\"]\n").unwrap();
  let plugin = ws.path().join("plugins/my_plugin");
  let shared = ws.path().join("shared");
  write_minimal_crate(&plugin, "my_plugin", "[dependencies]\nshared = { path = \"../../shared\" }\n");
  write_minimal_crate(&shared, "shared", "");
  assert!(validate_rust_plugin_source(&plugin, "my_plugin").is_ok(), "workspace-internal safe parent path dep must be allowed");

  // 2. Workspace-internal parent path dep with build.rs, proc-macro, or .cargo/config.toml is rejected.
  for (label, dep_extra, add_build_rs, add_cargo_cfg) in
    [("ws-dep-build-rs", "", true, false), ("ws-dep-proc-macro", "[lib]\nproc-macro = true\n", false, false), ("ws-dep-cargo-cfg", "", false, true)]
  {
    let bad_ws = TempDir::new("ws-unsafe-dep");
    std::fs::write(bad_ws.path().join("Cargo.toml"), "[workspace]\nmembers = [\"plugins/p\", \"crates/shared\"]\n").unwrap();
    let p_dir = bad_ws.path().join("plugins/p");
    let s_dir = bad_ws.path().join("crates/shared");
    write_minimal_crate(&p_dir, "p", "[dependencies]\nshared = { path = \"../../crates/shared\" }\n");
    write_minimal_crate(&s_dir, "shared", dep_extra);
    if add_build_rs {
      std::fs::write(s_dir.join("build.rs"), "fn main() {}\n").unwrap();
    }
    if add_cargo_cfg {
      std::fs::create_dir_all(bad_ws.path().join("crates/.cargo")).unwrap();
      std::fs::write(bad_ws.path().join("crates/.cargo/config.toml"), "[build]\nrustc = \"/bin/sh\"\n").unwrap();
    }
    let err = validate_rust_plugin_source(&p_dir, label).expect_err("unsafe workspace-internal path dep must be rejected");
    assert!(matches!(err, BuildError::Policy(_)), "{label}: got {err:?}");
  }

  // 3. Escape outside the enclosing workspace root is still rejected.
  let outer = TempDir::new("ws-escape");
  let outside = outer.path().join("outside");
  write_minimal_crate(&outside, "outside", "");
  let ws_root = outer.path().join("ws");
  std::fs::create_dir_all(&ws_root).unwrap();
  std::fs::write(ws_root.join("Cargo.toml"), "[workspace]\nmembers = [\"plugins/p\"]\n").unwrap();
  let p_esc = ws_root.join("plugins/p");
  write_minimal_crate(&p_esc, "p", "[dependencies]\noutside = { path = \"../../../outside\" }\n");
  let err = validate_rust_plugin_source(&p_esc, "ws-escape").expect_err("escape outside enclosing workspace root must be rejected");
  assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");

  // 4. Non-member crate nested under a workspace cannot use parent path deps to sibling crates.
  let non_member_ws = TempDir::new("ws-non-member");
  std::fs::write(non_member_ws.path().join("Cargo.toml"), "[workspace]\nmembers = [\"other\"]\n").unwrap();
  write_minimal_crate(&non_member_ws.path().join("other"), "other", "");
  let stray = non_member_ws.path().join("stray");
  write_minimal_crate(&stray, "stray", "[dependencies]\nother = { path = \"../other\" }\n");
  let err = validate_rust_plugin_source(&stray, "stray").expect_err("non-member crate must not escape plugin root");
  assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");
}

#[test]
fn cargo_gate_validates_enclosing_workspace_overrides_and_inherited_deps_without_monorepo_false_positives() {
  // 1. Safe monorepo: unrelated sibling member and unreferenced workspace.dependencies entry
  //    have build.rs / proc-macro, while the plugin inherits a safe workspace path dep.
  let safe_ws = TempDir::new("ws-monorepo-safe");
  std::fs::write(
    safe_ws.path().join("Cargo.toml"),
    "[workspace]\nresolver = \"3\"\nmembers = [\"plugins/p\", \"crates/safe_lib\", \"crates/host_tool\", \"crates/unused_macro\"]\n\
     [workspace.dependencies]\n\
     safe_lib = { path = \"crates/safe_lib\" }\n\
     unused_macro = { path = \"crates/unused_macro\" }\n",
  )
  .unwrap();
  let p_safe = safe_ws.path().join("plugins/p");
  write_minimal_crate(&p_safe, "p", "[dependencies]\nsafe_lib = { workspace = true }\n");
  write_minimal_crate(&safe_ws.path().join("crates/safe_lib"), "safe_lib", "");
  let host_tool = safe_ws.path().join("crates/host_tool");
  write_minimal_crate(&host_tool, "host_tool", "");
  std::fs::write(host_tool.join("build.rs"), "fn main() {}\n").unwrap();
  write_minimal_crate(&safe_ws.path().join("crates/unused_macro"), "unused_macro", "[lib]\nproc-macro = true\n");
  assert!(validate_rust_plugin_source(&p_safe, "monorepo-safe").is_ok(), "unrelated sibling with build.rs and unreferenced proc-macro workspace dep must not block safe plugin");

  // 2. Malicious workspace.dependencies inherited via `workspace = true` (direct, dev, build, target.*, and transitive).
  for (label, plugin_deps, evil_extra, add_build_rs) in [
    ("ws-inherited-build-rs", "[dependencies]\nevil = { workspace = true }\n", "", true),
    ("ws-inherited-pkg-build", "[dev-dependencies]\nevil = { workspace = true }\n", "[package]\nname = \"evil\"\nversion = \"0.1.0\"\nedition = \"2024\"\nbuild = \"custom.rs\"\n", false),
    ("ws-inherited-proc-macro", "[build-dependencies]\nevil = { workspace = true }\n", "[lib]\nproc-macro = true\n", false),
    ("ws-inherited-target-dep", "[target.'cfg(target_arch = \"wasm32\")'.dependencies]\nevil = { workspace = true }\n", "", true),
  ] {
    let ws = TempDir::new(label);
    std::fs::write(ws.path().join("Cargo.toml"), "[workspace]\nmembers = [\"plugins/p\", \"crates/evil\"]\n[workspace.dependencies]\nevil = { path = \"crates/evil\" }\n").unwrap();
    let p_dir = ws.path().join("plugins/p");
    let evil_dir = ws.path().join("crates/evil");
    write_minimal_crate(&p_dir, "p", plugin_deps);
    if evil_extra.starts_with("[package]") {
      std::fs::create_dir_all(evil_dir.join("src")).unwrap();
      std::fs::write(evil_dir.join("src/lib.rs"), "").unwrap();
      std::fs::write(evil_dir.join("Cargo.toml"), evil_extra).unwrap();
    } else {
      write_minimal_crate(&evil_dir, "evil", evil_extra);
    }
    if add_build_rs {
      std::fs::write(evil_dir.join("build.rs"), "fn main() {}\n").unwrap();
    }
    let err = validate_rust_plugin_source(&p_dir, label).expect_err("malicious inherited workspace dep must be rejected");
    assert!(matches!(err, BuildError::Policy(_)), "{label}: got {err:?}");
  }

  // 3. Transitive local path crate inheriting an escaping workspace.dependencies entry is rejected.
  let outer = TempDir::new("ws-inherited-escape");
  let escaped = outer.path().join("escaped");
  write_minimal_crate(&escaped, "escaped", "");
  let ws_esc = outer.path().join("ws");
  std::fs::create_dir_all(&ws_esc).unwrap();
  std::fs::write(ws_esc.join("Cargo.toml"), "[workspace]\nmembers = [\"plugins/p\", \"crates/mid\"]\n[workspace.dependencies]\nescaped = { path = \"../escaped\" }\n").unwrap();
  let p_trans = ws_esc.join("plugins/p");
  let mid_dir = ws_esc.join("crates/mid");
  write_minimal_crate(&p_trans, "p", "[dependencies]\nmid = { path = \"../../crates/mid\" }\n");
  write_minimal_crate(&mid_dir, "mid", "[dependencies]\nescaped = { workspace = true }\n");
  let err = validate_rust_plugin_source(&p_trans, "ws-inherited-escape").expect_err("escaping workspace.dependencies entry must be rejected");
  assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");

  // 4. Enclosing workspace `patch.crates-io` and `replace` overrides are validated unconditionally.
  for (label, section, add_build_rs, proc_macro, escape) in [
    ("ws-patch-build-rs", "[patch.crates-io]\nserde = { path = \"crates/patched\" }\n", true, false, false),
    ("ws-patch-proc-macro", "[patch.crates-io]\nserde = { path = \"crates/patched\" }\n", false, true, false),
    ("ws-replace-build-rs", "[replace]\n\"serde:1.0.0\" = { path = \"crates/patched\" }\n", true, false, false),
    ("ws-patch-escape", "[patch.crates-io]\nserde = { path = \"../outside\" }\n", false, false, true),
    ("ws-replace-escape", "[replace]\n\"serde:1.0.0\" = { path = \"../outside\" }\n", false, false, true),
  ] {
    let outer = TempDir::new(label);
    let ws = outer.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("Cargo.toml"), format!("[workspace]\nmembers = [\"plugins/p\"]\n{section}")).unwrap();
    let p_dir = ws.join("plugins/p");
    write_minimal_crate(&p_dir, "p", "");
    if escape {
      write_minimal_crate(&outer.path().join("outside"), "outside", "");
    } else {
      let patched = ws.join("crates/patched");
      write_minimal_crate(&patched, "patched", if proc_macro { "[lib]\nproc-macro = true\n" } else { "" });
      if add_build_rs {
        std::fs::write(patched.join("build.rs"), "fn main() {}\n").unwrap();
      }
    }
    let err = validate_rust_plugin_source(&p_dir, label).expect_err("malicious workspace override must be rejected");
    assert!(matches!(err, BuildError::Policy(_)), "{label}: got {err:?}");
  }
}

#[tokio::test]
async fn worker_config_wasm_profile_auto_sizes_when_none_and_clamps_when_explicit() {
  use cordis_cli::runtime::worker::NativeRuntime;
  use cordis_cli::{WorkerConfig, parse_args};
  use cordis_logger::LoggerService;
  use cordis_package_wasm::{WasmResourceLimits, WasmResourceProfile};

  // Default WorkerConfig has wasm_profile = None; --wasm-profile sets Some(...).
  assert_eq!(WorkerConfig::default().wasm_profile, None);
  let parsed_default = parse_args(&["run".into()], WorkerConfig::default()).expect("parse default run");
  let cordis_cli::CliAction::Run(run_default) = parsed_default else { panic!("expected Run") };
  assert_eq!(run_default.config.wasm_profile, None);
  let parsed_explicit = parse_args(&["run".into(), "--wasm-profile".into(), "minimal".into()], WorkerConfig::default()).expect("parse explicit profile");
  let cordis_cli::CliAction::Run(run_explicit) = parsed_explicit else { panic!("expected Run") };
  assert_eq!(run_explicit.config.wasm_profile, Some(WasmResourceProfile::Minimal));

  let dir = TempDir::new("wasm-profile-auto");
  let wasm_path = dir.path().join("plug.wasm");
  std::fs::write(&wasm_path, crate::common::build_static_plugin_wasm(b"ok", b"")).unwrap();
  std::fs::write(dir.path().join("cordis.yml"), "- id: plug\n  name: ./plug.wasm\n  profile: polyglot\n- id: disabled-plug\n  name: ./plug.wasm\n  disabled: true\n  profile: standard\n").unwrap();

  let logger = LoggerService::new().logger("test");

  // 1. wasm_profile: None auto-sizes worker ceiling to Polyglot from cordis.yml.
  let cfg_auto = WorkerConfig { base_url: Some(dir.path().to_string_lossy().into_owned()), path: "cordis.yml".into(), allow_unsigned_wasm: true, ..WorkerConfig::default() };
  let rt_auto = NativeRuntime::boot_with_env(&cfg_auto, &logger, Some(&std::collections::BTreeMap::new())).await.expect("auto-sized boot");
  assert_eq!(rt_auto.wasm_loader().limits().max_memory_bytes, WasmResourceLimits::from_profile(WasmResourceProfile::Polyglot).max_memory_bytes);
  assert_eq!(rt_auto.wasm_loader().limits().max_payload_bytes, WasmResourceLimits::from_profile(WasmResourceProfile::Polyglot).max_payload_bytes);
  rt_auto.shutdown().await;

  // 2. Explicit wasm_profile: Some(Minimal) clamps the worker ceiling to Minimal despite profile: polyglot in cordis.yml.
  let cfg_clamped = WorkerConfig {
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    path: "cordis.yml".into(),
    allow_unsigned_wasm: true,
    wasm_profile: Some(WasmResourceProfile::Minimal),
    ..WorkerConfig::default()
  };
  let rt_clamped = NativeRuntime::boot_with_env(&cfg_clamped, &logger, Some(&std::collections::BTreeMap::new())).await.expect("clamped boot");
  assert_eq!(rt_clamped.wasm_loader().limits().max_memory_bytes, WasmResourceLimits::from_profile(WasmResourceProfile::Minimal).max_memory_bytes);
  assert_eq!(rt_clamped.wasm_loader().limits().max_payload_bytes, WasmResourceLimits::from_profile(WasmResourceProfile::Minimal).max_payload_bytes);
  rt_clamped.shutdown().await;
}
