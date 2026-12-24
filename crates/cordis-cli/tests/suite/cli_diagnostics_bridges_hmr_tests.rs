use std::collections::{BTreeMap, HashSet};
#[cfg(feature = "builder")]
use std::path::Path;
use std::sync::Arc;
#[cfg(all(feature = "hmr", feature = "builder"))]
use std::time::Duration;

use cordis_cli::runtime::diagnostics::{CheckStatus, build_dependency_graph_from_value, run_check_with_env, run_doctor_with_env};
use cordis_cli::runtime::include::parse_yaml;
use cordis_cli::runtime::worker::{NativeRuntime, build_logger};
use cordis_cli::{EnvLoadOptions, WorkerConfig};
use cordis_package_wasm::{WasmPluginManifest, WasmResourceLimits, WasmRpcCallerContext, encode_postcard};

use crate::common::{TempDir, build_static_plugin_wasm};

#[cfg(feature = "builder")]
fn write_dummy_bin(dir: &Path, name: &str) {
  std::fs::create_dir_all(dir).expect("create bin dir");
  let p = dir.join(name);
  std::fs::write(&p, b"#!/bin/sh\nexit 0\n").expect("write dummy bin");
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod bin");
  }
}

#[cfg(feature = "builder")]
fn write_dummy_rustc(dir: &Path, sysroot: &Path) {
  std::fs::create_dir_all(dir).expect("create bin dir");
  let p = dir.join("rustc");
  let script = format!("#!/bin/sh\nprintf '%s\\n' '{}'\n", sysroot.display());
  std::fs::write(&p, script).expect("write dummy rustc");
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod rustc");
  }
}

#[cfg(feature = "builder")]
#[test]
fn doctor_toolchain_probes_pass_fail_custom_auto_and_no_builds() {
  use cordis_cli::runtime::diagnostics::run_doctor_with_env_overrides_and_target;

  let dir = TempDir::new("doctor-toolchains");
  let env_opts = EnvLoadOptions { no_env: true, ..Default::default() };

  // 1. No builds configured -> zero toolchain:* checks, no failures.
  let cfg_empty = dir.path().join("empty.yml");
  std::fs::write(&cfg_empty, "plugins: []\n").unwrap();
  let empty_report = run_doctor_with_env(&cfg_empty, &env_opts, &BTreeMap::new(), &[], &[], true, dir.path());
  assert!(!empty_report.has_failures(), "unexpected failures: {:?}", empty_report.checks);
  assert!(!empty_report.checks.iter().any(|c| c.name.starts_with("toolchain:")), "no toolchain checks expected: {:?}", empty_report.checks);

  // 2. Polyglot + auto-detected + custom builds with missing tools in synthetic PATH.
  let rust_src = dir.path().join("rust_plug");
  let explicit_rust_src = dir.path().join("explicit_rust_plug");
  let custom_src = dir.path().join("custom_plug");
  for d in [&rust_src, &explicit_rust_src, &custom_src] {
    std::fs::create_dir_all(d).unwrap();
  }
  std::fs::write(rust_src.join("Cargo.toml"), "[package]\nname = \"p\"\nversion = \"0.1.0\"\n").unwrap();
  std::fs::write(explicit_rust_src.join("Cargo.toml"), "[package]\nname = \"q\"\nversion = \"0.1.0\"\n").unwrap();

  let cfg_builds = dir.path().join("builds.yml");
  std::fs::write(
    &cfg_builds,
    r#"builds:
  - id: auto-rust
    source: rust_plug
    output: dist/rust.wasm
  - id: explicit-rust
    source: explicit_rust_plug
    toolchain: rust
    output: dist/explicit-rust.wasm
  - id: custom-mod
    source: custom_plug
    build: [my-custom-compiler, --emit-wasm]
    output: dist/custom.wasm
"#,
  )
  .unwrap();

  let empty_path_env = BTreeMap::from([("PATH".to_owned(), dir.path().join("empty_bin").to_string_lossy().into_owned())]);
  let fail_report = run_doctor_with_env(&cfg_builds, &env_opts, &empty_path_env, &[], &[], true, dir.path());
  assert!(fail_report.has_failures());

  let find_check =
    |rep: &cordis_cli::runtime::diagnostics::DoctorReport, name: &str| rep.checks.iter().find(|c| c.name == name).unwrap_or_else(|| panic!("missing check {name} in {:?}", rep.checks)).clone();

  let rust_fail = find_check(&fail_report, "toolchain:auto-rust");
  assert_eq!(rust_fail.status, CheckStatus::Fail);
  assert!(rust_fail.message.contains("cargo"), "got: {}", rust_fail.message);

  let explicit_fail = find_check(&fail_report, "toolchain:explicit-rust");
  assert_eq!(explicit_fail.status, CheckStatus::Fail);
  assert!(explicit_fail.message.contains("cargo"), "got: {}", explicit_fail.message);

  let custom_fail = find_check(&fail_report, "toolchain:custom-mod");
  assert_eq!(custom_fail.status, CheckStatus::Fail);
  assert!(custom_fail.message.contains("my-custom-compiler"), "got: {}", custom_fail.message);

  // 3. Populate synthetic PATH with cargo + rustc pointing to a sysroot WITHOUT wasm32-wasip2 -> Rust checks fail with rustup hint.
  let bin_dir = dir.path().join("bin");
  let sysroot_dir = dir.path().join("sysroot");
  std::fs::create_dir_all(sysroot_dir.join("lib/rustlib")).unwrap();
  for tool in ["cargo", "my-custom-compiler"] {
    write_dummy_bin(&bin_dir, tool);
  }
  write_dummy_rustc(&bin_dir, &sysroot_dir);
  let pass_env = BTreeMap::from([("PATH".to_owned(), bin_dir.to_string_lossy().into_owned())]);

  let missing_target_report = run_doctor_with_env(&cfg_builds, &env_opts, &pass_env, &[], &[], true, dir.path());
  assert!(missing_target_report.has_failures());
  let missing_rust = find_check(&missing_target_report, "toolchain:auto-rust");
  assert_eq!(missing_rust.status, CheckStatus::Fail);
  assert!(missing_rust.message.contains("rustup target add wasm32-wasip2"), "got: {}", missing_rust.message);
  assert_eq!(find_check(&missing_target_report, "toolchain:custom-mod").status, CheckStatus::Pass);

  // 4. Add wasm32-wasip2 to synthetic sysroot -> all configured toolchains pass!
  std::fs::create_dir_all(sysroot_dir.join("lib/rustlib/wasm32-wasip2")).unwrap();
  let pass_report = run_doctor_with_env(&cfg_builds, &env_opts, &pass_env, &[], &[], true, dir.path());
  assert!(!pass_report.has_failures(), "expected all checks to pass: {:?}", pass_report.checks);
  for id in ["toolchain:auto-rust", "toolchain:explicit-rust", "toolchain:custom-mod"] {
    assert_eq!(find_check(&pass_report, id).status, CheckStatus::Pass, "{id} should pass");
  }

  // 5. Custom --target fails when absent and passes when installed in sysroot.
  let custom_missing = run_doctor_with_env_overrides_and_target(&cfg_builds, &env_opts, &pass_env, &[], &[], true, dir.path(), &[], Some("wasm32-wasip1"));
  assert!(custom_missing.has_failures());
  assert!(find_check(&custom_missing, "toolchain:auto-rust").message.contains("rustup target add wasm32-wasip1"));
  std::fs::create_dir_all(sysroot_dir.join("lib/rustlib/wasm32-wasip1")).unwrap();
  let custom_present = run_doctor_with_env_overrides_and_target(&cfg_builds, &env_opts, &pass_env, &[], &[], true, dir.path(), &[], Some("wasm32-wasip1"));
  assert!(!custom_present.has_failures(), "expected custom target to pass: {:?}", custom_present.checks);
}

#[test]
fn check_resolves_relative_extra_wasm_paths_against_config_dir() {
  let dir = TempDir::new("check-rel-wasm");
  let cfg_dir = dir.path().join("app");
  let dist_dir = cfg_dir.join("dist");
  std::fs::create_dir_all(&dist_dir).unwrap();
  let wasm_file = dist_dir.join("plug.wasm");
  std::fs::write(&wasm_file, build_static_plugin_wasm(b"ok", b"ev")).unwrap();
  let cfg_path = cfg_dir.join("cordis.yml");
  std::fs::write(&cfg_path, "plugins: []\n").unwrap();

  let env_opts = EnvLoadOptions { no_env: true, ..Default::default() };
  let penv = BTreeMap::new();
  let ok_rep = run_check_with_env(&cfg_path, &["dist/plug.wasm".to_owned()], &env_opts, &penv);
  assert!(ok_rep.is_ok(), "relative --wasm should resolve against config dir: {:?}", ok_rep.diagnostics);

  let missing_rep = run_check_with_env(&cfg_path, &["dist/missing.wasm".to_owned()], &env_opts, &penv);
  assert!(!missing_rep.is_ok());
  assert!(missing_rep.diagnostics.iter().any(|d| d.kind == "missing_file" && d.message.contains("missing.wasm")));
}

#[test]
fn diagnostics_skip_disabled_plugins_and_groups_while_rejecting_native() {
  let dir = TempDir::new("diag-disabled");
  let env_opts = EnvLoadOptions { no_env: true, ..Default::default() };
  let penv = BTreeMap::new();

  let active_wasm = dir.path().join("active.wasm");
  std::fs::write(&active_wasm, build_static_plugin_wasm(b"ok", b"ev")).unwrap();

  let cfg_ok = dir.path().join("cordis.yml");
  std::fs::write(
    &cfg_ok,
    r#"plugins:
  - id: active-plug
    name: active.wasm
  - id: disabled-missing-wasm
    name: does_not_exist.wasm
    disabled: true
  - id: disabled-invalid-builtin
    name: "@cordisjs/server"
    disabled: true
    config:
      port: "not-a-number"
  - id: disabled-group
    name: "@cordisjs/group"
    disabled: true
    config:
      - id: child-in-disabled-group
        name: missing_in_group.wasm
      - id: nested-group
        name: "@cordisjs/group"
        config:
          - id: deep-child
            name: deep_missing.wasm
"#,
  )
  .unwrap();

  // `cordis check` skips disabled entries and disabled groups.
  let check_rep = run_check_with_env(&cfg_ok, &[], &env_opts, &penv);
  assert!(check_rep.is_ok(), "disabled entries should not fail check: {:?}", check_rep.diagnostics);

  // `cordis doctor` skips disabled missing/unsigned `.wasm` plugins even under strict policy when active plugin is unsigned-allowed.
  let doc_rep = run_doctor_with_env(&cfg_ok, &env_opts, &penv, &[], &[], true, dir.path());
  assert!(!doc_rep.has_failures(), "disabled wasm plugins should not fail doctor: {:?}", doc_rep.checks);
  assert!(doc_rep.checks.iter().any(|c| c.name == "plugin:active.wasm" && c.status == CheckStatus::Pass));
  assert!(!doc_rep.checks.iter().any(|c| c.name.contains("does_not_exist.wasm") || c.name.contains("missing_in_group.wasm") || c.name.contains("deep_missing.wasm")));

  // `cordis graph` omits disabled entries and disabled groups while keeping active plugins.
  let parsed = parse_yaml(&std::fs::read_to_string(&cfg_ok).unwrap());
  let graph = build_dependency_graph_from_value(&parsed.value);
  assert_eq!(graph.nodes, vec!["root".to_owned(), "active-plug".to_owned()]);
  assert_eq!(graph.edges, vec![("root".to_owned(), "active-plug".to_owned())]);

  // Disabled entries with forbidden native extensions (.so / .node) MUST still be rejected by `cordis check`.
  let cfg_native = dir.path().join("native_disabled.yml");
  std::fs::write(
    &cfg_native,
    r#"plugins:
  - id: disabled-native-direct
    name: evil.so
    disabled: true
  - id: disabled-group
    name: "@cordisjs/group"
    disabled: true
    config:
      - id: disabled-native-nested
        name: addon.node
"#,
  )
  .unwrap();
  let native_rep = run_check_with_env(&cfg_native, &[], &env_opts, &penv);
  assert!(!native_rep.is_ok(), "forbidden native extensions must fail even when disabled");
  assert!(native_rep.diagnostics.iter().any(|d| d.kind == "plugin_policy" && d.path.as_deref() == Some("evil.so")));
  assert!(native_rep.diagnostics.iter().any(|d| d.kind == "plugin_policy" && d.path.as_deref() == Some("addon.node")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_wasm_manifest_name_first_partial_duplicate_unmatched_and_signed() {
  let dir = TempDir::new("cli-wasm-manifests");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "[]\n").unwrap();

  let wasm_a = dir.path().join("alpha.wasm");
  let wasm_b = dir.path().join("beta.wasm");
  let wasm_bytes = build_static_plugin_wasm(b"ok", b"ev");
  std::fs::write(&wasm_a, &wasm_bytes).unwrap();
  std::fs::write(&wasm_b, &wasm_bytes).unwrap();

  let man_a = dir.path().join("alpha.manifest.json");
  let man_b = dir.path().join("beta.manifest.json");
  std::fs::write(&man_a, r#"{"name":"alpha","allowed_events":["ev:alpha"]}"#).unwrap();
  std::fs::write(&man_b, r#"{"name":"beta","allowed_events":["ev:beta"]}"#).unwrap();

  let mk_cfg = |plugins: Vec<String>, manifests: Vec<String>| WorkerConfig {
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    path: cfg_path.to_string_lossy().into_owned(),
    env: EnvLoadOptions { no_env: true, ..Default::default() },
    allow_unsigned_wasm: true,
    wasm_plugins: plugins,
    wasm_manifests: manifests,
    ..Default::default()
  };
  let penv = BTreeMap::new();

  // 1. Reordered manifests match by name first (beta manifest -> beta.wasm, alpha manifest -> alpha.wasm).
  let cfg_reordered = mk_cfg(vec![wasm_a.to_string_lossy().into_owned(), wasm_b.to_string_lossy().into_owned()], vec![man_b.to_string_lossy().into_owned(), man_a.to_string_lossy().into_owned()]);
  let svc = build_logger(&cfg_reordered).unwrap();
  let rt = NativeRuntime::boot_with_env(&cfg_reordered, &svc.logger("cordis"), Some(&penv)).await.expect("reordered manifests should boot");
  let loaded = rt.include().wasm_plugins().all();
  assert_eq!(loaded.len(), 2);
  let by_name: BTreeMap<_, _> = loaded.iter().map(|p| (p.manifest.name.as_str(), &p.manifest.allowed_events)).collect();
  assert!(by_name["alpha"].contains("ev:alpha") && !by_name["alpha"].contains("ev:beta"));
  assert!(by_name["beta"].contains("ev:beta") && !by_name["beta"].contains("ev:alpha"));
  rt.shutdown().await;

  // 1b. Out-of-order named + unmatched manifest falls back positionally to the remaining unmatched plugin.
  let man_custom = dir.path().join("custom.manifest.json");
  std::fs::write(&man_custom, r#"{"name":"custom-alpha","allowed_events":["ev:custom-alpha"]}"#).unwrap();
  let cfg_out_of_order =
    mk_cfg(vec![wasm_a.to_string_lossy().into_owned(), wasm_b.to_string_lossy().into_owned()], vec![man_b.to_string_lossy().into_owned(), man_custom.to_string_lossy().into_owned()]);
  let rt_ooo = NativeRuntime::boot_with_env(&cfg_out_of_order, &svc.logger("cordis"), Some(&penv)).await.expect("out-of-order named + positional fallback manifests should boot");
  let loaded_ooo = rt_ooo.include().wasm_plugins().all();
  assert_eq!(loaded_ooo.len(), 2);
  let alpha_ooo = loaded_ooo.iter().find(|p| p.path.ends_with("alpha.wasm")).unwrap();
  let beta_ooo = loaded_ooo.iter().find(|p| p.path.ends_with("beta.wasm")).unwrap();
  assert!(alpha_ooo.manifest.allowed_events.contains("ev:custom-alpha"), "unmatched plugin should receive remaining manifest via positional fallback");
  assert!(!alpha_ooo.manifest.allowed_events.contains("ev:beta"));
  assert!(beta_ooo.manifest.allowed_events.contains("ev:beta"), "named manifest should bind to beta.wasm");
  assert!(!beta_ooo.manifest.allowed_events.contains("ev:custom-alpha"));
  rt_ooo.shutdown().await;

  // 2. Partial manifest matches only beta.wasm by name; alpha.wasm receives no manifest capabilities.
  let cfg_partial = mk_cfg(vec![wasm_a.to_string_lossy().into_owned(), wasm_b.to_string_lossy().into_owned()], vec![man_b.to_string_lossy().into_owned()]);
  let rt_partial = NativeRuntime::boot_with_env(&cfg_partial, &svc.logger("cordis"), Some(&penv)).await.expect("partial manifest should boot");
  let loaded_p = rt_partial.include().wasm_plugins().all();
  assert_eq!(loaded_p.len(), 2);
  let alpha_p = loaded_p.iter().find(|p| p.path.ends_with("alpha.wasm")).unwrap();
  let beta_p = loaded_p.iter().find(|p| p.path.ends_with("beta.wasm")).unwrap();
  assert!(!alpha_p.manifest.allowed_events.contains("ev:beta"), "beta manifest must not leak to alpha.wasm");
  assert!(beta_p.manifest.allowed_events.contains("ev:beta"));
  rt_partial.shutdown().await;

  // 3. Unmatched partial manifest fails closed at startup.
  let man_other = dir.path().join("gamma.manifest.json");
  std::fs::write(&man_other, r#"{"name":"gamma","allowed_events":["ev:gamma"]}"#).unwrap();
  let cfg_unmatched = mk_cfg(vec![wasm_a.to_string_lossy().into_owned(), wasm_b.to_string_lossy().into_owned()], vec![man_other.to_string_lossy().into_owned()]);
  let err = match NativeRuntime::boot_with_env(&cfg_unmatched, &svc.logger("cordis"), Some(&penv)).await {
    Ok(_) => panic!("unmatched manifest must fail"),
    Err(e) => e,
  };
  assert!(err.to_string().contains("unmatched"), "got: {err}");

  // 3b. Ambiguous positional unnamed manifest count fails closed at startup.
  let man_unnamed = dir.path().join("unnamed.manifest.json");
  std::fs::write(&man_unnamed, r#"{"name":"","allowed_events":["ev:anon"]}"#).unwrap();
  let cfg_ambiguous = mk_cfg(vec![wasm_a.to_string_lossy().into_owned(), wasm_b.to_string_lossy().into_owned()], vec![man_unnamed.to_string_lossy().into_owned()]);
  let err_amb = match NativeRuntime::boot_with_env(&cfg_ambiguous, &svc.logger("cordis"), Some(&penv)).await {
    Ok(_) => panic!("ambiguous positional unnamed manifest must fail"),
    Err(e) => e,
  };
  assert!(err_amb.to_string().contains("unmatched"), "got: {err_amb}");

  // 4. Duplicate manifest names fail closed at startup.
  let man_dup = dir.path().join("alpha_dup.manifest.json");
  std::fs::write(&man_dup, r#"{"name":"alpha","allowed_events":["ev:alpha2"]}"#).unwrap();
  let cfg_dup = mk_cfg(vec![wasm_a.to_string_lossy().into_owned()], vec![man_a.to_string_lossy().into_owned(), man_dup.to_string_lossy().into_owned()]);
  let dup_err = match NativeRuntime::boot_with_env(&cfg_dup, &svc.logger("cordis"), Some(&penv)).await {
    Ok(_) => panic!("duplicate manifest names must fail"),
    Err(e) => e,
  };
  assert!(dup_err.to_string().contains("duplicate"), "got: {dup_err}");

  // 5. Same-stem plugins cannot reuse one manifest.
  let sub = dir.path().join("sub");
  std::fs::create_dir_all(&sub).unwrap();
  let wasm_a2 = sub.join("alpha.wasm");
  std::fs::write(&wasm_a2, &wasm_bytes).unwrap();
  let cfg_same_stem = mk_cfg(vec![wasm_a.to_string_lossy().into_owned(), wasm_a2.to_string_lossy().into_owned()], vec![man_a.to_string_lossy().into_owned()]);
  let rt_same = NativeRuntime::boot_with_env(&cfg_same_stem, &svc.logger("cordis"), Some(&penv)).await.expect("same-stem plugins with one manifest should boot");
  let loaded_s = rt_same.include().wasm_plugins().all();
  let with_ev = loaded_s.iter().filter(|p| p.manifest.allowed_events.contains("ev:alpha")).count();
  assert_eq!(with_ev, 1, "manifest must be bound to at most one plugin");
  rt_same.shutdown().await;

  // 6. Signed manifest with real ML-DSA-65 hex signature boots cleanly.
  let kp = cordis_integrity::MlDsa65Keypair::generate().unwrap();
  let mut signed_man = WasmPluginManifest::new("alpha");
  signed_man.allowed_events.insert("ev:signed".into());
  let sig = cordis_package_wasm::sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some(signed_man.name.clone()), Some(&signed_man)).unwrap();
  signed_man.signature = Some(sig);
  let man_signed_path = dir.path().join("alpha_signed.manifest.json");
  std::fs::write(&man_signed_path, serde_json::to_string(&signed_man).unwrap()).unwrap();
  let cfg_signed = mk_cfg(vec![wasm_a.to_string_lossy().into_owned()], vec![man_signed_path.to_string_lossy().into_owned()]);
  let rt_signed = NativeRuntime::boot_with_env_and_trust_keys(&cfg_signed, &svc.logger("cordis"), Some(&penv), &[kp.public_key().clone()]).await.expect("signed manifest should boot");
  assert!(rt_signed.include().wasm_plugins().all()[0].manifest.signature.is_some());
  rt_signed.shutdown().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fs_bridge_remove_and_rename_preserve_leaf_symlinks_and_force_missing() {
  use std::os::unix::fs::symlink;

  use cordis_cli::wasm_bridges::{WasmFsScope, fs_rpc_service};
  use cordis_fs::{Fs, LocalFs};
  use cordis_package_sdk::fs::RemoveRequest as FsRemoveRequest;
  use cordis_package_sdk::fs::RenameRequest as FsRenameRequest;
  use url::Url;

  let dir = TempDir::new("fs-symlinks");
  let sandbox = dir.path().join("sandbox");
  let sub = sandbox.join("sub");
  let outside = dir.path().join("outside");
  std::fs::create_dir_all(&sub).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let target = sub.join("target.txt");
  std::fs::write(&target, b"precious").unwrap();
  let link1 = sub.join("link1.txt");
  symlink(&target, &link1).unwrap();

  let fs = Fs::with_base_url(Url::from_directory_path(&sandbox).unwrap()).unwrap();
  let _mount = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let scope = WasmFsScope::new(fs, Url::from_directory_path(&sandbox).unwrap()).unwrap();
  let rpc = fs_rpc_service(scope);
  let plugin = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_fs_root(Some("sub".into()));

  // 1. Removing a symlink deletes only the symlink and leaves target intact.
  rpc.call_with_context(&plugin, "remove", encode_postcard(&FsRemoveRequest { path: "link1.txt".into(), recursive: false, force: false }).unwrap()).await.expect("remove symlink");
  assert!(std::fs::symlink_metadata(&link1).is_err(), "symlink should be removed");
  assert_eq!(std::fs::read(&target).unwrap(), b"precious", "target must remain intact");

  // 2. Renaming a symlink moves the symlink itself without dereferencing its target.
  let link2 = sub.join("link2.txt");
  symlink(&target, &link2).unwrap();
  rpc.call_with_context(&plugin, "rename", encode_postcard(&FsRenameRequest { from: "link2.txt".into(), to: "moved_link.txt".into() }).unwrap()).await.expect("rename symlink");
  assert!(std::fs::symlink_metadata(&link2).is_err());
  assert!(std::fs::symlink_metadata(sub.join("moved_link.txt")).unwrap().file_type().is_symlink());
  assert_eq!(std::fs::read(&target).unwrap(), b"precious");

  // 3. Renaming onto a destination symlink replaces the link without overwriting its target.
  let other = sub.join("other.txt");
  std::fs::write(&other, b"new-content").unwrap();
  rpc.call_with_context(&plugin, "rename", encode_postcard(&FsRenameRequest { from: "other.txt".into(), to: "moved_link.txt".into() }).unwrap()).await.expect("rename over dest symlink");
  assert_eq!(std::fs::read(&target).unwrap(), b"precious", "symlink target must not be overwritten");
  assert_eq!(std::fs::read(sub.join("moved_link.txt")).unwrap(), b"new-content");

  // 4. remove(force=true) succeeds on nonexistent nested paths, NotADirectory parents, and dangling symlinks.
  rpc
    .call_with_context(&plugin, "remove", encode_postcard(&FsRemoveRequest { path: "no/such/dir/file.txt".into(), recursive: false, force: true }).unwrap())
    .await
    .expect("force remove missing nested");
  rpc
    .call_with_context(&plugin, "remove", encode_postcard(&FsRemoveRequest { path: "target.txt/child".into(), recursive: false, force: true }).unwrap())
    .await
    .expect("force remove under regular file");
  let dangling = sub.join("dangling_link");
  symlink(sub.join("nonexistent_target"), &dangling).unwrap();
  rpc.call_with_context(&plugin, "remove", encode_postcard(&FsRemoveRequest { path: "dangling_link".into(), recursive: false, force: true }).unwrap()).await.expect("force remove dangling symlink");
  assert!(std::fs::symlink_metadata(&dangling).is_err());

  // 5. Escaping parent symlink STILL fails closed even with force=true.
  let outside_secret = outside.join("secret.txt");
  std::fs::write(&outside_secret, b"secret").unwrap();
  symlink(&outside, sub.join("escape_dir")).unwrap();
  let esc_err = rpc.call_with_context(&plugin, "remove", encode_postcard(&FsRemoveRequest { path: "escape_dir/secret.txt".into(), recursive: false, force: true }).unwrap()).await;
  assert!(esc_err.is_err(), "escaping parent symlink must fail closed even with force=true");
  assert!(outside_secret.is_file(), "outside file must not be deleted");
}

#[cfg(feature = "ssr")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssr_bridge_enforces_global_caps_and_collect_head_caps() {
  use cordis_cli::wasm_bridges::ssr::{MAX_COLLECTED_HEAD_BYTES, MAX_COLLECTED_HEAD_ELEMENTS, MAX_GLOBAL_HEAD_HOOKS, MAX_GLOBAL_SLOT_PROVIDERS};
  use cordis_cli::wasm_bridges::{SsrBridge, ssr_rpc_service};
  use cordis_package_sdk::services::ssr::HeadElement as SsrHeadElement;
  use cordis_package_sdk::services::ssr::RegisterHeadHookRequest;
  use cordis_package_sdk::services::ssr::RegisterSlotProviderRequest;
  use cordis_package_sdk::services::ssr::SlotProviderSource;
  use cordis_package_wasm::{WasmPluginHandleSlot, WasmPluginLoader, WasmTrustPolicy};

  let bridge = SsrBridge::new();
  let svc = ssr_rpc_service(bridge.clone());
  let limits = WasmResourceLimits { max_head_hooks_per_plugin: MAX_GLOBAL_HEAD_HOOKS + 10, ..WasmResourceLimits::default() };

  // 1. Global head hook cap enforced across multiple owners.
  for i in 0..MAX_GLOBAL_HEAD_HOOKS {
    let caller = WasmRpcCallerContext::for_plugin((i % 8) as u64 + 1, Arc::new(HashSet::new()), &limits);
    svc
      .call_with_context(&caller, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { priority: i as i32, event_name: format!("h{i}") }).unwrap())
      .await
      .expect("within global head hook cap");
  }
  let extra_caller = WasmRpcCallerContext::for_plugin(99, Arc::new(HashSet::new()), &limits);
  let err = svc
    .call_with_context(&extra_caller, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { priority: 999, event_name: "overflow".into() }).unwrap())
    .await
    .expect_err("exceeding global head hook cap must fail");
  assert!(err.contains("global head hook limit exceeded"), "got: {err}");

  // 2. Global slot provider cap enforced across multiple owners.
  for i in 0..MAX_GLOBAL_SLOT_PROVIDERS {
    let caller = WasmRpcCallerContext::for_plugin((i % 8) as u64 + 1, Arc::new(HashSet::new()), &limits);
    svc
      .call_with_context(
        &caller,
        "register_slot_provider",
        encode_postcard(&RegisterSlotProviderRequest { priority: i as i32, slot_name: "hero".into(), source: SlotProviderSource::Text("ok".into()) }).unwrap(),
      )
      .await
      .expect("within global slot provider cap");
  }
  let slot_err = svc
    .call_with_context(
      &extra_caller,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { priority: 999, slot_name: "hero".into(), source: SlotProviderSource::Text("overflow".into()) }).unwrap(),
    )
    .await
    .expect_err("exceeding global slot provider cap must fail");
  assert!(slot_err.contains("global slot provider limit exceeded"), "got: {slot_err}");

  // 3. collect_head_elements enforces MAX_COLLECTED_HEAD_ELEMENTS cap.
  let dir = TempDir::new("ssr-caps");
  let ctx = cordis_core::Context::new();
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let many_els: Vec<SsrHeadElement> = (0..(MAX_COLLECTED_HEAD_ELEMENTS + 25)).map(|i| SsrHeadElement::Meta { name: format!("m{i}"), content: "v".into() }).collect();
  let wasm_many = dir.path().join("many.wasm");
  std::fs::write(&wasm_many, build_static_plugin_wasm(&encode_postcard(&many_els).unwrap(), b"")).unwrap();
  let obs_many = cordis_package_wasm::WasmPluginObserver::new();
  let man_many = WasmPluginManifest::new("many");
  let comp_many = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_many)),
          cordis_package_wasm::CompileOptions { manifest: Some(man_many.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man_many.clone()), observer: Some(obs_many.clone()) },
    )
    .unwrap();
  let f_many = ctx.components().use_component_with(comp_many, Arc::new(cordis_package_wasm::WasmPluginConfig::empty()), cordis_core::FiberOptions::default()).unwrap();
  assert_eq!(f_many.settle().await, cordis_core::FiberSnapshot::Active);
  let handle_many = obs_many.latest_handle().unwrap();

  let bridge_el = SsrBridge::new();
  let svc_el = ssr_rpc_service(bridge_el.clone());
  let slot_many = WasmPluginHandleSlot::new();
  slot_many.set(handle_many);
  let caller_many = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_plugin_handle(slot_many);
  svc_el.call_with_context(&caller_many, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { priority: 0, event_name: "head".into() }).unwrap()).await.unwrap();
  let collected = bridge_el.collect_head_elements("/", "Home").await;
  assert_eq!(collected.len(), MAX_COLLECTED_HEAD_ELEMENTS, "must cap collected head elements");

  // 4. collect_head_elements enforces MAX_COLLECTED_HEAD_BYTES cap across hooks.
  let chunk_css = "a".repeat(32 * 1024);
  let big_els = vec![SsrHeadElement::Style(chunk_css)];
  let wasm_big = dir.path().join("big.wasm");
  std::fs::write(&wasm_big, build_static_plugin_wasm(&encode_postcard(&big_els).unwrap(), b"")).unwrap();
  let obs_big = cordis_package_wasm::WasmPluginObserver::new();
  let man_big = WasmPluginManifest::new("big");
  let comp_big = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_big)),
          cordis_package_wasm::CompileOptions { manifest: Some(man_big.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man_big.clone()), observer: Some(obs_big.clone()) },
    )
    .unwrap();
  let f_big = ctx.components().use_component_with(comp_big, Arc::new(cordis_package_wasm::WasmPluginConfig::empty()), cordis_core::FiberOptions::default()).unwrap();
  assert_eq!(f_big.settle().await, cordis_core::FiberSnapshot::Active);
  let handle_big = obs_big.latest_handle().unwrap();

  let bridge_bytes = SsrBridge::new();
  let svc_bytes = ssr_rpc_service(bridge_bytes.clone());
  let slot_big = WasmPluginHandleSlot::new();
  slot_big.set(handle_big);
  let hooks_needed = (MAX_COLLECTED_HEAD_BYTES / (32 * 1024)) + 2;
  let caller_big = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits).with_trusted(true).with_plugin_handle(slot_big);
  for i in 0..hooks_needed {
    svc_bytes.call_with_context(&caller_big, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { priority: i as i32, event_name: format!("head-{i}") }).unwrap()).await.unwrap();
  }
  let collected_bytes = bridge_bytes.collect_head_elements("/", "Home").await;
  assert_eq!(collected_bytes.len(), MAX_COLLECTED_HEAD_BYTES / (32 * 1024), "must stop once MAX_COLLECTED_HEAD_BYTES is reached");
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_bridge_builder_caps_slot_output_bounds_and_priority_ordering() {
  use cordis_cli::wasm_bridges::{SsrBridge, ssr_rpc_service};
  use cordis_package_sdk::services::ssr::FragmentBody as SsrFragmentBody;
  use cordis_package_sdk::services::ssr::HtmlNode as SsrHtmlNode;
  use cordis_package_sdk::services::ssr::RegisterHeadHookRequest;
  use cordis_package_sdk::services::ssr::RegisterSlotProviderRequest;
  use cordis_package_sdk::services::ssr::RenderFragmentRequest;
  use cordis_package_sdk::services::ssr::RenderFragmentResponse;
  use cordis_package_sdk::services::ssr::SlotProviderSource;
  use cordis_package_sdk::services::ssr::UnregisterSlotProviderRequest;
  use cordis_package_wasm::decode_postcard;

  // 1. Custom builder global caps + per-owner O(1) quota + unregister decrement.
  let bridge = SsrBridge::new().with_max_global_head_hooks(2).with_max_global_slot_providers(3).with_max_rendered_slot_bytes(10);
  let svc = ssr_rpc_service(bridge.clone());
  let limits = WasmResourceLimits { max_head_hooks_per_plugin: 2, ..WasmResourceLimits::default() };
  let owner1 = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits);
  let owner2 = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits);

  // Global head hook cap of 2 across two owners.
  svc.call_with_context(&owner1, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { priority: 10, event_name: "h1".into() }).unwrap()).await.unwrap();
  svc.call_with_context(&owner2, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { priority: 5, event_name: "h2".into() }).unwrap()).await.unwrap();
  let err =
    svc.call_with_context(&owner1, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { priority: 1, event_name: "h3".into() }).unwrap()).await.expect_err("custom global head cap");
  assert!(err.contains("global head hook limit exceeded (max 2)"), "got: {err}");

  // Per-owner slot cap of 2 and slot priority ordering (lower priority value wins).
  let s1: cordis_package_sdk::services::ssr::RegisterSlotProviderResponse = decode_postcard(
    &svc
      .call_with_context(
        &owner1,
        "register_slot_provider",
        encode_postcard(&RegisterSlotProviderRequest { priority: 20, slot_name: "banner".into(), source: SlotProviderSource::Text("low".into()) }).unwrap(),
      )
      .await
      .unwrap(),
  )
  .unwrap();
  let s2: cordis_package_sdk::services::ssr::RegisterSlotProviderResponse = decode_postcard(
    &svc
      .call_with_context(
        &owner1,
        "register_slot_provider",
        encode_postcard(&RegisterSlotProviderRequest { priority: 5, slot_name: "banner".into(), source: SlotProviderSource::Text("hi<>&\"123456".into()) }).unwrap(),
      )
      .await
      .unwrap(),
  )
  .unwrap();
  let per_owner_err = svc
    .call_with_context(
      &owner1,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { priority: 1, slot_name: "other".into(), source: SlotProviderSource::Text("x".into()) }).unwrap(),
    )
    .await
    .expect_err("per-plugin slot provider cap");
  assert!(per_owner_err.contains("slot provider limit exceeded (max 2)"), "got: {per_owner_err}");

  // Owner 2 can still register up to global cap 3, then 4th fails global cap.
  svc
    .call_with_context(
      &owner2,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { priority: 1, slot_name: "utf8".into(), source: SlotProviderSource::Text("éééééé".into()) }).unwrap(),
    )
    .await
    .unwrap();
  let global_slot_err = svc
    .call_with_context(
      &owner2,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { priority: 2, slot_name: "utf8".into(), source: SlotProviderSource::Text("z".into()) }).unwrap(),
    )
    .await
    .expect_err("custom global slot cap");
  assert!(global_slot_err.contains("global slot provider limit exceeded (max 3)"), "got: {global_slot_err}");

  // 2. Priority 5 wins over 20; render_slot caps HTML-escaped output to <= 10 bytes without splitting entities.
  // "hi<>&\"123456" -> raw truncated to 10 bytes = "hi<>&\"1234"; escaped char-by-char within 10 bytes = "hi&lt;&gt;" (10 bytes).
  let escaped = bridge.render_slot("banner", &[]).await.expect("banner slot");
  assert!(escaped.len() <= 10, "escaped slot must be <= 10 bytes, got {escaped:?} ({} bytes)", escaped.len());
  assert_eq!(escaped, "hi&lt;&gt;");

  // Multi-byte UTF-8 slot ("é" is 2 bytes each, 6 chars = 12 bytes) truncates cleanly on char boundary to 10 bytes (5 chars).
  let utf8_rendered = bridge.render_slot("utf8", &[]).await.expect("utf8 slot");
  assert_eq!(utf8_rendered, "ééééé");
  assert!(utf8_rendered.len() <= 10);

  // render_fragment RPC also caps raw slot text to max_rendered_slot_bytes.
  let frag_resp: RenderFragmentResponse = decode_postcard(
    &svc
      .call_with_context(&WasmRpcCallerContext::host(), "render_fragment", encode_postcard(&RenderFragmentRequest { path: "/".into(), fragment: "banner".into(), props: Vec::new() }).unwrap())
      .await
      .unwrap(),
  )
  .unwrap();
  assert_eq!(frag_resp.body, SsrFragmentBody::Nodes(vec![SsrHtmlNode::Text("hi<>&\"1234".into())]));

  // Unregistering priority 5 promotes priority 20 ("low") and frees owner1 quota.
  svc.call_with_context(&owner1, "unregister_slot_provider", encode_postcard(&UnregisterSlotProviderRequest { slot_id: s2.slot_id }).unwrap()).await.unwrap();
  assert_eq!(bridge.render_slot("banner", &[]).await.as_deref(), Some("low"));
  svc
    .call_with_context(
      &owner1,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { priority: 1, slot_name: "banner".into(), source: SlotProviderSource::Text("top".into()) }).unwrap(),
    )
    .await
    .expect("quota freed after unregister");
  assert_eq!(bridge.render_slot("banner", &[]).await.as_deref(), Some("top"));
  let _ = s1;
}

#[cfg(all(feature = "hmr", feature = "builder"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hmr_watches_and_atomically_reloads_sidecar_manifest_with_rollback() {
  use cordis_cli::builder::hmr::{HmrConfig, ReloadErrorPhase, ReloadEvent, WasmHmr};
  use cordis_core::{Context, FiberOptions, FiberSnapshot};
  use cordis_package_wasm::{WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmTrustPolicy};

  use crate::common::{build_trapping_init_plugin_wasm, setup_local_fs, wait_watcher_ready};

  let dir = TempDir::new("hmr-sidecar-manifest");
  let wasm_path = dir.path().join("plug.wasm");
  let sidecar_path = dir.path().join("plug.wasm.postcard");

  let v1_bytes = build_static_plugin_wasm(b"v1", b"ev1");
  let v1_hash = cordis_integrity::blake3_hash(&v1_bytes);
  std::fs::write(&wasm_path, &v1_bytes).unwrap();

  let mut m1 = WasmPluginManifest::new("plug-v1");
  m1.expected_blake3 = Some(v1_hash.to_hex());
  m1.limits = Some(cordis_package_wasm::WasmManifestLimits { max_payload_bytes: Some(128 * 1024), ..Default::default() });
  std::fs::write(&sidecar_path, encode_postcard(&m1).unwrap()).unwrap();

  let ctx = Context::new();
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(30), max_wait: Duration::from_millis(120), ..Default::default() });
  let obs = WasmPluginObserver::new();
  let compiled = loader
    .compile(
      cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
      cordis_package_wasm::CompileOptions { manifest: Some(m1.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(m1.clone()), observer: Some(obs.clone()) }).unwrap();
  hmr.register(&wasm_path, comp.clone(), m1.clone(), Some(obs)).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let fs = setup_local_fs();
  let watcher = hmr.watch_dir(&fs, url::Url::from_directory_path(dir.path()).unwrap()).unwrap();
  wait_watcher_ready(&watcher).await;
  let mut rx = hmr.subscribe();

  // 1. Update ONLY the sidecar manifest (.wasm.postcard) with new limits -> triggers watch reload (not skipped!).
  let mut m1_updated = m1.clone();
  m1_updated.limits = Some(cordis_package_wasm::WasmManifestLimits { max_payload_bytes: Some(256 * 1024), ..Default::default() });
  std::fs::write(&sidecar_path, encode_postcard(&m1_updated).unwrap()).unwrap();

  let ev1 = tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let env = rx.recv().await.unwrap();
      if matches!(env.event, ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. }) {
        return env.event;
      }
    }
  })
  .await
  .expect("sidecar manifest update should trigger HMR reload");
  assert!(matches!(ev1, ReloadEvent::Reloaded { replaced_fibers: 1, .. }), "got: {ev1:?}");
  assert_eq!(hmr.manifest(&wasm_path).unwrap().limits.as_ref().and_then(|l| l.max_payload_bytes), Some(256 * 1024));

  // 2. Update both .wasm and .wasm.postcard with new expected_blake3 -> succeeds without IntegrityMismatch.
  let v2_bytes = build_static_plugin_wasm(b"v2", b"ev2");
  let v2_hash = cordis_integrity::blake3_hash(&v2_bytes);
  let mut m2 = WasmPluginManifest::new("plug-v2");
  m2.expected_blake3 = Some(v2_hash.to_hex());
  m2.limits = Some(cordis_package_wasm::WasmManifestLimits { max_payload_bytes: Some(512 * 1024), ..Default::default() });
  std::fs::write(&wasm_path, &v2_bytes).unwrap();
  std::fs::write(&sidecar_path, encode_postcard(&m2).unwrap()).unwrap();

  let ev2 = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev2, ReloadEvent::Reloaded { ref plugin_name, replaced_fibers: 1, .. } if plugin_name == "plug-v2"), "got: {ev2:?}");
  assert_eq!(hmr.manifest(&wasm_path).unwrap().name, "plug-v2");

  // 3. Write trapping .wasm + updated .wasm.postcard -> settle fails and rolls back manifest to plug-v2.
  let trap_bytes = build_trapping_init_plugin_wasm();
  let trap_hash = cordis_integrity::blake3_hash(&trap_bytes);
  let mut m3 = WasmPluginManifest::new("plug-v3-bad");
  m3.expected_blake3 = Some(trap_hash.to_hex());
  std::fs::write(&wasm_path, &trap_bytes).unwrap();
  std::fs::write(&sidecar_path, encode_postcard(&m3).unwrap()).unwrap();

  let ev3 = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev3, ReloadEvent::Failed { ref error, .. } if error.phase == ReloadErrorPhase::SettleRollback), "got: {ev3:?}");
  assert_eq!(hmr.manifest(&wasm_path).unwrap().name, "plug-v2", "manifest must roll back on settle failure");
  hmr.dispose();
}

#[cfg(all(feature = "hmr", feature = "builder"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_no_hmr_skips_hmr_server_and_rebuilds_cleanly() {
  use cordis_cli::builder::run_dev_with_shutdown_and_cli_env;
  use cordis_cli::cli::DevOptions;
  use cordis_cli::runtime::config::BuildRunOptions;

  let dir = TempDir::new("dev-no-hmr");
  let src_dir = dir.path().join("src_plug");
  std::fs::create_dir_all(&src_dir).unwrap();
  let out_wasm = dir.path().join("dist/plug.wasm");
  let marker_src = src_dir.join("main.rs");
  std::fs::write(&marker_src, "// v1\n").unwrap();

  // Write a valid .wasm fixture that the custom build command copies into dist/plug.wasm.
  let fixture_wasm = dir.path().join("fixture.wasm");
  std::fs::write(&fixture_wasm, build_static_plugin_wasm(b"ok", b"ev")).unwrap();

  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(
    &cfg_path,
    format!(
      "- id: plug\n  name: dist/plug.wasm\n  builds:\n    - id: plug\n      source: src_plug\n      toolchain: rust\n      build: [cp, \"{}\", \"{}\"]\n      output: dist/plug.wasm\n",
      fixture_wasm.display(),
      out_wasm.display()
    ),
  )
  .unwrap();

  let hmr_port = crate::common::free_loopback_port();
  let env_opts = EnvLoadOptions { no_env: true, ..Default::default() };
  let dev_opts = DevOptions {
    config: WorkerConfig {
      base_url: Some(dir.path().to_string_lossy().into_owned()),
      path: cfg_path.to_string_lossy().into_owned(),
      env: env_opts.clone(),
      allow_unsigned_wasm: true,
      ..Default::default()
    },
    build: BuildRunOptions::default(),
    plugins: Vec::new(),
    skip_build: false,
    env: env_opts,
    debounce_ms: 40,
    hmr_port,
    hmr_port_explicit: true,
    no_hmr: true,
  };
  let env_res = cordis_cli::cli::env::loader::load_cli_env_for_config_with_process_env(&dev_opts.config.path, &dev_opts.config.env, &BTreeMap::new()).unwrap();

  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
  let (tx, rx) = tokio::sync::oneshot::channel();
  let dev_task = tokio::spawn(async move {
    run_dev_with_shutdown_and_cli_env(dev_opts, &env_res, async move {
      let _ = ready_tx.send(());
      let _ = rx.await;
    })
    .await
  });

  tokio::time::timeout(Duration::from_secs(5), ready_rx).await.expect("dev server startup timed out").expect("dev exited before ready");
  assert!(out_wasm.is_file(), "initial build artifact should exist");

  // With --no-hmr, the HMR HTTP server port must NOT be listening.
  assert!(tokio::net::TcpStream::connect(("127.0.0.1", hmr_port)).await.is_err(), "HMR port must not be bound when --no-hmr is set");

  // Trigger a source change and verify rebuild executes cleanly without HMR via event-driven watch.
  let watch_fs = cordis_fs::Fs::new();
  let _watch_mount = watch_fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  let out_dir = out_wasm.parent().expect("out_wasm parent");
  let out_url = url::Url::from_directory_path(std::fs::canonicalize(out_dir).unwrap_or_else(|_| out_dir.to_path_buf())).unwrap();
  let (chg_tx, mut chg_rx) = tokio::sync::mpsc::channel::<()>(8);
  let out_name = out_wasm.file_name().unwrap().to_string_lossy().into_owned();
  let out_watcher = watch_fs
    .watch_with(out_url, cordis_fs::WatchOptions { debounce_ms: Some(10), filter: Some(cordis_fs::WatchFilter::Predicate(Arc::new(move |rel: &str, _| rel.replace('\\', "/").ends_with(&out_name)))) })
    .unwrap();
  let out_unsub = out_watcher.on_change(move |_| {
    let _ = chg_tx.try_send(());
  });
  crate::common::wait_watcher_ready(&out_watcher).await;

  let v2_bytes = build_static_plugin_wasm(b"v2-rebuilt", b"ev");
  std::fs::write(&fixture_wasm, &v2_bytes).unwrap();
  std::fs::write(&marker_src, "// v2\n").unwrap();
  let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
  while std::fs::read(&out_wasm).ok().as_deref() != Some(v2_bytes.as_slice()) {
    tokio::time::timeout_at(deadline, chg_rx.recv()).await.expect("source change should trigger rebuild even with --no-hmr").expect("watcher channel closed");
  }
  out_unsub();
  out_watcher.dispose();

  let _ = tx.send(());
  let code = dev_task.await.unwrap().expect("dev should exit cleanly");
  assert_eq!(code, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_wasm_manifest_applies_to_cordis_yml_plugins_and_rejects_unnamed() {
  let dir = TempDir::new("cli-wasm-manifest-yml");
  let wasm_a = dir.path().join("alpha.wasm");
  std::fs::write(&wasm_a, build_static_plugin_wasm(b"ok", b"ev")).unwrap();

  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "- id: alpha\n  name: \"./alpha.wasm\"\n").unwrap();

  let man_a = dir.path().join("alpha.manifest.json");
  std::fs::write(&man_a, r#"{"name":"alpha","allowed_events":["ev:from-cli-manifest"]}"#).unwrap();

  let cfg = WorkerConfig {
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    path: cfg_path.to_string_lossy().into_owned(),
    env: EnvLoadOptions { no_env: true, ..Default::default() },
    allow_unsigned_wasm: true,
    wasm_plugins: Vec::new(),
    wasm_manifests: vec![man_a.to_string_lossy().into_owned()],
    ..Default::default()
  };
  let penv = BTreeMap::new();
  let svc = build_logger(&cfg).unwrap();
  let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot with cordis.yml plugin and --wasm-manifest");
  let loaded = rt.include().wasm_plugins().all();
  assert_eq!(loaded.len(), 1);
  assert!(loaded[0].manifest.allowed_events.contains("ev:from-cli-manifest"), "manifest capabilities must apply to cordis.yml plugin by spec_id()");
  rt.shutdown().await;

  // Unnamed manifest must be rejected when config.wasm_plugins is empty.
  let unnamed = dir.path().join("unnamed.manifest.json");
  std::fs::write(&unnamed, r#"{"name":"","allowed_events":["ev:anon"]}"#).unwrap();
  let bad_cfg = WorkerConfig { wasm_manifests: vec![unnamed.to_string_lossy().into_owned()], ..cfg };
  let err = match NativeRuntime::boot_with_env(&bad_cfg, &svc.logger("cordis"), Some(&penv)).await {
    Ok(_) => panic!("unnamed --wasm-manifest without --wasm must fail closed"),
    Err(e) => e,
  };
  assert!(err.to_string().contains("unnamed"), "unexpected error: {err}");
}

#[cfg(feature = "hmr")]
#[tokio::test]
async fn wasm_hmr_respects_configured_channel_capacity_and_clamps_zero() {
  use cordis_cli::builder::hmr::{HmrConfig, ReloadEvent, WasmHmr};
  use cordis_core::Context;
  use cordis_package_wasm::{WasmPluginLoader, WasmResourceLimits};

  let ctx = Context::new();
  let loader = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap();

  // channel_capacity == 0 clamps to 1 without panicking.
  let hmr_zero = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { channel_capacity: 0, ..Default::default() });
  let mut rx_zero = hmr_zero.subscribe();
  hmr_zero.publish_event(ReloadEvent::FullReload { reason: "one".into() });
  hmr_zero.publish_event(ReloadEvent::FullReload { reason: "two".into() });
  assert!(matches!(rx_zero.recv().await, Err(tokio::sync::broadcast::error::RecvError::Lagged(1))));

  // channel_capacity == 2 retains 2 events and lags on the 3rd (proving it is not hardcoded to 64).
  let hmr_two = WasmHmr::new(ctx.clone(), loader, HmrConfig { channel_capacity: 2, ..Default::default() });
  let mut rx_two = hmr_two.subscribe();
  hmr_two.publish_event(ReloadEvent::FullReload { reason: "e1".into() });
  hmr_two.publish_event(ReloadEvent::FullReload { reason: "e2".into() });
  hmr_two.publish_event(ReloadEvent::FullReload { reason: "e3".into() });
  assert!(matches!(rx_two.recv().await, Err(tokio::sync::broadcast::error::RecvError::Lagged(1))));
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn template_config_schema_and_parser_validate_all_seven_limits_and_reject_unknown_keys() {
  let schema_str = cordis_cli::runtime::diagnostics::export_config_json_schema(Some("@cordisjs/template")).expect("export @cordisjs/template schema");
  let schema: serde_json::Value = serde_json::from_str(&schema_str).expect("valid JSON schema");
  let props = schema["properties"].as_object().expect("template schema properties");
  for key in ["max_fuel", "max_depth", "max_loop_iterations", "max_allocations", "max_artifacts", "max_source_bytes", "max_scoped_per_shard"] {
    assert!(props.contains_key(key), "template schema missing property `{key}`: {props:?}");
    assert_eq!(props[key]["minimum"].as_u64(), Some(1), "template schema `{key}` must require minimum 1");
  }
  assert_eq!(schema["additionalProperties"].as_bool(), Some(false), "template schema must reject unknown keys");

  #[cfg(feature = "template")]
  {
    use cordis_cli::WorkerConfig;
    use cordis_cli::runtime::worker::{NativeRuntime, build_logger};
    use std::collections::BTreeMap;

    let dir = TempDir::new("tpl-cfg-limits");
    let boot_with = |yaml: &str| {
      let p = dir.path().join("cordis.yml");
      std::fs::write(&p, yaml).unwrap();
      let mut cfg = WorkerConfig { base_url: Some(dir.path().to_string_lossy().into_owned()), path: p.to_string_lossy().into_owned(), ..WorkerConfig::default() };
      cfg.env.no_env = true;
      cfg
    };

    // Valid config with all 7 numeric limits boots cleanly.
    let valid_cfg = boot_with(
      "- id: tpl\n  name: '@cordisjs/template'\n  config:\n    max_fuel: 1000\n    max_depth: 16\n    max_loop_iterations: 500\n    max_allocations: 2000\n    max_artifacts: 64\n    max_source_bytes: 8192\n    max_scoped_per_shard: 32\n",
    );
    let log_svc = build_logger(&valid_cfg).unwrap();
    let rt = NativeRuntime::boot_with_env(&valid_cfg, &log_svc.logger("cordis"), Some(&BTreeMap::new())).await.expect("valid 7-limit template config must boot");
    rt.shutdown().await;

    // Every numeric limit must reject 0.
    for key in ["max_fuel", "max_depth", "max_loop_iterations", "max_allocations", "max_artifacts", "max_source_bytes", "max_scoped_per_shard"] {
      let bad_cfg = boot_with(&format!("- id: tpl\n  name: '@cordisjs/template'\n  config:\n    {key}: 0\n"));
      let err = NativeRuntime::boot_with_env(&bad_cfg, &log_svc.logger("cordis"), Some(&BTreeMap::new())).await.err().unwrap_or_else(|| panic!("{key}=0 must be rejected"));
      assert!(err.to_string().contains(key) || err.to_string().contains(">= 1"), "unexpected error for {key}=0: {err}");
    }

    // Unknown keys must be rejected.
    let unk_cfg = boot_with("- id: tpl\n  name: '@cordisjs/template'\n  config:\n    unknown_knob: 1\n");
    let err = NativeRuntime::boot_with_env(&unk_cfg, &log_svc.logger("cordis"), Some(&BTreeMap::new())).await.err().expect("unknown template config key must be rejected");
    assert!(err.to_string().contains("unknown_knob") || err.to_string().contains("unknown field"), "unexpected unknown-key error: {err}");
  }
}

#[test]
fn parse_fs_intercept_standalone_restrictions_fail_closed() {
  use cordis_cli::runtime::include::parse_fs_intercept;
  use cordis_fs::FsPermissionSet;
  use cordis_spec::ConfigValue;

  // Standalone `read_only: true` produces read-only permissions (never full read/write).
  let ro_only = ConfigValue::object(vec![("read_only".into(), ConfigValue::Bool(true))]);
  let parsed = parse_fs_intercept(&ro_only).expect("standalone read_only: true parses");
  let rules = parsed.rules().expect("read_only must produce explicit rules");
  assert_eq!(rules.len(), 1);
  assert!(!rules[0].permissions.contains(FsPermissionSet::WRITE), "read_only must not grant WRITE");
  assert!(rules[0].permissions.contains(FsPermissionSet::READ), "read_only must grant READ");

  // Unknown key in fs intercept object must fail closed.
  let bad_key = ConfigValue::object(vec![("root".into(), ConfigValue::String("data".into())), ("typo".into(), ConfigValue::Bool(true))]);
  assert!(parse_fs_intercept(&bad_key).is_err(), "unknown key in fs intercept must fail closed");
}
