use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_example_wasmtime_plugin::{
  DemoCliArgs, DemoConfigMode, PluginRequest, PluginResponse, build_demo_config, build_demo_wire_config, create_demo_loader, parse_demo_args, parse_profile_args, resolve_compiled_plugin_wasm,
  resolve_guest_target_dir, run_plugin_demo, run_plugin_demo_with_config, sign_plugin_with_ephemeral_key,
};
use cordis_package_wasm::wire::config::{MAX_CONFIG_DECODE_DEPTH, WireConfigValue};
use cordis_package_wasm::{
  CompileOptions, ComponentOptions, WasmHostError, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmResourceProfile, WasmRpcService, WasmSource, WasmTrustPolicy, encode_postcard,
  wasm_signature_sidecar_path,
};

#[test]
fn parses_profile_cli_flags_and_rejects_invalid_values() {
  assert_eq!(parse_profile_args::<[&str; 0], &str>([]).unwrap(), WasmResourceProfile::Standard);
  assert_eq!(parse_profile_args(["--profile", "minimal"]).unwrap(), WasmResourceProfile::Minimal);
  assert_eq!(parse_profile_args(["--profile", "standard"]).unwrap(), WasmResourceProfile::Standard);
  assert_eq!(parse_profile_args(["--profile", "polyglot"]).unwrap(), WasmResourceProfile::Polyglot);
  assert_eq!(parse_profile_args(["--profile=polyglot"]).unwrap(), WasmResourceProfile::Polyglot);
  assert!(parse_profile_args(["--profile"]).is_err());
  assert!(parse_profile_args(["--profile", "unlimited"]).is_err());
  assert!(parse_profile_args(["--unknown"]).is_err());
}

#[test]
fn parses_demo_cli_flags_for_profile_and_config_mode() {
  assert_eq!(parse_demo_args::<[&str; 0], &str>([]).unwrap(), DemoCliArgs { profile: WasmResourceProfile::Standard, config_mode: DemoConfigMode::Wire });
  assert_eq!(parse_demo_args(["--profile", "polyglot", "--config-mode", "raw"]).unwrap(), DemoCliArgs { profile: WasmResourceProfile::Polyglot, config_mode: DemoConfigMode::Raw });
  assert_eq!(parse_demo_args(["--config-mode=wire"]).unwrap(), DemoCliArgs { profile: WasmResourceProfile::Standard, config_mode: DemoConfigMode::Wire });
  assert_eq!(parse_demo_args(["--config-mode=empty"]).unwrap(), DemoCliArgs { profile: WasmResourceProfile::Standard, config_mode: DemoConfigMode::Empty });
  assert!(parse_demo_args(["--config-mode"]).is_err());
  assert!(parse_demo_args(["--config-mode", "json"]).is_err());
  assert!(parse_demo_args(["--unknown"]).is_err());
}

#[tokio::test]
async fn runs_compiled_wasm32_wasip2_guest_with_wire_config_value_and_empty_config() {
  let (wire_reply, wire_rpc) = run_plugin_demo_with_config(WasmResourceProfile::Standard, build_demo_wire_config("Hola")).await.expect("wire config demo should succeed");
  assert_eq!(wire_reply, PluginResponse { greeting: "Hola, Cordis!".to_owned(), count: 42, plugin: "cordis-example-wasm-plugin".to_owned() });
  assert_eq!(wire_rpc, PluginResponse { greeting: "Hello from Wasmtime host, Wasmtime!".to_owned(), count: 10, plugin: "host-greeter-rpc".to_owned() });

  let (empty_reply, empty_rpc) = run_plugin_demo_with_config(WasmResourceProfile::Standard, WasmPluginConfig::empty()).await.expect("empty config demo should succeed");
  assert_eq!(empty_reply, PluginResponse { greeting: "Hello, Cordis!".to_owned(), count: 42, plugin: "cordis-example-wasm-plugin".to_owned() });
  assert_eq!(empty_rpc, PluginResponse { greeting: "Hello from Wasmtime host, Wasmtime!".to_owned(), count: 10, plugin: "host-greeter-rpc".to_owned() });

  // Trailing bytes after a valid WireConfigValue::Object must be rejected.
  let mut trailing = build_demo_wire_config("Hola").into_bytes();
  trailing.push(0x00);
  let trailing_err = run_plugin_demo_with_config(WasmResourceProfile::Standard, WasmPluginConfig::from_raw(trailing)).await.expect_err("trailing bytes must be rejected");
  assert!(trailing_err.to_string().contains("failed to activate"), "unexpected error: {trailing_err}");

  // Nesting deeper than MAX_CONFIG_DECODE_DEPTH must be rejected.
  let mut deep = WireConfigValue::Null;
  for _ in 0..=MAX_CONFIG_DECODE_DEPTH {
    deep = WireConfigValue::Array(vec![deep]);
  }
  let deep_cfg = WasmPluginConfig::from_value(&WireConfigValue::Object(vec![("deep".to_owned(), deep), ("greeting".to_owned(), WireConfigValue::String("Hola".to_owned()))])).unwrap();
  let deep_err = run_plugin_demo_with_config(WasmResourceProfile::Standard, deep_cfg).await.expect_err("over-deep WireConfigValue must be rejected");
  assert!(deep_err.to_string().contains("failed to activate"), "unexpected error: {deep_err}");

  // Raw positional PluginConfig bytes must fail activation under ConfigEncoding::Wire.
  let raw_err = run_plugin_demo_with_config(WasmResourceProfile::Standard, build_demo_config("Welcome")).await.expect_err("raw config must fail activation under ConfigEncoding::Wire");
  assert!(raw_err.to_string().contains("failed to activate"), "unexpected error: {raw_err}");
}

#[tokio::test]
async fn runs_compiled_wasm32_wasip2_guest_with_postcard_config_and_rpc() {
  for profile in [WasmResourceProfile::Minimal, WasmResourceProfile::Standard, WasmResourceProfile::Polyglot] {
    let (local_reply, rpc_reply) = run_plugin_demo(profile).await.unwrap_or_else(|err| panic!("wasmtime plugin demo failed for {profile}: {err}"));

    assert_eq!(local_reply, PluginResponse { greeting: "Welcome, Cordis!".to_owned(), count: 42, plugin: "cordis-example-wasm-plugin".to_owned() });
    assert_eq!(rpc_reply, PluginResponse { greeting: "Hello from Wasmtime host, Wasmtime!".to_owned(), count: 10, plugin: "host-greeter-rpc".to_owned() });
  }
}

#[tokio::test]
async fn enforces_inject_capability_scoping_on_compiled_guest() {
  let ctx = Context::new();
  let greeter = Arc::new(WasmRpcService::new_sync("greeter", |_method, _payload| encode_postcard(&"ok").map_err(|err| err.to_string())));
  ctx.provide_named("greeter", greeter).unwrap();

  let wasm_path = resolve_compiled_plugin_wasm().unwrap();
  let trusted_key = sign_plugin_with_ephemeral_key(&wasm_path).unwrap();
  let loader = create_demo_loader(WasmResourceProfile::Standard, trusted_key).unwrap();
  let compiled = loader.compile(WasmSource::File(wasm_path), CompileOptions::default()).await.unwrap().unwrap();
  let observer = WasmPluginObserver::new();
  // Omit "greeter" from Inject to verify the host denies the capability call.
  let component = loader.into_component(compiled, ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(observer.clone()) }).unwrap();

  let plugin_config = build_demo_wire_config("Hello");
  let fiber = ctx.use_component_with(component, Arc::new(plugin_config), FiberOptions::default()).unwrap();

  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("plugin handle");

  let req = PluginRequest { name: "Blocked".to_owned(), count: 1 };
  let err = handle.call_service_typed::<PluginRequest, PluginResponse>("example", "host_greet", &req).await.expect_err("host_greet must be denied without Inject(\"greeter\")");
  assert!(err.to_string().contains("capability denied"), "expected capability denied error, got: {err}");

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn denies_service_provide_without_allowed_provides() {
  let ctx = Context::new();
  let wasm_path = resolve_compiled_plugin_wasm().unwrap();
  let trusted_key = sign_plugin_with_ephemeral_key(&wasm_path).unwrap();
  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Standard).unwrap().with_trusted_key(trusted_key).with_allowed_events(["lifecycle:disposed"]);
  let compiled = loader.compile(WasmSource::File(wasm_path), CompileOptions::default()).await.unwrap().unwrap();
  let component = loader.into_component(compiled, ComponentOptions::default()).unwrap();

  let plugin_config = build_demo_wire_config("Hello");
  let fiber = ctx.use_component_with(component, Arc::new(plugin_config), FiberOptions::default()).unwrap();

  match fiber.settle().await {
    FiberSnapshot::Failed { reason } => {
      assert!(reason.contains("capability denied") && reason.contains("example"), "expected provide capability denied error for example, got: {reason}");
    }
    other => panic!("expected Failed snapshot due to provide capability denial, got: {other:?}"),
  }

  fiber.dispose().await.unwrap();
}

#[test]
fn resolve_guest_target_dir_falls_back_when_unset_or_empty() {
  let guest_dir = Path::new("/workspace/examples/wasm-plugin");
  let expected = guest_dir.join("target");

  assert_eq!(resolve_guest_target_dir(guest_dir, None), expected);
  assert_eq!(resolve_guest_target_dir(guest_dir, Some(OsStr::new(""))), expected);
}

#[test]
fn resolve_guest_target_dir_preserves_relative_and_absolute_paths() {
  let guest_dir = Path::new("/workspace/examples/wasm-plugin");

  assert_eq!(resolve_guest_target_dir(guest_dir, Some(OsStr::new("custom-target"))), PathBuf::from("custom-target"));
  assert_eq!(resolve_guest_target_dir(guest_dir, Some(OsStr::new("/tmp/cordis-custom-target"))), PathBuf::from("/tmp/cordis-custom-target"));
}

#[tokio::test]
async fn enforces_strict_ml_dsa_65_verification_policy() {
  let wasm_path = resolve_compiled_plugin_wasm().unwrap();
  let trusted_key = sign_plugin_with_ephemeral_key(&wasm_path).unwrap();
  let loader = create_demo_loader(WasmResourceProfile::Polyglot, trusted_key).unwrap();
  assert_eq!(loader.trust_policy(), WasmTrustPolicy::Strict);
  assert_eq!(loader.limits().max_wasm_module_bytes, 64 * 1024 * 1024);

  // A strict loader without the trusted key must reject the signed artifact.
  let untrusted_loader = WasmPluginLoader::with_defaults().unwrap();
  assert_eq!(untrusted_loader.trust_policy(), WasmTrustPolicy::Strict);
  match untrusted_loader.compile(WasmSource::File(wasm_path.clone()), CompileOptions::default()).await {
    Err(WasmHostError::UntrustedKey { .. }) => {}
    Err(other) => panic!("expected UntrustedKey, got: {other}"),
    Ok(_) => panic!("strict loader without trusted key must reject signed artifact"),
  }

  // A strict loader must reject an unsigned copy with MissingSignature.
  let unsigned_copy = std::env::temp_dir().join(format!("cordis-unsigned-test-{}.wasm", std::process::id()));
  let _ = std::fs::remove_file(wasm_signature_sidecar_path(&unsigned_copy));
  std::fs::copy(&wasm_path, &unsigned_copy).unwrap();
  let missing_res = loader.compile(WasmSource::File(unsigned_copy.clone()), CompileOptions::default()).await;
  let _ = std::fs::remove_file(&unsigned_copy);
  match missing_res {
    Err(WasmHostError::MissingSignature { .. }) => {}
    Err(other) => panic!("expected MissingSignature, got: {other}"),
    Ok(_) => panic!("strict loader must reject unsigned .wasm without .wasm.sig"),
  }
}

#[tokio::test]
async fn signs_and_compiles_in_parallel_without_sidecar_truncation() {
  let wasm_path = resolve_compiled_plugin_wasm().unwrap();
  let expected_key = sign_plugin_with_ephemeral_key(&wasm_path).unwrap();

  let mut tasks = Vec::new();
  for idx in 0..16 {
    let path = wasm_path.clone();
    let key = expected_key.clone();
    tasks.push(tokio::spawn(async move {
      let signed_key = tokio::task::spawn_blocking({
        let path = path.clone();
        move || sign_plugin_with_ephemeral_key(&path).map_err(|err| err.to_string())
      })
      .await
      .unwrap()
      .unwrap();
      assert_eq!(signed_key, key);

      // Untrusted strict loader must always observe UntrustedKey (never truncated postcard decode error).
      let untrusted_loader = WasmPluginLoader::with_defaults().unwrap();
      match untrusted_loader.compile(WasmSource::File(path.clone()), CompileOptions::default()).await {
        Err(WasmHostError::UntrustedKey { .. }) => {}
        Err(other) => panic!("expected UntrustedKey during parallel signing, got: {other}"),
        Ok(_) => panic!("untrusted loader must reject signed artifact"),
      }

      // Exercise trusted parallel compilation alongside concurrent signing and verification.
      if idx < 4 {
        let trusted_loader = create_demo_loader(WasmResourceProfile::Standard, signed_key).unwrap();
        let compiled = trusted_loader.compile(WasmSource::File(path), CompileOptions::default()).await.unwrap();
        assert!(compiled.is_some());
      }
    }));
  }

  for task in tasks {
    task.await.unwrap();
  }
}

#[tokio::test]
async fn resigns_isolated_copy_after_sidecar_removal_without_stale_temp_files() {
  let wasm_path = resolve_compiled_plugin_wasm().unwrap();
  let test_dir = std::env::temp_dir().join(format!("cordis-wasmtime-resign-test-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&test_dir);
  std::fs::create_dir_all(&test_dir).unwrap();

  let isolated_copy = test_dir.join("plugin.wasm");
  let sidecar_path = wasm_signature_sidecar_path(&isolated_copy);
  std::fs::copy(&wasm_path, &isolated_copy).unwrap();

  let key_first = sign_plugin_with_ephemeral_key(&isolated_copy).unwrap();
  assert!(sidecar_path.exists());

  // Removing the sidecar must cause the next sign call to atomically recreate it.
  std::fs::remove_file(&sidecar_path).unwrap();
  assert!(!sidecar_path.exists());

  let key_second = sign_plugin_with_ephemeral_key(&isolated_copy).unwrap();
  assert_eq!(key_first, key_second);
  assert!(sidecar_path.exists());

  let loader = create_demo_loader(WasmResourceProfile::Standard, key_second).unwrap();
  let compiled = loader.compile(WasmSource::File(isolated_copy.clone()), CompileOptions::default()).await.unwrap();
  assert!(compiled.is_some());

  let entries: Vec<String> = std::fs::read_dir(&test_dir).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
  assert!(!entries.iter().any(|name| name.contains(".tmp.")), "unexpected stale temp sidecar files: {entries:?}");

  let _ = std::fs::remove_dir_all(&test_dir);
}
