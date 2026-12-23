#![forbid(unsafe_code)]

use std::path::Path;

use cordis_package_sdk::prelude::*;
use cordis_package_sdk::testing::TestHarness;

const POLYGLOT_EXAMPLES: &[&str] = &["wasm-plugin-c", "wasm-plugin-cpp", "wasm-plugin-go", "wasm-plugin-js", "wasm-plugin-python", "wasm-plugin-ts"];

const STALE_WIT_MARKERS: &[&str] = &["cordis:plugin@0.2.0", "interface lifecycle", "on-http-request", "on-fs-watch", "on-ssr-head", "on-ssr-slot"];

#[test]
fn rpc_env_list_invokes_list_keys_method() {
  let harness = TestHarness::new();
  harness.register_typed_service::<(), env::EnvListResponse, _>(SERVICE_ENV, "list_keys", |()| Ok(env::EnvListResponse { keys: vec![String::from("APP_ENV"), String::from("LOG_LEVEL")] }));

  let keys = rpc::env::list().unwrap();
  assert_eq!(keys, vec![String::from("APP_ENV"), String::from("LOG_LEVEL")]);
}

#[test]
fn rpc_env_list_rejects_legacy_list_only_host() {
  let harness = TestHarness::new();
  harness.register_typed_service::<(), env::EnvListResponse, _>(SERVICE_ENV, "list", |()| Ok(env::EnvListResponse { keys: vec![String::from("LEGACY")] }));

  let err = rpc::env::list().unwrap_err();
  assert!(err.contains("list_keys"), "expected rpc::env::list to call \"list_keys\", got error: {err}");
}

#[test]
fn rpc_env_get_and_variables_list_contract() {
  let harness = TestHarness::new();
  harness.register_typed_service::<env::EnvGetRequest, env::EnvGetResponse, _>(SERVICE_ENV, "get", |req| Ok(env::EnvGetResponse { value: (req.key == "APP_ENV").then(|| String::from("prod")) }));
  harness.register_typed_service::<(), variables::VariableListKeysResponse, _>(SERVICE_VARIABLES, "list_keys", |()| Ok(variables::VariableListKeysResponse { keys: vec![String::from("tenant")] }));

  assert_eq!(rpc::env::get("APP_ENV").unwrap(), Some(String::from("prod")));
  assert_eq!(rpc::env::get("MISSING").unwrap(), None);
  assert_eq!(rpc::variables::list().unwrap(), vec![String::from("tenant")]);
}

#[test]
fn polyglot_examples_match_canonical_wit_byte_for_byte() {
  let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
  let examples_dir = manifest_dir.parent().expect("examples directory");
  let repo_root = examples_dir.parent().expect("repository root");

  let canonical_path = repo_root.join("crates/cordis-package-wasm/wit/plugin.wit");
  let canonical_bytes = std::fs::read(&canonical_path).expect("read canonical crates/cordis-package-wasm/wit/plugin.wit");
  let canonical_text = std::str::from_utf8(&canonical_bytes).expect("canonical WIT must be valid UTF-8");
  assert!(canonical_text.contains("package cordis:plugin@1.0.0;"));
  assert!(canonical_text.contains("world plugin {"));

  for example in POLYGLOT_EXAMPLES {
    let wit_path = examples_dir.join(example).join("wit/cordis-plugin.wit");
    let actual_bytes = std::fs::read(&wit_path).unwrap_or_else(|e| panic!("failed to read {}: {e}", wit_path.display()));
    assert_eq!(actual_bytes, canonical_bytes, "{} must be byte-identical to {}", wit_path.display(), canonical_path.display());

    let actual_text = std::str::from_utf8(&actual_bytes).expect("example WIT must be valid UTF-8");
    for marker in STALE_WIT_MARKERS {
      assert!(!actual_text.contains(marker), "{} contains stale 0.2.0 symbol {marker:?}", wit_path.display());
    }
  }
}

#[test]
fn examples_have_no_stale_0_2_0_references() {
  let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
  let examples_dir = manifest_dir.parent().expect("examples directory");

  let files_to_check = [
    "wasm-plugin/Cargo.toml", "wasm-plugin/README.md", "wasmtime-plugin/README.md", "wasm-plugin-c/README.md", "wasm-plugin-c/src/plugin.c", "wasm-plugin-cpp/README.md",
    "wasm-plugin-cpp/src/plugin.cpp", "wasm-plugin-go/README.md", "wasm-plugin-go/main.go", "wasm-plugin-js/README.md", "wasm-plugin-js/src/plugin.js", "wasm-plugin-python/README.md",
    "wasm-plugin-python/app.py", "wasm-plugin-python/pyproject.toml", "wasm-plugin-ts/README.md", "wasm-plugin-ts/src/plugin.ts",
  ];

  for rel in files_to_check {
    let path = examples_dir.join(rel);
    let content = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    assert!(!content.contains("0.2.0"), "{} still references 0.2.0", path.display());
    assert!(!content.contains("lifecycle.on-event"), "{} still references lifecycle.on-event", path.display());
  }
}
