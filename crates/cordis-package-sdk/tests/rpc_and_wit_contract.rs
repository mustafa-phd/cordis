#![forbid(unsafe_code)]

use std::path::Path;

const POLYGLOT_EXAMPLES: &[&str] = &["wasm-plugin-c", "wasm-plugin-cpp", "wasm-plugin-go", "wasm-plugin-js", "wasm-plugin-python", "wasm-plugin-ts"];

const STALE_WIT_MARKERS: &[&str] = &["cordis:plugin@0.2.0", "interface lifecycle", "on-http-request", "on-fs-watch", "on-ssr-head", "on-ssr-slot"];

#[test]
fn polyglot_examples_match_canonical_wit_byte_for_byte() {
  let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
  let repo_root = manifest_dir.parent().and_then(Path::parent).expect("repository root");
  let examples_dir = repo_root.join("examples");

  let canonical_path = repo_root.join("crates/cordis-package-wasm/wit/plugin.wit");
  let canonical_bytes = std::fs::read(&canonical_path).expect("read canonical crates/cordis-package-wasm/wit/plugin.wit");
  let canonical_text = std::str::from_utf8(&canonical_bytes).expect("canonical WIT must be valid UTF-8");
  assert!(canonical_text.contains("package cordis:plugin@1.0.0;"));
  assert!(canonical_text.contains("world plugin {"));

  let shared_wit_path = examples_dir.join("wit/cordis-plugin.wit");
  let actual_bytes = std::fs::read(&shared_wit_path).unwrap_or_else(|e| panic!("failed to read {}: {e}", shared_wit_path.display()));
  assert_eq!(actual_bytes, canonical_bytes, "{} must be byte-identical to {}", shared_wit_path.display(), canonical_path.display());

  let actual_text = std::str::from_utf8(&actual_bytes).expect("example WIT must be valid UTF-8");
  for marker in STALE_WIT_MARKERS {
    assert!(!actual_text.contains(marker), "{} contains stale 0.2.0 symbol {marker:?}", shared_wit_path.display());
  }

  for example in POLYGLOT_EXAMPLES {
    let dup_wit_path = examples_dir.join(example).join("wit/cordis-plugin.wit");
    assert!(!dup_wit_path.exists(), "{} should use shared examples/wit/cordis-plugin.wit instead of a duplicate copy", dup_wit_path.display());
  }
}

#[test]
fn examples_have_no_stale_0_2_0_references() {
  let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
  let repo_root = manifest_dir.parent().and_then(Path::parent).expect("repository root");
  let examples_dir = repo_root.join("examples");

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
