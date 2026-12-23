use std::path::{Path, PathBuf};

use cordis_cli::builder::{detect_plugin_toolchain, matches_source_watch_path_with_filters, preset_build_steps};
use cordis_cli::config::{PluginToolchain, SUPPORTED_WIT_WORLDS, validate_wit_world};
use cordis_cli::scaffold::{BUILTIN_TEMPLATES, BuiltinTemplate, CANONICAL_CORDIS_PLUGIN_WIT};

use crate::common::TempDir;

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

  // 1. Every embedded CLI WASM template has exact WIT parity and zero 0.2.0 symbols.
  for &tpl in BUILTIN_TEMPLATES {
    if tpl.name().starts_with("wasm-plugin") {
      let wit = tpl.files().iter().find(|f| f.path == "wit/cordis-plugin.wit").unwrap_or_else(|| panic!("{} missing wit/cordis-plugin.wit", tpl.name()));
      assert_eq!(wit.contents, canonical_wit, "{} WIT file drifted from canonical plugin.wit", tpl.name());
    }
    for file in tpl.files() {
      for forbidden in FORBIDDEN_0_2_0_SYMBOLS {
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
fn wit_world_validation_removes_plugin_with_schema_and_js_ts_presets_work() {
  assert_eq!(SUPPORTED_WIT_WORLDS, &["plugin"]);
  assert_eq!(validate_wit_world("plugin"), Ok("plugin"));
  assert!(validate_wit_world("plugin-with-schema").is_err());

  let dir = TempDir::new("js-ts-presets");
  let js_dir = dir.path().join("js-plug");
  std::fs::create_dir_all(js_dir.join("src")).unwrap();
  std::fs::create_dir_all(js_dir.join("wit")).unwrap();
  std::fs::write(js_dir.join("package.json"), "{}").unwrap();
  std::fs::write(js_dir.join("src/plugin.js"), "export const guest = {};\n").unwrap();
  assert_eq!(detect_plugin_toolchain(&js_dir), Some(PluginToolchain::JavaScript));
  let js_steps = preset_build_steps(PluginToolchain::JavaScript, &js_dir, "wasm32-wasip2", "plugin", false, Path::new("build/p.wasm"));
  assert_eq!(js_steps.len(), 1);
  assert_eq!(js_steps[0][0], "jco");
  assert!(js_steps[0].contains(&"src/plugin.js".to_string()));
  assert!(js_steps[0].contains(&"build/p.wasm".to_string()));

  let ts_dir = dir.path().join("ts-plug");
  std::fs::create_dir_all(ts_dir.join("src")).unwrap();
  std::fs::create_dir_all(ts_dir.join("wit")).unwrap();
  std::fs::write(ts_dir.join("package.json"), "{}").unwrap();
  std::fs::write(ts_dir.join("tsconfig.json"), "{}").unwrap();
  std::fs::write(ts_dir.join("src/plugin.ts"), "export const guest = {};\n").unwrap();
  assert_eq!(detect_plugin_toolchain(&ts_dir), Some(PluginToolchain::TypeScript));
  let ts_steps = preset_build_steps(PluginToolchain::TypeScript, &ts_dir, "wasm32-wasip2", "plugin", true, Path::new("build/p.wasm"));
  assert_eq!(ts_steps.len(), 2);
  assert_eq!(ts_steps[0], vec!["tsc"]);
  assert_eq!(ts_steps[1][0], "jco");
  assert!(ts_steps[1].contains(&"dist/plugin.js".to_string()));

  let empty_ignore = std::collections::HashSet::new();
  assert!(matches_source_watch_path_with_filters("src/plugin.js", PluginToolchain::JavaScript, &[], &empty_ignore, None));
  assert!(!matches_source_watch_path_with_filters("node_modules/pkg/index.js", PluginToolchain::JavaScript, &[], &empty_ignore, None));
  assert!(matches_source_watch_path_with_filters("tsconfig.json", PluginToolchain::TypeScript, &[], &empty_ignore, None));
  assert!(matches_source_watch_path_with_filters("src/plugin.ts", PluginToolchain::TypeScript, &[], &empty_ignore, None));
  assert!(!matches_source_watch_path_with_filters("dist/plugin.js", PluginToolchain::TypeScript, &[], &empty_ignore, None));

  assert_eq!(BuiltinTemplate::from_name("wasm-plugin-js"), Some(BuiltinTemplate::WasmPluginJs));
  assert_eq!(BuiltinTemplate::from_name("wasm-plugin-ts"), Some(BuiltinTemplate::WasmPluginTs));
}
