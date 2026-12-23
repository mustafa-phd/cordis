use std::path::{Path, PathBuf};

use cordis_cli::builder::{detect_plugin_toolchain, matches_source_watch_path_with_filters, preset_build_steps};
use cordis_cli::cli::scaffold::{BUILTIN_TEMPLATES, BuiltinTemplate, CANONICAL_CORDIS_PLUGIN_WIT};
use cordis_cli::runtime::config::{PluginToolchain, SUPPORTED_WIT_WORLDS, validate_wit_world};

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

  for rel in [
    "examples/wasm-plugin-c/src/plugin.c", "examples/wasm-plugin-cpp/src/plugin.cpp", "crates/cordis-cli/templates/wasm-plugin-c/src/plugin.c",
    "crates/cordis-cli/templates/wasm-plugin-cpp/src/plugin.cpp",
  ] {
    let body = std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
    assert_c_emit_contract(rel, &body);
  }

  for (tpl, file_path) in [(BuiltinTemplate::WasmPluginC, "src/plugin.c"), (BuiltinTemplate::WasmPluginCpp, "src/plugin.cpp")] {
    let file = tpl.files().iter().find(|f| f.path == file_path).unwrap_or_else(|| panic!("{} missing {file_path}", tpl.name()));
    assert_c_emit_contract(&format!("embedded {}:{}", tpl.name(), file_path), file.contents);
  }

  for rel in [
    "examples/wasm-plugin-js/src/plugin.js", "examples/wasm-plugin-ts/src/plugin.ts", "crates/cordis-cli/templates/wasm-plugin-js/src/plugin.js",
    "crates/cordis-cli/templates/wasm-plugin-ts/src/plugin.ts",
  ] {
    let body = std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
    assert_js_dispose_guards_emit(rel, &body);
  }

  for (tpl, file_path) in [(BuiltinTemplate::WasmPluginJs, "src/plugin.js"), (BuiltinTemplate::WasmPluginTs, "src/plugin.ts")] {
    let file = tpl.files().iter().find(|f| f.path == file_path).unwrap_or_else(|| panic!("{} missing {file_path}", tpl.name()));
    assert_js_dispose_guards_emit(&format!("embedded {}:{}", tpl.name(), file_path), file.contents);
  }

  for rel in ["examples/wasm-plugin-python/app.py", "crates/cordis-cli/templates/wasm-plugin-python/app.py"] {
    let body = std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
    assert_py_dispose_guards_emit(rel, &body);
  }

  let py_file = BuiltinTemplate::WasmPluginPython.files().iter().find(|f| f.path == "app.py").expect("wasm-plugin-python missing app.py");
  assert_py_dispose_guards_emit("embedded wasm-plugin-python:app.py", py_file.contents);
}
