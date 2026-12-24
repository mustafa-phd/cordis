use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use cordis_cli::EnvLoadOptions;
use cordis_cli::builder::{BuildError, ResolvedPluginBuild, build_single_plugin_with_signing, preset_build_steps, run_build, validate_polyglot_plugin_source};
use cordis_cli::cli::BuildOptions;
use cordis_cli::runtime::config::{BuildRunOptions, PluginToolchain};

use crate::common::TempDir;

const VALID_COMPONENT_WASM_A: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00];
const VALID_COMPONENT_WASM_B: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0x00, 0x02, 0x00];

fn repo_root() -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().and_then(Path::parent).expect("workspace root").to_path_buf()
}

#[cfg(unix)]
fn write_exec(path: &Path, body: &str) {
  use std::os::unix::fs::PermissionsExt;
  if let Some(p) = path.parent() {
    std::fs::create_dir_all(p).unwrap();
  }
  std::fs::write(path, body).unwrap();
  std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn python_preset_excludes_plugin_py_and_adds_p_src_when_under_src() {
  // 1. src/app.py alongside plugin.py and src/plugin.py -> ignores plugin.py, picks app with -p src
  let dir_src = TempDir::new("py-src");
  std::fs::create_dir_all(dir_src.path().join("src")).unwrap();
  std::fs::create_dir_all(dir_src.path().join("wit")).unwrap();
  std::fs::write(dir_src.path().join("plugin.py"), "# collision\n").unwrap();
  std::fs::write(dir_src.path().join("src/plugin.py"), "# collision\n").unwrap();
  std::fs::write(dir_src.path().join("src/app.py"), "class Guest: pass\n").unwrap();

  let steps = preset_build_steps(PluginToolchain::Python, dir_src.path(), "wasm32-wasip2", "plugin", false, Path::new("dist/out.wasm"));
  assert_eq!(steps, vec![vec!["componentize-py", "-d", "wit", "-w", "plugin", "componentize", "-p", "src", "app", "-o", "dist/out.wasm"]]);

  // 2. Only plugin.py present -> ignores plugin.py and defaults to app without -p src
  let dir_only_plugin = TempDir::new("py-only-plugin");
  std::fs::create_dir_all(dir_only_plugin.path().join("wit")).unwrap();
  std::fs::write(dir_only_plugin.path().join("plugin.py"), "# collision\n").unwrap();

  let steps_fallback = preset_build_steps(PluginToolchain::Python, dir_only_plugin.path(), "wasm32-wasip2", "plugin", false, Path::new("dist/out.wasm"));
  assert_eq!(steps_fallback, vec![vec!["componentize-py", "-d", "wit", "-w", "plugin", "componentize", "app", "-o", "dist/out.wasm"]]);

  // 3. Root app.py alongside plugin.py -> picks app without -p src
  let dir_root = TempDir::new("py-root");
  std::fs::create_dir_all(dir_root.path().join("wit")).unwrap();
  std::fs::write(dir_root.path().join("plugin.py"), "# collision\n").unwrap();
  std::fs::write(dir_root.path().join("app.py"), "class Guest: pass\n").unwrap();

  let steps_root = preset_build_steps(PluginToolchain::Python, dir_root.path(), "wasm32-wasip2", "plugin", false, Path::new("dist/out.wasm"));
  assert_eq!(steps_root, vec![vec!["componentize-py", "-d", "wit", "-w", "plugin", "componentize", "app", "-o", "dist/out.wasm"]]);
}

#[test]
fn typescript_preset_reads_custom_outdir_and_rejects_traversal_or_absolute() {
  let make_spec = |dir: &Path| ResolvedPluginBuild {
    id: "ts-test".into(),
    explicit_id: Some("ts-test".into()),
    source_dir: dir.to_path_buf(),
    toolchain: PluginToolchain::TypeScript,
    sign_key_path: None,
    watch_ignore: vec![],
    ignore_dirs: vec![],
    watch_extensions: vec![],
    output_path: dir.join("out.wasm"),
    artifact_path: None,
    command_steps: vec![vec!["tsc".into()]],
    uses_default_cargo: false,
    uses_preset_build: true,
    target: "wasm32-wasip2".into(),
    world: "plugin".into(),
    release: false,
  };

  // 1. Custom outDir "./build/js/" -> "build/js/plugin.js"
  let custom = TempDir::new("ts-custom-outdir");
  std::fs::create_dir_all(custom.path().join("src")).unwrap();
  std::fs::create_dir_all(custom.path().join("wit")).unwrap();
  std::fs::write(custom.path().join("src/plugin.ts"), "export const guest = {};\n").unwrap();
  std::fs::write(custom.path().join("tsconfig.json"), r#"{"compilerOptions":{"outDir":"./build/js/"}}"#).unwrap();

  let steps = preset_build_steps(PluginToolchain::TypeScript, custom.path(), "wasm32-wasip2", "plugin", false, Path::new("out.wasm"));
  assert_eq!(steps.len(), 2);
  assert_eq!(steps[0], vec!["tsc"]);
  assert_eq!(steps[1], vec!["jco", "componentize", "build/js/plugin.js", "--wit", "wit", "--world-name", "plugin", "-o", "out.wasm"]);
  assert!(validate_polyglot_plugin_source(&make_spec(custom.path()), &steps).is_ok());

  // 2. outDir "." -> "plugin.js"
  let dot = TempDir::new("ts-dot-outdir");
  std::fs::create_dir_all(dot.path().join("src")).unwrap();
  std::fs::create_dir_all(dot.path().join("wit")).unwrap();
  std::fs::write(dot.path().join("src/plugin.ts"), "export const guest = {};\n").unwrap();
  std::fs::write(dot.path().join("tsconfig.json"), r#"{"compilerOptions":{"outDir":"."}}"#).unwrap();

  let dot_steps = preset_build_steps(PluginToolchain::TypeScript, dot.path(), "wasm32-wasip2", "plugin", false, Path::new("out.wasm"));
  assert_eq!(dot_steps[1][2], "plugin.js");
  assert!(validate_polyglot_plugin_source(&make_spec(dot.path()), &dot_steps).is_ok());

  // 3. Traversal and absolute outDir values must be rejected by policy and never emitted
  for bad_out_dir in ["../outside", "sub/../../escape", "/tmp/evil"] {
    let bad = TempDir::new("ts-bad-outdir");
    std::fs::create_dir_all(bad.path().join("src")).unwrap();
    std::fs::create_dir_all(bad.path().join("wit")).unwrap();
    std::fs::write(bad.path().join("src/plugin.ts"), "export const guest = {};\n").unwrap();
    std::fs::write(bad.path().join("tsconfig.json"), format!(r#"{{"compilerOptions":{{"outDir":"{bad_out_dir}"}}}}"#)).unwrap();

    let bad_steps = preset_build_steps(PluginToolchain::TypeScript, bad.path(), "wasm32-wasip2", "plugin", false, Path::new("out.wasm"));
    assert_eq!(bad_steps[1][2], "dist/plugin.js", "unsafe outDir `{bad_out_dir}` must not be emitted");
    let err = validate_polyglot_plugin_source(&make_spec(bad.path()), &bad_steps).expect_err("unsafe outDir must fail policy validation");
    assert!(matches!(err, BuildError::Policy(_)), "expected Policy error for `{bad_out_dir}`, got {err:?}");
  }
}

#[test]
fn cpp_preset_includes_fno_exceptions() {
  let dir = TempDir::new("cpp-fno-exc");
  std::fs::create_dir_all(dir.path().join("src")).unwrap();
  std::fs::create_dir_all(dir.path().join("wit")).unwrap();
  std::fs::write(dir.path().join("src/plugin.cpp"), "// cpp\n").unwrap();

  for release in [false, true] {
    let steps = preset_build_steps(PluginToolchain::Cpp, dir.path(), "wasm32-wasip2", "plugin", release, Path::new("out.wasm"));
    assert_eq!(steps.len(), 3);
    assert_eq!(steps[2][0], "clang++");
    assert!(steps[2].iter().any(|arg| arg == "-fno-exceptions"), "clang++ step missing -fno-exceptions: {:?}", steps[2]);
  }
}

#[cfg(unix)]
#[tokio::test]
async fn build_single_plugin_prepends_local_node_modules_bin_for_jco_and_tsc() {
  let dir = TempDir::new("node-modules-bin");
  let src_dir = dir.path().join("ts-plug");
  std::fs::create_dir_all(src_dir.join("src")).unwrap();
  std::fs::create_dir_all(src_dir.join("wit")).unwrap();
  std::fs::write(src_dir.join("src/plugin.ts"), "export const guest = {};\n").unwrap();
  std::fs::write(src_dir.join("tsconfig.json"), r#"{"compilerOptions":{"outDir":"build"}}"#).unwrap();

  let stub_wasm = dir.path().join("stub.wasm");
  std::fs::write(&stub_wasm, VALID_COMPONENT_WASM_A).unwrap();

  let tsc_path_log = dir.path().join("tsc-path.log");
  let jco_path_log = dir.path().join("jco-path.log");
  let local_bin = src_dir.join("node_modules/.bin");
  write_exec(&local_bin.join("tsc"), &format!("#!/bin/sh\nprintf '%s' \"$PATH\" > '{}'\nexit 0\n", tsc_path_log.display()));
  write_exec(
    &local_bin.join("jco"),
    &format!(
      "#!/bin/sh\n\
       printf '%s' \"$PATH\" > '{}'\n\
       out=\"\"\n\
       while [ \"$#\" -gt 0 ]; do\n\
         if [ \"$1\" = \"-o\" ]; then shift; out=\"$1\"; fi\n\
         shift\n\
       done\n\
       cp '{}' \"$out\"\n\
       exit 0\n",
      jco_path_log.display(),
      stub_wasm.display()
    ),
  );

  let out_wasm = dir.path().join("out/plugin.wasm");
  let steps = preset_build_steps(PluginToolchain::TypeScript, &src_dir, "wasm32-wasip2", "plugin", false, &out_wasm);
  let spec = ResolvedPluginBuild {
    id: "ts-local-bin".into(),
    explicit_id: Some("ts-local-bin".into()),
    source_dir: src_dir.clone(),
    toolchain: PluginToolchain::TypeScript,
    sign_key_path: None,
    watch_ignore: vec![],
    ignore_dirs: vec![],
    watch_extensions: vec![],
    output_path: out_wasm.clone(),
    artifact_path: None,
    command_steps: steps,
    uses_default_cargo: false,
    uses_preset_build: true,
    target: "wasm32-wasip2".into(),
    world: "plugin".into(),
    release: false,
  };

  let canon_local_bin = std::fs::canonicalize(&local_bin).unwrap();
  let local_bin_str = canon_local_bin.display().to_string();

  // 1. Preset build without host jco/tsc: falls back to canonicalized node_modules/.bin/<prog> without mutating PATH.
  let ok1 = build_single_plugin_with_signing(&spec, None).await.expect("build with local node_modules/.bin fallback must succeed");
  assert_eq!(ok1.output_path, out_wasm);
  let tsc_p1 = std::fs::read_to_string(&tsc_path_log).unwrap();
  let jco_p1 = std::fs::read_to_string(&jco_path_log).unwrap();
  assert!(!tsc_p1.contains(&local_bin_str), "tsc PATH must not be mutated with local node_modules/.bin, got: {tsc_p1}");
  assert!(!jco_p1.contains(&local_bin_str), "jco PATH must not be mutated with local node_modules/.bin, got: {jco_p1}");

  // 2. With explicit PATH in env_map (via run_build): falls back to local binary without mutating PATH.
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(
    &cfg_path,
    format!(
      "plugins: []\nbuilds:\n  - id: ts-env-path\n    source: \"{}\"\n    output: \"{}\"\n    build:\n      - \"jco\"\n      - \"componentize\"\n      - \"build/plugin.js\"\n      - \"-o\"\n      - \"{}\"\n",
      src_dir.display(),
      out_wasm.display(),
      out_wasm.display()
    ),
  )
  .unwrap();
  let mut env_map = BTreeMap::new();
  env_map.insert("PATH".into(), "/custom/env/bin:/usr/bin:/bin".into());
  let opts = BuildOptions {
    path: cfg_path.to_string_lossy().into_owned(),
    build: BuildRunOptions::default(),
    env: EnvLoadOptions { no_env: true, ..Default::default() },
    config_overrides: Vec::new(),
    plugins: vec![],
    json: false,
  };
  let code = run_build(&opts, &env_map).await.expect("run_build with explicit env_map PATH must succeed");
  assert_eq!(code, 0);
  let jco_p2 = std::fs::read_to_string(&jco_path_log).unwrap();
  assert_eq!(jco_p2, "/custom/env/bin:/usr/bin:/bin");

  // 3. When host PATH has jco, host PATH takes precedence over <source_dir>/node_modules/.bin/jco.
  let host_bin = dir.path().join("host-bin");
  let host_jco_log = dir.path().join("host-jco.log");
  write_exec(
    &host_bin.join("jco"),
    &format!(
      "#!/bin/sh\n\
       printf 'host-jco' > '{}'\n\
       out=\"\"\n\
       while [ \"$#\" -gt 0 ]; do\n\
         if [ \"$1\" = \"-o\" ]; then shift; out=\"$1\"; fi\n\
         shift\n\
       done\n\
       cp '{}' \"$out\"\n\
       exit 0\n",
      host_jco_log.display(),
      stub_wasm.display()
    ),
  );
  let mut host_env = BTreeMap::new();
  host_env.insert("PATH".into(), format!("{}:/usr/bin:/bin", host_bin.display()));
  let code_host = run_build(&opts, &host_env).await.expect("run_build with host jco must succeed");
  assert_eq!(code_host, 0);
  assert_eq!(std::fs::read_to_string(&host_jco_log).unwrap(), "host-jco");
}

#[cfg(unix)]
#[test]
fn default_cargo_lookup_resolves_exact_crate_wasm_under_custom_cargo_target_dir() {
  let cordis_bin = env!("CARGO_BIN_EXE_cordis");

  for (label, cargo_toml, expected_wasm_name, decoy_wasm_name) in [
    ("package-name", "[package]\nname = \"my-cool-plugin\"\nversion = \"0.1.0\"\nedition = \"2024\"\n", "my_cool_plugin.wasm", "aaa_decoy.wasm"),
    ("lib-name-override", "[package]\nname = \"pkg-name\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\nname = \"custom_lib_name\"\n", "custom_lib_name.wasm", "pkg_name.wasm"),
  ] {
    let dir = TempDir::new(label);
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
  let tmp = TempDir::new("py-guest-verify");

  for (label, rel_path, service_name) in [("example", "examples/wasm-plugin-python/app.py", "example"), ("template", "crates/cordis-cli/templates/wasm-plugin-python/app.py", "demo-py")] {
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
  let tmp = TempDir::new("c-cpp-guest-verify");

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
  std::fs::write(tmp.path().join("plugin.h"), stub_h).unwrap();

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

  // Test C example and template
  for (label, rel_path, svc) in [("c-example", "examples/wasm-plugin-c/src/plugin.c", "example"), ("c-template", "crates/cordis-cli/templates/wasm-plugin-c/src/plugin.c", "demo-c")] {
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

  // Test C++ example and template (compiled with -std=c++20 -fno-exceptions)
  for (label, rel_path, svc) in [("cpp-example", "examples/wasm-plugin-cpp/src/plugin.cpp", "example"), ("cpp-template", "crates/cordis-cli/templates/wasm-plugin-cpp/src/plugin.cpp", "demo-cpp")] {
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
  let tmp = TempDir::new("js-ts-go-verify");

  // 1. JS and TS via Node.js (v22 native --experimental-strip-types for TS)
  let host_stub = tmp.path().join("host_stub.mjs");
  std::fs::write(&host_stub, "export function provide() {}\nexport function emit() {}\nexport function call(_s, _m, p) { return p; }\n").unwrap();

  for (label, rel_path, svc, is_ts) in [
    ("js-example", "examples/wasm-plugin-js/src/plugin.js", "example", false),
    ("js-template", "crates/cordis-cli/templates/wasm-plugin-js/src/plugin.js", "demo-js", false),
    ("ts-example", "examples/wasm-plugin-ts/src/plugin.ts", "example", true),
    ("ts-template", "crates/cordis-cli/templates/wasm-plugin-ts/src/plugin.ts", "demo-ts", true),
  ] {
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

  // 2. Go example and template via `go test` with tiny local stubs
  for (label, rel_path, pkg_name) in
    [("go-example", "examples/wasm-plugin-go/main.go", "cordis-example-wasm-plugin-go"), ("go-template", "crates/cordis-cli/templates/wasm-plugin-go/main.go", "demo-go")]
  {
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

  let make_fake_cargo = |dir: &Path, fake_bin: &Path, wasm_bytes: &[u8], expected_name: &str| {
    let stub = dir.join("fresh_stub.wasm");
    std::fs::write(&stub, wasm_bytes).unwrap();
    write_exec(
      &fake_bin.join("cargo"),
      &format!(
        "#!/bin/sh\n\
         set -eu\n\
         target_root=\"${{CARGO_TARGET_DIR:-target}}\"\n\
         out_dir=\"$target_root/wasm32-wasip2/release\"\n\
         mkdir -p \"$out_dir\"\n\
         cp '{}' \"$out_dir/{expected_name}\"\n",
        stub.display()
      ),
    );
  };

  // 1. Host absolute CARGO_TARGET_DIR: fake cargo writes fresh B to host CARGO_TARGET_DIR while
  // <source_dir>/target holds stale A; cordis build must copy fresh B.
  {
    let dir = TempDir::new("preset-host-abs-target");
    let src_dir = dir.path().join("rust-plug");
    std::fs::create_dir_all(src_dir.join("src")).unwrap();
    std::fs::write(src_dir.join("Cargo.toml"), "[package]\nname = \"my-plug\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
    std::fs::write(src_dir.join("src/lib.rs"), "").unwrap();

    let stale_dir = src_dir.join("target/wasm32-wasip2/release");
    std::fs::create_dir_all(&stale_dir).unwrap();
    std::fs::write(stale_dir.join("my_plug.wasm"), VALID_COMPONENT_WASM_A).unwrap();

    let host_target = dir.path().join("host-target");
    let fake_bin = dir.path().join("fake-bin");
    make_fake_cargo(dir.path(), &fake_bin, VALID_COMPONENT_WASM_B, "my_plug.wasm");

    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(&cfg_path, "plugins: []\nbuilds:\n  - id: abs\n    source: ./rust-plug\n    output: ./out/plugin.wasm\n    toolchain: rust\n").unwrap();

    let host_path = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default());
    let out =
      Command::new(cordis_bin).args(["build", "--no-env", "--release", cfg_path.to_str().unwrap()]).env("PATH", &host_path).env("CARGO_TARGET_DIR", &host_target).output().expect("spawn cordis build");
    assert!(out.status.success(), "abs host CARGO_TARGET_DIR failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(std::fs::read(dir.path().join("out/plugin.wasm")).unwrap(), VALID_COMPONENT_WASM_B);
  }

  // 2. Host relative CARGO_TARGET_DIR: resolved consistently against spec.source_dir.
  {
    let dir = TempDir::new("preset-host-rel-target");
    let src_dir = dir.path().join("rust-plug");
    std::fs::create_dir_all(src_dir.join("src")).unwrap();
    std::fs::write(src_dir.join("Cargo.toml"), "[package]\nname = \"rel-plug\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
    std::fs::write(src_dir.join("src/lib.rs"), "").unwrap();

    let fake_bin = dir.path().join("fake-bin");
    make_fake_cargo(dir.path(), &fake_bin, VALID_COMPONENT_WASM_B, "rel_plug.wasm");

    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(&cfg_path, "plugins: []\nbuilds:\n  - id: rel\n    source: ./rust-plug\n    output: ./out/plugin.wasm\n    toolchain: rust\n").unwrap();

    let host_path = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default());
    let out = Command::new(cordis_bin)
      .args(["build", "--no-env", "--release", cfg_path.to_str().unwrap()])
      .env("PATH", &host_path)
      .env("CARGO_TARGET_DIR", "../shared-rel-target")
      .output()
      .expect("spawn cordis build");
    assert!(out.status.success(), "rel host CARGO_TARGET_DIR failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(std::fs::read(dir.path().join("out/plugin.wasm")).unwrap(), VALID_COMPONENT_WASM_B);
    assert!(dir.path().join("shared-rel-target/wasm32-wasip2/release/rel_plug.wasm").is_file());
  }

  // 3. .env CARGO_TARGET_DIR must not desynchronize preset builds when host CARGO_TARGET_DIR is unset.
  {
    let dir = TempDir::new("preset-dotenv-ignored");
    let src_dir = dir.path().join("rust-plug");
    std::fs::create_dir_all(src_dir.join("src")).unwrap();
    std::fs::write(src_dir.join("Cargo.toml"), "[package]\nname = \"env-plug\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
    std::fs::write(src_dir.join("src/lib.rs"), "").unwrap();

    let dotenv_target = dir.path().join("dotenv-target");
    let stale_dotenv_dir = dotenv_target.join("wasm32-wasip2/release");
    std::fs::create_dir_all(&stale_dotenv_dir).unwrap();
    std::fs::write(stale_dotenv_dir.join("env_plug.wasm"), VALID_COMPONENT_WASM_A).unwrap();
    std::fs::write(dir.path().join(".env"), format!("CARGO_TARGET_DIR={}\n", dotenv_target.display())).unwrap();

    let fake_bin = dir.path().join("fake-bin");
    make_fake_cargo(dir.path(), &fake_bin, VALID_COMPONENT_WASM_B, "env_plug.wasm");

    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(&cfg_path, "plugins: []\nbuilds:\n  - id: dotenv\n    source: ./rust-plug\n    output: ./out/plugin.wasm\n    toolchain: rust\n").unwrap();

    let host_path = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default());
    let out = Command::new(cordis_bin).args(["build", "--release", cfg_path.to_str().unwrap()]).env("PATH", &host_path).env_remove("CARGO_TARGET_DIR").output().expect("spawn cordis build");
    assert!(out.status.success(), ".env CARGO_TARGET_DIR broke preset build:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(std::fs::read(dir.path().join("out/plugin.wasm")).unwrap(), VALID_COMPONENT_WASM_B, "preset build must ignore .env CARGO_TARGET_DIR and read freshly built binary");
  }

  // 4. Empty host CARGO_TARGET_DIR="" falls back to <source_dir>/target in both cargo and lookup.
  {
    let dir = TempDir::new("preset-empty-target");
    let src_dir = dir.path().join("rust-plug");
    std::fs::create_dir_all(src_dir.join("src")).unwrap();
    std::fs::write(src_dir.join("Cargo.toml"), "[package]\nname = \"empty-plug\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
    std::fs::write(src_dir.join("src/lib.rs"), "").unwrap();

    let fake_bin = dir.path().join("fake-bin");
    make_fake_cargo(dir.path(), &fake_bin, VALID_COMPONENT_WASM_B, "empty_plug.wasm");

    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(&cfg_path, "plugins: []\nbuilds:\n  - id: empty\n    source: ./rust-plug\n    output: ./out/plugin.wasm\n    toolchain: rust\n").unwrap();

    let host_path = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default());
    let out = Command::new(cordis_bin).args(["build", "--no-env", "--release", cfg_path.to_str().unwrap()]).env("PATH", &host_path).env("CARGO_TARGET_DIR", "").output().expect("spawn cordis build");
    assert!(out.status.success(), "empty host CARGO_TARGET_DIR failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(std::fs::read(dir.path().join("out/plugin.wasm")).unwrap(), VALID_COMPONENT_WASM_B);
  }
}

#[test]
fn polyglot_templates_decode_wasm_config_entries_and_reject_corrupted_payloads() {
  use cordis_cli::runtime::include::{ConfigValue, lower_config_value_to_entries};
  use cordis_package_wasm::WasmPluginConfig;

  let encode_obj = |entries: Vec<(&str, ConfigValue)>| -> Vec<u8> {
    let cv = ConfigValue::object(entries.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Vec<_>>());
    let lowered = lower_config_value_to_entries(&cv).expect("lower config");
    WasmPluginConfig::from_entries(&lowered).expect("encode WasmConfigEntry list").into_bytes()
  };

  let default_cfg = encode_obj(vec![("greeting", ConfigValue::String("Hello".into()))]);
  let custom_cfg = encode_obj(vec![("greeting", ConfigValue::String("  Bonjour  ".into()))]);
  let rich_cfg = encode_obj(vec![
    ("empty", ConfigValue::Null),
    ("enabled", ConfigValue::Bool(true)),
    ("retries", ConfigValue::Int(-42)),
    ("ratio", ConfigValue::Float(3.25)),
    ("tags", ConfigValue::Array(vec![ConfigValue::String("a".into()), ConfigValue::Int(7), ConfigValue::Null])),
    ("nested", ConfigValue::object(vec![("flag".into(), ConfigValue::Bool(false)), ("items".into(), ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::Float(2.5)]))])),
    ("greeting", ConfigValue::String("Ahoy".into())),
  ]);
  let omitted_cfg = encode_obj(vec![("other", ConfigValue::Int(99))]);
  let non_string_cfg = encode_obj(vec![("greeting", ConfigValue::Int(123)), ("flag", ConfigValue::Bool(true))]);
  let empty_entries_cfg = WasmPluginConfig::from_entries(&[]).expect("empty entries").into_bytes();

  let mut trailing_bad = custom_cfg.clone();
  trailing_bad.push(0x00);
  let truncated_bad = custom_cfg[..custom_cfg.len() - 2].to_vec();
  let invalid_tag_bad = vec![1, 1, b'k', 9, 0];
  let invalid_bool_bad = vec![1, 1, b'b', 1, 2, 0];
  let truncated_f64_bad = vec![1, 1, b'f', 3, 1, 2, 3];

  let cases: Vec<(&str, Vec<u8>, &str)> = vec![
    ("default", default_cfg, "Hello, Alice!"),
    ("custom", custom_cfg, "Bonjour, Alice!"),
    ("rich", rich_cfg, "Ahoy, Alice!"),
    ("omitted", omitted_cfg, "Hello, Alice!"),
    ("non_string", non_string_cfg, "Hello, Alice!"),
    ("empty_entries", empty_entries_cfg, "Hello, Alice!"),
  ];
  let bad_cases: Vec<(&str, Vec<u8>)> =
    vec![("trailing", trailing_bad), ("truncated", truncated_bad), ("invalid_tag", invalid_tag_bad), ("invalid_bool", invalid_bool_bad), ("truncated_f64", truncated_f64_bad)];

  let root = repo_root();
  let tmp = TempDir::new("polyglot-config-entries");

  // 1. Python template
  {
    let raw = std::fs::read_to_string(root.join("crates/cordis-cli/templates/wasm-plugin-python/app.py")).unwrap().replace("{{project_name}}", "demo-py");
    let mod_path = tmp.path().join("template_app.py");
    std::fs::write(&mod_path, raw).unwrap();

    let mut py_cases = String::new();
    for (name, bytes, expected) in &cases {
      py_cases.push_str(&format!("({name:?}, bytes({bytes:?}), {expected:?}),\n"));
    }
    let mut py_bad = String::new();
    for (name, bytes) in &bad_cases {
      py_bad.push_str(&format!("({name:?}, bytes({bytes:?})),\n"));
    }

    let harness = format!(
      r#"
import importlib.util, sys, types

class WitErr(Exception):
    pass

plugin_mod = types.ModuleType("plugin")
types_mod = types.ModuleType("plugin.types")
types_mod.Err = WitErr
exports_mod = types.ModuleType("plugin.exports")
exports_mod.Guest = object
imports_mod = types.ModuleType("plugin.imports")
host_mod = types.ModuleType("plugin.imports.host")
host_mod.provide = lambda s: None
host_mod.emit = lambda t, p: 0
plugin_mod.types = types_mod
plugin_mod.exports = exports_mod
plugin_mod.imports = imports_mod
imports_mod.host = host_mod
for k, v in [("plugin", plugin_mod), ("plugin.types", types_mod), ("plugin.exports", exports_mod), ("plugin.imports", imports_mod), ("plugin.imports.host", host_mod)]:
    sys.modules[k] = v

spec = importlib.util.spec_from_file_location("guest_mod", {mod_path:?})
mod = importlib.util.module_from_spec(spec)
sys.modules["guest_mod"] = mod
spec.loader.exec_module(mod)

g = mod.Guest()
req = mod.encode_postcard_str("Alice") + mod.encode_varint(0)
for name, payload, expected in [{py_cases}]:
    g.apply(payload)
    resp = g.on_call("demo-py", "request", req)
    greeting, _ = mod.decode_postcard_str(resp, 0)
    assert greeting == expected, f"{{name}}: expected {{expected!r}}, got {{greeting!r}}"

for name, payload in [{py_bad}]:
    try:
        g.apply(payload)
    except WitErr:
        continue
    raise AssertionError(f"bad case {{name}} unexpectedly succeeded")
print("OK")
"#,
      mod_path = mod_path.to_string_lossy(),
    );
    let out = Command::new("python3").args(["-c", &harness]).output().expect("spawn python3");
    assert!(out.status.success(), "python template entries test failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
  }

  // 2. JS and TS templates
  {
    let host_stub = tmp.path().join("host_stub.mjs");
    std::fs::write(&host_stub, "export function provide() {}\nexport function emit() {}\n").unwrap();
    let mut js_cases = String::new();
    for (name, bytes, expected) in &cases {
      js_cases.push_str(&format!("[{name:?}, Uint8Array.from({bytes:?}), {expected:?}],\n"));
    }
    let mut js_bad = String::new();
    for (name, bytes) in &bad_cases {
      js_bad.push_str(&format!("[{name:?}, Uint8Array.from({bytes:?})],\n"));
    }
    for (label, rel_path, svc, is_ts) in
      [("js", "crates/cordis-cli/templates/wasm-plugin-js/src/plugin.js", "demo-js", false), ("ts", "crates/cordis-cli/templates/wasm-plugin-ts/src/plugin.ts", "demo-ts", true)]
    {
      let raw = std::fs::read_to_string(root.join(rel_path)).unwrap().replace("{{project_name}}", svc).replace("'cordis:plugin/host@1.0.0'", "'./host_stub.mjs'");
      let ext = if is_ts { "mts" } else { "mjs" };
      std::fs::write(tmp.path().join(format!("{label}.{ext}")), raw).unwrap();
      let runner = tmp.path().join(format!("run_{label}.mjs"));
      std::fs::write(
        &runner,
        format!(
          r#"
import assert from 'node:assert/strict'
import {{ guest }} from './{label}.{ext}'
const dec = new TextDecoder('utf-8', {{ fatal: true }})
const req = Uint8Array.from([5, 65, 108, 105, 99, 101, 0])
for (const [name, payload, expected] of [{js_cases}]) {{
  guest.apply(payload)
  const resp = guest.onCall({svc:?}, 'request', req)
  const len = resp[0]
  const greeting = dec.decode(resp.subarray(1, 1 + len))
  assert.equal(greeting, expected, name)
}}
for (const [name, payload] of [{js_bad}]) {{
  assert.throws(() => guest.apply(payload), name)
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
      assert!(out.status.success(), "{label} template entries test failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    }
  }

  // 3. C and C++ templates
  {
    let stub_h = r#"
#ifndef STUB_PLUGIN_H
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
static inline bool cordis_plugin_host_provide(plugin_string_t *s, plugin_string_t *e) { (void)s; (void)e; return true; }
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
"#;
    std::fs::write(tmp.path().join("plugin.h"), stub_h).unwrap();

    let fmt_c_array = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b}u")).collect::<Vec<_>>().join(", ") };
    let mut c_body = String::new();
    for (idx, (_, bytes, expected)) in cases.iter().enumerate() {
      c_body.push_str(&format!(
        "  {{ uint8_t b[] = {{ {} }}; plugin_list_u8_t cfg = {{ b, sizeof(b) }}; assert(exports_cordis_plugin_guest_apply(&cfg, &err)); \
         plugin_list_u8_t ret = {{NULL, 0}}; assert(exports_cordis_plugin_guest_on_call(&svc, &req_m, &req, &ret, &err)); \
         assert(ret.len > {}u && ret.ptr[0] == {}u && memcmp(ret.ptr + 1, {:?}, {}u) == 0); free(ret.ptr); }}\n",
        fmt_c_array(bytes),
        expected.len(),
        expected.len(),
        expected,
        expected.len()
      ));
      let _ = idx;
    }
    for (_, bytes) in &bad_cases {
      c_body.push_str(&format!(
        "  {{ uint8_t b[] = {{ {} }}; plugin_list_u8_t cfg = {{ b, sizeof(b) }}; assert(!exports_cordis_plugin_guest_apply(&cfg, &err)); plugin_string_free(&err); }}\n",
        fmt_c_array(bytes)
      ));
    }

    for (label, rel_path, svc, is_cpp) in
      [("c-entries", "crates/cordis-cli/templates/wasm-plugin-c/src/plugin.c", "demo-c", false), ("cpp-entries", "crates/cordis-cli/templates/wasm-plugin-cpp/src/plugin.cpp", "demo-cpp", true)]
    {
      let ext = if is_cpp { "cpp" } else { "c" };
      let src_file = tmp.path().join(format!("{label}.{ext}"));
      let drv_file = tmp.path().join(format!("{label}_drv.c"));
      let bin_file = tmp.path().join(label);
      std::fs::write(&src_file, std::fs::read_to_string(root.join(rel_path)).unwrap().replace("{{project_name}}", svc)).unwrap();
      std::fs::write(
        &drv_file,
        format!(
          "#include <assert.h>\n#include <stdio.h>\n#include \"plugin.h\"\nint main(void) {{\n\
           plugin_string_t err = {{NULL, 0}};\n\
           plugin_string_t svc; plugin_string_set(&svc, \"{svc}\");\n\
           plugin_string_t req_m; plugin_string_set(&req_m, \"request\");\n\
           uint8_t req_b[] = {{ 5, 'A', 'l', 'i', 'c', 'e', 0 }};\n\
           plugin_list_u8_t req = {{ req_b, sizeof(req_b) }};\n\
           {c_body}puts(\"OK\"); return 0;\n}}\n"
        ),
      )
      .unwrap();
      let comp = if is_cpp {
        Command::new("c++").args(["-std=c++20", "-fno-exceptions", "-Wall", "-Wextra", "-Werror", "-I"]).arg(tmp.path()).arg(&src_file).arg(&drv_file).arg("-o").arg(&bin_file).output().unwrap()
      } else {
        Command::new("cc").args(["-Wall", "-Wextra", "-Werror", "-I"]).arg(tmp.path()).arg(&src_file).arg(&drv_file).arg("-o").arg(&bin_file).output().unwrap()
      };
      assert!(comp.status.success(), "{label} compile failed:\n{}", String::from_utf8_lossy(&comp.stderr));
      let run = Command::new(&bin_file).output().unwrap();
      assert!(run.status.success(), "{label} run failed:\n{}", String::from_utf8_lossy(&run.stderr));
    }
  }

  // 4. Go template
  {
    let mod_dir = tmp.path().join("go-entries");
    std::fs::create_dir_all(mod_dir.join("internal/gen/cordis/plugin/guest")).unwrap();
    std::fs::create_dir_all(mod_dir.join("internal/gen/cordis/plugin/host")).unwrap();
    std::fs::create_dir_all(mod_dir.join("stubcm")).unwrap();
    std::fs::write(mod_dir.join("go.mod"), "module demo-go\n\ngo 1.22\n\nrequire go.bytecodealliance.org/cm v0.0.0\n\nreplace go.bytecodealliance.org/cm => ./stubcm\n").unwrap();
    std::fs::write(mod_dir.join("stubcm/go.mod"), "module go.bytecodealliance.org/cm\n\ngo 1.22\n").unwrap();
    std::fs::write(
      mod_dir.join("stubcm/cm.go"),
      r#"package cm
type List[T any] struct { s []T }
func (l List[T]) Slice() []T { return l.s }
func ToList[T any](s []T) List[T] { return List[T]{s: s} }
type Result[Shape any, OK any, Err any] struct { ok OK; err Err; isErr bool }
func (r Result[Shape, OK, Err]) IsErr() bool { return r.isErr }
func (r Result[Shape, OK, Err]) OK() *OK { return &r.ok }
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
func Emit(string, cm.List[uint8]) cm.Result[string, uint32, string] { return cm.OK[cm.Result[string, uint32, string]](uint32(0)) }
"#,
    )
    .unwrap();
    std::fs::write(mod_dir.join("main.go"), std::fs::read_to_string(root.join("crates/cordis-cli/templates/wasm-plugin-go/main.go")).unwrap().replace("{{project_name}}", "demo-go")).unwrap();

    let fmt_go_bytes = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b}")).collect::<Vec<_>>().join(", ") };
    let mut go_cases = String::new();
    for (name, bytes, expected) in &cases {
      let exp_greeting = expected.strip_suffix(", Alice!").unwrap();
      go_cases.push_str(&format!("\t{{ name: {name:?}, raw: []byte{{{}}}, want: {exp_greeting:?} }},\n", fmt_go_bytes(bytes)));
    }
    let mut go_bad = String::new();
    for (name, bytes) in &bad_cases {
      go_bad.push_str(&format!("\t{{ name: {name:?}, raw: []byte{{{}}} }},\n", fmt_go_bytes(bytes)));
    }

    std::fs::write(
      mod_dir.join("main_test.go"),
      format!(
        r#"package main

import (
	"testing"
	"go.bytecodealliance.org/cm"
	"demo-go/internal/gen/cordis/plugin/guest"
)

func TestWasmConfigEntries(t *testing.T) {{
	cases := []struct {{
		name string
		raw  []byte
		want string
	}}{{
{go_cases}	}}
	for _, tc := range cases {{
		guest.Exports.Apply(cm.ToList(tc.raw))
		if configuredGreeting != tc.want {{
			t.Fatalf("%s: want %q, got %q", tc.name, tc.want, configuredGreeting)
		}}
	}}
	badCases := []struct {{
		name string
		raw  []byte
	}}{{
{go_bad}	}}
	for _, tc := range badCases {{
		if _, _, err := decodeConfigEntriesGreeting(tc.raw); err == nil {{
			t.Fatalf("bad %s: decodeConfigEntriesGreeting unexpectedly succeeded", tc.name)
		}}
		if _, rest, err := readPostcardString(tc.raw); err == nil && len(rest) == 0 {{
			t.Fatalf("bad %s: fallback string decode unexpectedly succeeded", tc.name)
		}}
	}}
}}
"#
      ),
    )
    .unwrap();

    let out = Command::new("go").args(["test", "-v", "."]).current_dir(&mod_dir).output().expect("spawn go test");
    assert!(out.status.success(), "go template entries test failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
  }
}
