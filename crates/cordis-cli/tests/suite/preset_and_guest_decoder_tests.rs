use std::path::{Path, PathBuf};
use std::process::Command;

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
  let tmp = TempDir::new("js-ts-go-verify");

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

mod wit_templates {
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
  fn wit_world_validation_removes_plugin_with_schema_and_rust_preset_works() {
    assert_eq!(SUPPORTED_WIT_WORLDS, &["plugin"]);
    assert_eq!(validate_wit_world("plugin"), Ok("plugin"));
    assert!(validate_wit_world("plugin-with-schema").is_err());

    let dir = TempDir::new("rust-preset");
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
}
