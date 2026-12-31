use cordis_package_wasm::encode_postcard;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;
#[path = "../../../../tests/common_temp_dir.rs"]
mod common_temp_dir;
pub(crate) use common_temp_dir::TempDir;
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RevTag {
  pub rev: u32,
}
pub(crate) fn build_plugin(rev: u32) -> Vec<u8> {
  build_static_plugin_wasm(&encode_postcard(&RevTag { rev }).unwrap(), &[])
}
#[allow(clippy::needless_pass_by_value)]
#[path = "../../../../tests/common_wat.rs"]
mod common_wat;
pub(crate) use common_wat::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, PluginSpec, build_static_plugin_wasm, compile_plugin, escape_wat_bytes, mem_mod_wat};
pub(crate) fn build_service_calling_plugin_wasm(service_name: &str, method_name: &str, static_call_response: Option<&[u8]>) -> Vec<u8> {
  build_service_calling_plugin_wasm_with_payload(service_name, method_name, &[], static_call_response)
}
/// Builds a `cordis:plugin@1.0.0` component that calls `apply_service::apply` during `apply()`,
/// traps with `unreachable` in `on-call` when payload starts with `b'T'`, and otherwise forwards
/// `on-call` to `work_service`.
pub(crate) fn build_prewarm_and_fault_probe_plugin_wasm(apply_service: &str, work_service: &str) -> Vec<u8> {
  let defs =
    format!(r#"(data (i32.const 64) "{}") (data (i32.const 128) "apply") (data (i32.const 192) "{}")"#, escape_wat_bytes(apply_service.as_bytes()), escape_wat_bytes(work_service.as_bytes()),);
  let apply = format!("(call $host_call (i32.const 64) (i32.const {}) (i32.const 128) (i32.const 5) (i32.const 2048) (i32.const 0) (i32.const 256)) (i32.const 256)", apply_service.len());
  let on_call = format!(
    r#"(if (i32.gt_u (local.get $payload_len) (i32.const 0)) (then (if (i32.eq (i32.load8_u (local.get $payload_ptr)) (i32.const 84)) (then (unreachable) )) )) (call $host_call (i32.const 192) (i32.const {}) (local.get $meth_ptr) (local.get $meth_len) (local.get $payload_ptr) (local.get $payload_len) (i32.const 256)) (i32.const 256)"#,
    work_service.len()
  );
  compile_plugin("build_prewarm_and_fault_probe_plugin_wasm", PluginSpec { pages: 2, host_call: true, defs: &defs, apply: &apply, on_call: &on_call, ..Default::default() })
}
pub(crate) fn build_service_calling_plugin_wasm_with_payload(service_name: &str, method_name: &str, init_payload: &[u8], static_call_response: Option<&[u8]>) -> Vec<u8> {
  let (svc_hex, meth_hex, payload_hex) = (escape_wat_bytes(service_name.as_bytes()), escape_wat_bytes(method_name.as_bytes()), escape_wat_bytes(init_payload));
  let (pages, bump_start) = (((init_payload.len() + 4096) / 65536) + 2, (2048 + init_payload.len() + 64).max(4096));
  let (call_data, call_body) = match static_call_response {
    Some(bytes) => (
      format!(r#"(data (i32.const 512) "{}")"#, escape_wat_bytes(bytes)),
      format!("(i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 512)) (i32.store (i32.const 264) (i32.const {})) (i32.const 256)", bytes.len()),
    ),
    None => {
      (String::new(), "(i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (local.get $payload_ptr)) (i32.store (i32.const 264) (local.get $payload_len)) (i32.const 256)".to_owned())
    }
  };
  let defs = format!(r#"(data (i32.const 64) "{svc_hex}") (data (i32.const 192) "{meth_hex}") (data (i32.const 2048) "{payload_hex}") {call_data}"#);
  let apply = format!(
    "(call $host_call (i32.const 64) (i32.const {}) (i32.const 192) (i32.const {}) (i32.const 2048) (i32.const {}) (i32.const 256)) (i32.const 256)",
    service_name.len(),
    method_name.len(),
    init_payload.len()
  );
  compile_plugin("build_service_calling_plugin_wasm", PluginSpec { pages, bump_start, host_call: true, defs: &defs, apply: &apply, on_call: &call_body, ..Default::default() })
}
pub(crate) fn build_service_dispatch_plugin_wasm(service_name: &str) -> Vec<u8> {
  build_event_forwarding_plugin_wasm(service_name)
}
pub(crate) fn build_event_forwarding_plugin_wasm(service_name: &str) -> Vec<u8> {
  let defs = format!(r#"(data (i32.const 64) "{}")"#, escape_wat_bytes(service_name.as_bytes()));
  let on_event = format!(
    "(call $host_call (i32.const 64) (i32.const {}) (local.get $ev_ptr) (local.get $ev_len) (local.get $payload_ptr) (local.get $payload_len) (i32.const 256)) (i32.const 256)",
    service_name.len()
  );
  let on_call = format!(
    "(call $host_call (i32.const 64) (i32.const {}) (local.get $meth_ptr) (local.get $meth_len) (local.get $payload_ptr) (local.get $payload_len) (i32.const 256)) (i32.const 256)",
    service_name.len()
  );
  compile_plugin("build_event_forwarding_plugin_wasm", PluginSpec { pages: 2, host_call: true, defs: &defs, on_event: &on_event, on_call: &on_call, ..Default::default() })
}
pub(crate) fn build_event_pubsub_plugin_wasm(topic: &str, recorder_service: &str) -> Vec<u8> {
  let defs = format!(r#"(data (i32.const 64) "{}") (data (i32.const 128) "{}")"#, escape_wat_bytes(topic.as_bytes()), escape_wat_bytes(recorder_service.as_bytes()));
  let apply = format!("(call $host_sub (i32.const 64) (i32.const {}) (i32.const 256)) (i32.const 256)", topic.len());
  let on_event = format!(
    r#"(if (i32.gt_u (local.get $ev_len) (i32.const 0)) (then (if (i32.eq (i32.load8_u (local.get $ev_ptr)) (i32.const 33)) (then (call $host_emit (i32.const 64) (i32.const {}) (local.get $payload_ptr) (local.get $payload_len) (i32.const 384)) (i32.store (i32.const 256) (i32.const 0)) (return (i32.const 256)) )) )) (call $host_call (i32.const 128) (i32.const {}) (local.get $ev_ptr) (local.get $ev_len) (local.get $payload_ptr) (local.get $payload_len) (i32.const 256)) (i32.const 256)"#,
    topic.len(),
    recorder_service.len()
  );
  compile_plugin("build_event_pubsub_plugin_wasm", PluginSpec { pages: 2, host_call: true, host_emit: true, host_sub: true, defs: &defs, apply: &apply, on_event: &on_event, ..Default::default() })
}
pub(crate) fn build_event_emit_plugin_wasm(topic: &str) -> Vec<u8> {
  build_event_emit_plugin_wasm_with_payload(topic, &[])
}
pub(crate) fn build_event_emit_plugin_wasm_with_payload(topic: &str, payload: &[u8]) -> Vec<u8> {
  let (pages, bump_start) = (((payload.len() + 4096) / 65536) + 4, (2048 + payload.len() + 64).max(4096));
  let defs = format!(r#"(data (i32.const 64) "{}") (data (i32.const 2048) "{}")"#, escape_wat_bytes(topic.as_bytes()), escape_wat_bytes(payload));
  let apply = format!("(call $host_emit (i32.const 64) (i32.const {}) (i32.const 2048) (i32.const {}) (i32.const 384)) {OK_UNIT_WAT}", topic.len(), payload.len());
  compile_plugin("build_event_emit_plugin_wasm_with_payload", PluginSpec { pages, bump_start, host_emit: true, defs: &defs, apply: &apply, ..Default::default() })
}
pub(crate) fn build_event_multi_subscribe_plugin_wasm(topic_prefix: &str, count: u32) -> Vec<u8> {
  let mut defs = String::new();
  let mut apply = String::new();
  let mut offset = 512usize;
  for i in 0..count {
    let t = format!("{topic_prefix}:{i}");
    defs.push_str(&format!("(data (i32.const {offset}) \"{}\")\n", escape_wat_bytes(t.as_bytes())));
    apply
      .push_str(&format!("(call $host_sub (i32.const {offset}) (i32.const {}) (i32.const 256)) (if (i32.ne (i32.load8_u (i32.const 256)) (i32.const 0)) (then (return (i32.const 256))))\n", t.len()));
    offset += t.len() + 4;
  }
  apply.push_str(OK_UNIT_WAT);
  let (pages, bump_start) = (((offset + 4096) / 65536) + 2, (offset + 64).max(4096));
  compile_plugin("build_event_multi_subscribe_plugin_wasm", PluginSpec { pages, bump_start, host_sub: true, defs: &defs, apply: &apply, ..Default::default() })
}
pub(crate) fn build_event_bounce_plugin_wasm(topic: &str, recorder_service: &str) -> Vec<u8> {
  let defs = format!(r#"(data (i32.const 64) "{}") (data (i32.const 128) "{}") (data (i32.const 192) "bounce")"#, escape_wat_bytes(topic.as_bytes()), escape_wat_bytes(recorder_service.as_bytes()));
  let apply = format!("(call $host_sub (i32.const 64) (i32.const {}) (i32.const 256)) (i32.const 256)", topic.len());
  let on_event = format!(
    "(call $host_call (i32.const 128) (i32.const {}) (i32.const 192) (i32.const 6) (local.get $payload_ptr) (local.get $payload_len) (i32.const 384)) \
     (call $host_emit (i32.const 64) (i32.const {}) (local.get $payload_ptr) (local.get $payload_len) (i32.const 416)) {OK_UNIT_WAT}",
    recorder_service.len(),
    topic.len()
  );
  compile_plugin("build_event_bounce_plugin_wasm", PluginSpec { pages: 2, host_call: true, host_emit: true, host_sub: true, defs: &defs, apply: &apply, on_event: &on_event, ..Default::default() })
}
#[cfg(feature = "bridge-timer")]
pub(crate) fn build_timer_loop_plugin_wasm(topic: &str, recorder_service: &str, schedule_payload: &[u8]) -> Vec<u8> {
  let defs = format!(
    r#"(data (i32.const 64) "{}") (data (i32.const 128) "{}") (data (i32.const 192) "bounce") (data (i32.const 208) "timer") (data (i32.const 224) "schedule") (data (i32.const 512) "{}")"#,
    escape_wat_bytes(topic.as_bytes()),
    escape_wat_bytes(recorder_service.as_bytes()),
    escape_wat_bytes(schedule_payload)
  );
  let apply = format!(
    "(call $host_sub (i32.const 64) (i32.const {}) (i32.const 256)) \
     (call $host_call (i32.const 208) (i32.const 5) (i32.const 224) (i32.const 8) (i32.const 512) (i32.const {}) (i32.const 384)) {OK_UNIT_WAT}",
    topic.len(),
    schedule_payload.len()
  );
  let on_event = format!(
    "(call $host_call (i32.const 128) (i32.const {}) (i32.const 192) (i32.const 6) (local.get $payload_ptr) (local.get $payload_len) (i32.const 384)) \
     (call $host_call (i32.const 208) (i32.const 5) (i32.const 224) (i32.const 8) (i32.const 512) (i32.const {}) (i32.const 416)) \
     (if (i32.ne (i32.load8_u (i32.const 416)) (i32.const 0)) (then \
       (call $host_log (i32.const 3) (i32.load (i32.const 420)) (i32.load (i32.const 424))) \
     )) {OK_UNIT_WAT}",
    recorder_service.len(),
    schedule_payload.len()
  );
  compile_plugin("build_timer_loop_plugin_wasm", PluginSpec { pages: 2, host_log: true, host_call: true, host_sub: true, defs: &defs, apply: &apply, on_event: &on_event, ..Default::default() })
}
pub(crate) fn build_subscribed_conditional_trap_plugin_wasm(topic: &str, recorder_service: &str) -> Vec<u8> {
  let defs = format!(r#"(data (i32.const 64) "{}") (data (i32.const 192) "{}") (data (i32.const 320) "record")"#, escape_wat_bytes(topic.as_bytes()), escape_wat_bytes(recorder_service.as_bytes()));
  let apply = format!("(call $host_sub (i32.const 64) (i32.const {}) (i32.const 256)) (i32.const 256)", topic.len());
  let on_event = format!(
    r#"(if (i32.gt_u (local.get $payload_len) (i32.const 0)) (then (if (i32.eq (i32.load8_u (local.get $payload_ptr)) (i32.const 1)) (then (unreachable))) (if (i32.eq (i32.load8_u (local.get $payload_ptr)) (i32.const 2)) (then (loop $spin (br $spin)))) )) (call $host_call (i32.const 192) (i32.const {}) (i32.const 320) (i32.const 6) (local.get $payload_ptr) (local.get $payload_len) (i32.const 256)) (i32.const 256)"#,
    recorder_service.len()
  );
  compile_plugin("build_subscribed_conditional_trap_plugin_wasm", PluginSpec { pages: 2, host_call: true, host_sub: true, defs: &defs, apply: &apply, on_event: &on_event, ..Default::default() })
}
pub(crate) fn build_trapping_plugin_wasm() -> Vec<u8> {
  compile_plugin("build_trapping_plugin_wasm", PluginSpec { apply: "(unreachable)", on_event: "(unreachable)", on_call: "(unreachable)", ..Default::default() })
}
pub(crate) fn build_infinite_loop_plugin_wasm() -> Vec<u8> {
  let spin = "(loop $spin (br $spin)) (i32.const 256)";
  compile_plugin("build_infinite_loop_plugin_wasm", PluginSpec { apply: spin, on_event: spin, on_call: spin, ..Default::default() })
}
pub(crate) fn build_memory_bomb_plugin_wasm(pages_to_grow: u32) -> Vec<u8> {
  let apply = format!("(drop (memory.grow (i32.const {pages_to_grow}))) {OK_UNIT_WAT}");
  compile_plugin("build_memory_bomb_plugin_wasm", PluginSpec { apply: &apply, ..Default::default() })
}
pub(crate) fn build_spin_and_dispose_tracker_plugin_wasm(ready_service: &str, dispose_service: &str) -> Vec<u8> {
  let defs = format!(
    r#"(data (i32.const 64) "{}") (data (i32.const 128) "{}") (data (i32.const 192) "ready") (data (i32.const 208) "disposed")"#,
    escape_wat_bytes(ready_service.as_bytes()),
    escape_wat_bytes(dispose_service.as_bytes())
  );
  let on_event =
    format!("(call $host_call (i32.const 64) (i32.const {}) (i32.const 192) (i32.const 5) (i32.const 0) (i32.const 0) (i32.const 256)) (loop $spin (br $spin)) (i32.const 256)", ready_service.len());
  let dispose = format!("(call $host_call (i32.const 128) (i32.const {}) (i32.const 208) (i32.const 8) (i32.const 0) (i32.const 0) (i32.const 320))", dispose_service.len());
  compile_plugin("build_spin_and_dispose_tracker_plugin_wasm", PluginSpec { pages: 2, host_call: true, defs: &defs, on_event: &on_event, dispose: &dispose, ..Default::default() })
}
pub(crate) fn build_gated_loop_plugin_wasm(gate_service: &str, dispose_service: &str, loop_iters: u32, reply_bytes: &[u8]) -> Vec<u8> {
  let defs = format!(
    r#"(data (i32.const 64) "{}") (data (i32.const 128) "{}") (data (i32.const 192) "wait") (data (i32.const 208) "disposed") (data (i32.const 512) "{}")"#,
    escape_wat_bytes(gate_service.as_bytes()),
    escape_wat_bytes(dispose_service.as_bytes()),
    escape_wat_bytes(reply_bytes)
  );
  let gate_and_work = format!(
    "(local $i i32) (call $host_call (i32.const 64) (i32.const {}) (i32.const 192) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 320)) \
     (local.set $i (i32.const {loop_iters})) (loop $work (local.set $i (i32.sub (local.get $i) (i32.const 1))) (br_if $work (i32.gt_u (local.get $i) (i32.const 0))))",
    gate_service.len()
  );
  let on_event = format!("{gate_and_work} {OK_UNIT_WAT}");
  let on_call =
    format!("{gate_and_work} (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 512)) (i32.store (i32.const 264) (i32.const {})) (i32.const 256)", reply_bytes.len());
  let dispose = format!("(call $host_call (i32.const 128) (i32.const {}) (i32.const 208) (i32.const 8) (i32.const 0) (i32.const 0) (i32.const 320))", dispose_service.len());
  compile_plugin("build_gated_loop_plugin_wasm", PluginSpec { pages: 2, host_call: true, defs: &defs, on_event: &on_event, on_call: &on_call, dispose: &dispose, ..Default::default() })
}
pub(crate) fn build_stack_overflow_plugin_wasm() -> Vec<u8> {
  let defs = "(func $recurse (param $n i32) (result i32) (i32.add (local.get $n) (call $recurse (i32.add (local.get $n) (i32.const 1)))))";
  let apply = format!("(drop (call $recurse (i32.const 1))) {OK_UNIT_WAT}");
  compile_plugin("build_stack_overflow_plugin_wasm", PluginSpec { defs, apply: &apply, ..Default::default() })
}
pub(crate) fn build_heavy_compile_plugin_wasm(fn_count: usize) -> Vec<u8> {
  let mut defs = String::with_capacity(fn_count * 180);
  for i in 0..fn_count {
    let (next, mul, add) = ((i + 1) % fn_count, (i as u32).wrapping_mul(31).wrapping_add(7), (i as u32).wrapping_mul(17).wrapping_add(13));
    defs.push_str(&format!(
      "(func $f_{i} (param $x i32) (result i32) (local $acc i32) \
       (local.set $acc (i32.xor (i32.mul (local.get $x) (i32.const {mul})) (i32.const {add}))) \
       (local.set $acc (i32.add (i32.rotl (local.get $acc) (i32.const 5)) (i32.const {next}))) \
       (i32.xor (local.get $acc) (i32.shr_u (local.get $acc) (i32.const 3))))\n"
    ));
  }
  let apply = format!("(drop (call $f_0 (local.get $cfg_len))) {OK_UNIT_WAT}");
  compile_plugin("build_heavy_compile_plugin_wasm", PluginSpec { defs: &defs, apply: &apply, ..Default::default() })
}
pub(crate) fn build_trapping_event_plugin_wasm() -> Vec<u8> {
  compile_plugin("build_trapping_event_plugin_wasm", PluginSpec { on_event: "(unreachable)", on_call: "(unreachable)", ..Default::default() })
}
static HAS_WASM32_WASIP2: LazyLock<bool> = LazyLock::new(|| {
  if let Ok(output) = Command::new("rustc").args(["--print", "sysroot"]).output()
    && output.status.success()
  {
    let sysroot = String::from_utf8_lossy(&output.stdout);
    if Path::new(sysroot.trim()).join("lib").join("rustlib").join("wasm32-wasip2").is_dir() {
      return true;
    }
  }
  if let Ok(output) = Command::new("rustup").args(["target", "list", "--installed"]).output()
    && output.status.success()
  {
    return String::from_utf8_lossy(&output.stdout).lines().any(|line| line.trim() == "wasm32-wasip2");
  }
  false
});
static E2E_WASM_PATH: LazyLock<Result<PathBuf, String>> = LazyLock::new(|| {
  let guest_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("e2e_guest");
  let target_dir = std::env::var_os("CARGO_TARGET_TMPDIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir).join("cordis-e2e-guest-target");
  let output = Command::new("cargo")
    .args(["build", "--locked", "--release", "--manifest-path"])
    .arg(guest_dir.join("Cargo.toml"))
    .args(["--target", "wasm32-wasip2", "--target-dir"])
    .arg(&target_dir)
    .env("CARGO_INCREMENTAL", "0")
    .output()
    .map_err(|e| format!("failed to spawn cargo build for e2e_guest: {e}"))?;
  if !output.status.success() {
    return Err(format!(
      "failed to build e2e_guest for wasm32-wasip2 ({}):\nstdout:\n{}\nstderr:\n{}",
      output.status,
      String::from_utf8_lossy(&output.stdout),
      String::from_utf8_lossy(&output.stderr)
    ));
  }
  let wasm_path = target_dir.join("wasm32-wasip2").join("release").join("cordis_wasm_e2e_guest.wasm");
  if !wasm_path.exists() {
    return Err(format!("expected compiled e2e_guest wasm at {}", wasm_path.display()));
  }
  Ok(wasm_path)
});
static E2E_WASM_BYTES: LazyLock<Result<Vec<u8>, String>> = LazyLock::new(|| {
  let path = E2E_WASM_PATH.as_ref().map_err(Clone::clone)?;
  std::fs::read(path).map_err(|e| format!("failed to read compiled e2e_guest wasm at {}: {e}", path.display()))
});
pub(crate) fn has_wasm32_wasip2_target() -> bool {
  *HAS_WASM32_WASIP2
}
#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
pub(crate) fn build_sdk_wasm32_wasip2_component(crate_name: &str, sdk_features: &[&str], lib_rs: &str) -> Vec<u8> {
  assert!(has_wasm32_wasip2_target(), "wasm32-wasip2 target is required");
  let crates_dir = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("crates dir");
  let workspace_root = crates_dir.parent().expect("workspace root");
  let sdk_src_dir = crates_dir.join("cordis-package-sdk");
  let shared_target_dir = std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from).unwrap_or_else(|| workspace_root.join("target")).join("wasm-sdk-test-target");
  let dir = TempDir::new(crate_name);
  let src_dir = dir.path().join("src");
  std::fs::create_dir_all(&src_dir).expect("mkdir src");
  let features_list = sdk_features.iter().map(|f| format!("\"{f}\"")).collect::<Vec<_>>().join(", ");
  let cargo_toml = format!(
    "[workspace]\n[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\ncrate-type = [\"cdylib\"]\n[dependencies]\ncordis-package-sdk = {{ path = {:?}, features = [{features_list}] }}\n",
    sdk_src_dir
  );
  std::fs::write(dir.path().join("Cargo.toml"), cargo_toml).expect("write Cargo.toml");
  let ws_lock = workspace_root.join("Cargo.lock");
  assert!(ws_lock.is_file(), "workspace Cargo.lock must exist at {}", ws_lock.display());
  std::fs::copy(&ws_lock, dir.path().join("Cargo.lock")).expect("copy workspace Cargo.lock");
  std::fs::write(src_dir.join("lib.rs"), lib_rs).expect("write lib.rs");
  let output = Command::new("cargo")
    .env("CARGO_INCREMENTAL", "0")
    .args(["build", "--offline", "--manifest-path"])
    .arg(dir.path().join("Cargo.toml"))
    .args(["--target", "wasm32-wasip2", "--target-dir"])
    .arg(&shared_target_dir)
    .output()
    .expect("spawn cargo build for sdk wasm32-wasip2 guest");
  assert!(
    output.status.success(),
    "cargo build failed for {crate_name} ({}):\nstdout:\n{}\nstderr:\n{}",
    output.status,
    String::from_utf8_lossy(&output.stdout),
    String::from_utf8_lossy(&output.stderr)
  );
  let wasm_name = format!("{}.wasm", crate_name.replace('-', "_"));
  std::fs::read(shared_target_dir.join("wasm32-wasip2").join("debug").join(wasm_name)).expect("read compiled wasm32-wasip2 component")
}
pub(crate) fn compiled_e2e_guest_wasm() -> PathBuf {
  assert!(has_wasm32_wasip2_target(), "Rust target `wasm32-wasip2` is required to run cordis-package-wasm E2E guest tests. Install it with: `rustup target add wasm32-wasip2`");
  E2E_WASM_PATH.as_ref().unwrap_or_else(|e| panic!("{e}")).clone()
}
pub(crate) fn e2e_guest_wasm_bytes() -> &'static [u8] {
  assert!(has_wasm32_wasip2_target(), "Rust target `wasm32-wasip2` is required to run cordis-package-wasm E2E guest tests. Install it with: `rustup target add wasm32-wasip2`");
  E2E_WASM_BYTES.as_ref().unwrap_or_else(|e| panic!("{e}")).as_slice()
}
#[cfg(any(feature = "wasi-http", feature = "bridge-http"))]
pub(crate) async fn spawn_tcp_server<F, Fut>(max_conns: usize, mut handler: F) -> (String, tokio::task::JoinHandle<()>)
where
  F: FnMut(usize, tokio::net::TcpStream) -> Fut + Send + 'static,
  Fut: Future<Output = ()> + Send + 'static,
{
  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind loopback tcp server");
  let authority = listener.local_addr().expect("tcp server local_addr").to_string();
  let task = tokio::spawn(async move {
    for idx in 0..max_conns {
      let Ok((sock, _)) = listener.accept().await else { break };
      handler(idx, sock).await;
    }
  });
  (authority, task)
}
#[cfg(any(feature = "wasi-http", feature = "bridge-http"))]
pub(crate) async fn spawn_tcp_server_concurrent<F, Fut>(max_conns: usize, mut handler: F) -> (String, tokio::task::JoinHandle<()>)
where
  F: FnMut(usize, tokio::net::TcpStream) -> Fut + Send + 'static,
  Fut: Future<Output = ()> + Send + 'static,
{
  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind loopback tcp server");
  let authority = listener.local_addr().expect("tcp server local_addr").to_string();
  let task = tokio::spawn(async move {
    let mut conns = Vec::with_capacity(max_conns);
    for idx in 0..max_conns {
      let Ok((sock, _)) = listener.accept().await else { break };
      conns.push(tokio::spawn(handler(idx, sock)));
    }
    for conn in conns {
      let _ = conn.await;
    }
  });
  (authority, task)
}
#[cfg(feature = "wasi-http")]
pub(crate) async fn spawn_holding_tcp_server<F, Fut>(max_conns: Option<usize>, mut handler: F) -> (String, tokio::sync::watch::Sender<bool>, tokio::task::JoinHandle<()>)
where
  F: FnMut(usize, tokio::net::TcpStream) -> Fut + Send + 'static,
  Fut: Future<Output = Option<tokio::net::TcpStream>> + Send + 'static,
{
  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind loopback tcp server");
  let authority = listener.local_addr().expect("tcp server local_addr").to_string();
  let (rel_tx, mut rel_rx) = tokio::sync::watch::channel(false);
  let task = tokio::spawn(async move {
    let mut held = Vec::new();
    let mut idx = 0usize;
    while max_conns.is_none_or(|limit| idx < limit) {
      tokio::select! {
        accepted = listener.accept() => {
          let Ok((sock, _)) = accepted else { break };
          if let Some(keep) = handler(idx, sock).await {
            held.push(keep);
          }
          idx += 1;
        }
        _ = rel_rx.changed() => break,
      }
    }
    let _ = rel_rx.wait_for(|&released| released).await;
    drop(held);
  });
  (authority, rel_tx, task)
}
#[cfg(feature = "wasi-http")]
pub(crate) async fn spawn_static_http_server(max_conns: usize, response: &'static [u8]) -> (String, tokio::task::JoinHandle<()>) {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  spawn_tcp_server(max_conns, move |_, mut sock| async move {
    let mut buf = [0u8; 1024];
    let _ = sock.read(&mut buf).await;
    let _ = sock.write_all(response).await;
    let _ = sock.shutdown().await;
  })
  .await
}
#[cfg(feature = "wasi-http")]
pub(crate) async fn read_http_headers(sock: &mut tokio::net::TcpStream) -> (Vec<u8>, usize) {
  use tokio::io::AsyncReadExt;
  let mut raw = Vec::new();
  let mut buf = [0u8; 4096];
  let header_end = loop {
    let n = sock.read(&mut buf).await.expect("read headers");
    assert!(n > 0, "unexpected eof reading headers");
    raw.extend_from_slice(&buf[..n]);
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos + 4;
    }
  };
  (raw, header_end)
}
/// Deterministically polls `fut` once on the current task, returning `Some(output)` if ready
/// or `None` if `Poll::Pending` (with wakers/deadlines already registered).
pub(crate) async fn poll_once<F: Future + Unpin>(fut: &mut F) -> Option<F::Output> {
  std::future::poll_fn(|cx| match std::pin::Pin::new(&mut *fut).poll(cx) {
    std::task::Poll::Ready(v) => std::task::Poll::Ready(Some(v)),
    std::task::Poll::Pending => std::task::Poll::Ready(None),
  })
  .await
}
#[path = "../../../../tests/common_async.rs"]
mod common_async;
/// Deterministically waits until `pred()` returns `true` by pinning `notify.notified()` and
/// registering the waiter via `enable()` before checking the predicate, preventing lost wakeups.
pub(crate) async fn wait_until<F>(notify: &tokio::sync::Notify, timeout: std::time::Duration, msg: &str, pred: F)
where
  F: FnMut() -> bool,
{
  common_async::wait_notified_or_panic(notify, timeout, pred, msg).await;
}
pub(crate) async fn compile_bytes(
  loader: &cordis_package_wasm::WasmPluginLoader, name: impl Into<String>, bytes: Vec<u8>, opts: cordis_package_wasm::CompileOptions,
) -> Result<cordis_package_wasm::CompiledWasmPlugin, cordis_package_wasm::WasmHostError> {
  loader.compile(cordis_package_wasm::WasmSource::Bytes { name: name.into(), bytes }, opts).await.map(|o| o.expect("compile_bytes without skip_if_digest returns Some"))
}
pub(crate) async fn compile_file(
  loader: &cordis_package_wasm::WasmPluginLoader, path: impl Into<PathBuf>, opts: cordis_package_wasm::CompileOptions,
) -> Result<cordis_package_wasm::CompiledWasmPlugin, cordis_package_wasm::WasmHostError> {
  loader.compile(cordis_package_wasm::WasmSource::File(path.into()), opts).await.map(|o| o.expect("compile_file without skip_if_digest returns Some"))
}
pub(crate) fn opts_manifest(manifest: cordis_package_wasm::WasmPluginManifest) -> cordis_package_wasm::CompileOptions {
  cordis_package_wasm::CompileOptions { manifest: Some(manifest), ..cordis_package_wasm::CompileOptions::default() }
}
pub(crate) fn opts_envelope(envelope: cordis_package_wasm::WasmSignedEnvelope) -> cordis_package_wasm::CompileOptions {
  cordis_package_wasm::CompileOptions { envelope: Some(envelope), ..cordis_package_wasm::CompileOptions::default() }
}
pub(crate) fn comp_opts_manifest(manifest: cordis_package_wasm::WasmPluginManifest, observer: Option<cordis_package_wasm::WasmPluginObserver>) -> cordis_package_wasm::ComponentOptions {
  cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest), observer }
}
pub(crate) fn sign_manifest_inline(kp: &cordis_integrity::MlDsa65Keypair, wasm_bytes: &[u8], manifest: &cordis_package_wasm::WasmPluginManifest) -> cordis_package_wasm::WasmSignedEnvelope {
  cordis_package_wasm::sign_wasm_artifact(kp.secret_key(), wasm_bytes, Some(manifest.name.clone()), Some(manifest)).unwrap()
}
pub(crate) fn default_loader() -> cordis_package_wasm::WasmPluginLoader {
  cordis_package_wasm::WasmPluginLoader::with_defaults().unwrap().with_trust_policy(cordis_package_wasm::WasmTrustPolicy::AllowUnsigned)
}
pub(crate) fn permissive_loader(limits: cordis_package_wasm::WasmResourceLimits) -> cordis_package_wasm::WasmPluginLoader {
  cordis_package_wasm::WasmPluginLoader::new(limits).unwrap().with_trust_policy(cordis_package_wasm::WasmTrustPolicy::AllowUnsigned)
}
pub(crate) fn with_inline_sig(kp: &cordis_integrity::MlDsa65Keypair, wasm: &[u8], manifest: cordis_package_wasm::WasmPluginManifest) -> cordis_package_wasm::WasmPluginManifest {
  let sig = sign_manifest_inline(kp, wasm, &manifest);
  manifest.with_signature(sig)
}
pub(crate) async fn mount_compiled(
  ctx: &cordis_core::Context, loader: &cordis_package_wasm::WasmPluginLoader, compiled: cordis_package_wasm::CompiledWasmPlugin, inject: cordis_core::Inject,
  manifest: Option<cordis_package_wasm::WasmPluginManifest>, cfg: cordis_package_wasm::WasmPluginConfig, observer: Option<cordis_package_wasm::WasmPluginObserver>,
) -> (cordis_core::Fiber, cordis_package_wasm::WasmPluginHandle, cordis_package_wasm::WasmPluginObserver) {
  let obs = observer.unwrap_or_default();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject, manifest, observer: Some(obs.clone()) }).unwrap();
  let fiber = ctx.use_component_with(comp, std::sync::Arc::new(cfg), cordis_core::FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, cordis_core::FiberSnapshot::Active);
  let handle = obs.latest_handle().expect("handle recorded");
  (fiber, handle, obs)
}
#[cfg(any(feature = "bridges", feature = "bridge-server", feature = "bridge-http", feature = "bridge-ssr", feature = "bridge-timer"))]
pub(crate) async fn rpc_call<Req: Serialize, Res: for<'de> Deserialize<'de>>(
  svc: &cordis_package_wasm::WasmRpcService, caller: &cordis_package_wasm::WasmRpcCallerContext, method: &str, req: &Req,
) -> Result<Res, String> {
  let bytes = svc.call_with_context(caller, method, encode_postcard(req).unwrap()).await?;
  cordis_package_wasm::decode_postcard(&bytes).map_err(|e| e.to_string())
}
pub(crate) async fn mount_with_manifest(
  ctx: &cordis_core::Context, loader: &cordis_package_wasm::WasmPluginLoader, compiled: cordis_package_wasm::CompiledWasmPlugin, manifest: cordis_package_wasm::WasmPluginManifest,
  cfg: cordis_package_wasm::WasmPluginConfig, observer: Option<cordis_package_wasm::WasmPluginObserver>,
) -> (cordis_core::Fiber, cordis_core::FiberSnapshot) {
  let comp = loader.into_component(compiled, comp_opts_manifest(manifest, observer)).unwrap();
  let fiber = ctx.use_component_with(comp, std::sync::Arc::new(cfg), cordis_core::FiberOptions::default()).unwrap();
  let snap = fiber.settle().await;
  (fiber, snap)
}
pub(crate) fn trusted_loader(kp: &cordis_integrity::MlDsa65Keypair) -> cordis_package_wasm::WasmPluginLoader {
  cordis_package_wasm::WasmPluginLoader::with_defaults().unwrap().with_trusted_key(kp.public_key().clone())
}
pub(crate) fn standard_loader() -> cordis_package_wasm::WasmPluginLoader {
  cordis_package_wasm::WasmPluginLoader::with_profile(cordis_package_wasm::WasmResourceProfile::Standard).unwrap().with_trust_policy(cordis_package_wasm::WasmTrustPolicy::AllowUnsigned)
}
pub(crate) fn sign_bytes(kp: &cordis_integrity::MlDsa65Keypair, wasm: &[u8], name: Option<&str>) -> cordis_package_wasm::WasmSignedEnvelope {
  cordis_package_wasm::sign_wasm_artifact(kp.secret_key(), wasm, name.map(str::to_owned), None).unwrap()
}
pub(crate) fn write_sidecar_sig(wasm_path: &Path, env: &cordis_package_wasm::WasmSignedEnvelope) {
  std::fs::write(cordis_package_wasm::wasm_signature_sidecar_path(wasm_path), cordis_package_wasm::encode_wasm_envelope(env).unwrap()).unwrap();
}
pub(crate) async fn mount_active(
  ctx: &cordis_core::Context, loader: &cordis_package_wasm::WasmPluginLoader, name: &str, wasm: Vec<u8>, inject: cordis_core::Inject, manifest: Option<cordis_package_wasm::WasmPluginManifest>,
  observer: Option<cordis_package_wasm::WasmPluginObserver>,
) -> (cordis_core::Fiber, cordis_package_wasm::WasmPluginHandle, cordis_package_wasm::WasmPluginObserver) {
  let c_opts = manifest.clone().map_or_default(opts_manifest);
  let compiled = compile_bytes(loader, name, wasm, c_opts).await.unwrap();
  mount_compiled(ctx, loader, compiled, inject, manifest, cordis_package_wasm::WasmPluginConfig::empty(), observer).await
}
pub(crate) async fn mount_settle(
  ctx: &cordis_core::Context, loader: &cordis_package_wasm::WasmPluginLoader, name: &str, wasm: Vec<u8>, inject: cordis_core::Inject, manifest: Option<cordis_package_wasm::WasmPluginManifest>,
  cfg: cordis_package_wasm::WasmPluginConfig,
) -> (cordis_core::Fiber, cordis_core::FiberSnapshot) {
  let c_opts = manifest.clone().map_or_default(opts_manifest);
  let compiled = compile_bytes(loader, name, wasm, c_opts).await.unwrap();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject, manifest, observer: None }).unwrap();
  let fiber = ctx.use_component_with(comp, std::sync::Arc::new(cfg), cordis_core::FiberOptions::default()).unwrap();
  let snap = fiber.settle().await;
  (fiber, snap)
}
pub(crate) async fn mount_loaded(
  ctx: &cordis_core::Context, loader: &cordis_package_wasm::WasmPluginLoader, name: &str, wasm: Vec<u8>,
) -> Result<(cordis_core::Fiber, cordis_package_wasm::WasmPluginHandle), cordis_package_wasm::WasmHostError> {
  let obs = cordis_package_wasm::WasmPluginObserver::new();
  let comp = loader.load_bytes(name, wasm, cordis_package_wasm::ComponentOptions::new().with_observer(obs.clone())).await?;
  let fiber = ctx.use_component(comp).map_err(|e| cordis_package_wasm::WasmHostError::GuestError(e.to_string()))?;
  fiber.await_active().await.map_err(|e| cordis_package_wasm::WasmHostError::GuestError(e.to_string()))?;
  let handle = obs.latest_handle().expect("WasmPluginHandle registered");
  Ok((fiber, handle))
}
pub(crate) fn rpc_dec<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, String> {
  cordis_package_wasm::decode_postcard(bytes).map_err(|e| e.to_string())
}
pub(crate) fn rpc_ok<T: Serialize>(val: &T) -> Result<Vec<u8>, String> {
  encode_postcard(val).map_err(|e| e.to_string())
}
pub(crate) use crate::common_cfg_val::cfg_val;
#[cfg(feature = "wasi-http")]
pub(crate) fn outbound_loader(limits: cordis_package_wasm::WasmResourceLimits, allowed_hosts: impl IntoIterator<Item = impl AsRef<str>>) -> cordis_package_wasm::WasmPluginLoader {
  permissive_loader(limits).with_allowed_outbound_hosts(allowed_hosts).expect("allow host").with_allow_loopback_http(true)
}
#[cfg(feature = "wasi-http")]
pub(crate) fn wasi_get_request(authority: &str, path: &str) -> cordis_package_wasm::WasiHttpIncomingRequestData {
  cordis_package_wasm::WasiHttpIncomingRequestData {
    method: "GET".to_owned(),
    scheme: Some("http".to_owned()),
    authority: Some(authority.to_owned()),
    path_with_query: Some(path.to_owned()),
    headers: Vec::new(),
    body: Vec::new(),
  }
}
#[cfg(feature = "wasi-http")]
pub(crate) fn wasi_streaming_request(
  method: &str, path: &str, body: cordis_http::BoxByteStream, max_body_bytes: usize, between_bytes_timeout: Option<std::time::Duration>,
) -> cordis_package_wasm::WasiHttpStreamingIncomingRequest {
  cordis_package_wasm::WasiHttpStreamingIncomingRequest {
    method: method.to_owned(),
    scheme: Some("http".to_owned()),
    authority: Some("localhost".to_owned()),
    path_with_query: Some(path.to_owned()),
    headers: Vec::new(),
    body,
    trailers: None,
    max_body_bytes,
    between_bytes_timeout,
  }
}
#[cfg(feature = "wasi-http")]
pub(crate) fn wasi_empty_streaming_get(path: &str, max_body_bytes: usize) -> cordis_package_wasm::WasiHttpStreamingIncomingRequest {
  wasi_streaming_request("GET", path, Box::pin(futures_util::stream::empty()), max_body_bytes, None)
}
#[cfg(feature = "wasi-http")]
pub(crate) async fn collect_stream_body(mut body: cordis_http::BoxByteStream) -> Vec<u8> {
  use futures_util::StreamExt;
  let mut out = Vec::new();
  while let Some(c) = body.next().await {
    out.extend_from_slice(&c.expect("stream chunk"));
  }
  out
}
#[cfg(feature = "wasi-http")]
pub(crate) use common_wat::{WASI_HTTP_TYPES_IMPORT_DECL, WasiHttpWatSpec, build_wasi_http_responder_wasm, compile_wasi_http_component};
#[cfg(feature = "wasi-cloud")]
pub(crate) use common_wat::{WasiKvWatSpec, compile_wasi_kv_component};
#[cfg(feature = "wasi-cloud")]
pub(crate) struct GatedKvBackend {
  entered: (std::sync::Mutex<bool>, std::sync::Condvar),
  release: (std::sync::Mutex<bool>, std::sync::Condvar),
}
#[cfg(feature = "wasi-cloud")]
impl GatedKvBackend {
  pub(crate) fn new() -> Self {
    Self { entered: (std::sync::Mutex::new(false), std::sync::Condvar::new()), release: (std::sync::Mutex::new(false), std::sync::Condvar::new()) }
  }
  pub(crate) fn wait_entered(&self) {
    let mut g = self.entered.0.lock().unwrap();
    while !*g {
      g = self.entered.1.wait(g).unwrap();
    }
  }
  pub(crate) fn release_all(&self) {
    let mut g = self.release.0.lock().unwrap();
    *g = true;
    self.release.1.notify_all();
  }
}
#[cfg(feature = "wasi-cloud")]
impl cordis_package_wasm::KvBackend for GatedKvBackend {
  fn load(&self) -> Result<cordis_package_wasm::KvLoadedState, String> {
    Ok(cordis_package_wasm::KvLoadedState::default())
  }
  fn apply(&self, _mutation: &cordis_package_wasm::KvMutation) -> Result<(), String> {
    {
      let mut g = self.entered.0.lock().unwrap();
      *g = true;
      self.entered.1.notify_all();
    }
    let mut r = self.release.0.lock().unwrap();
    while !*r {
      r = self.release.1.wait(r).unwrap();
    }
    Ok(())
  }
}
/// Minimal `wasi:filesystem/types@0.2.0` + `wasi:filesystem/preopens@0.2.0` component WAT
/// used to test selective linker rejection of raw WASI filesystem imports.
pub(crate) const WASI_FS_MINIMAL_COMPONENT_WAT: &str = r#"(component (import "wasi:filesystem/types@0.2.0" (instance $t (export "descriptor" (type $d (sub resource))))) (alias export $t "descriptor" (type $dt)) (import "wasi:filesystem/preopens@0.2.0" (instance $p (export "descriptor" (type $da (eq $dt))) (export "get-directories" (func (result (list (tuple (own $da) string))))))))"#;
/// Shared `wasi:filesystem/types@0.2.0` + `wasi:filesystem/preopens@0.2.0` component import
/// boilerplate exporting `$ft` (`open-at` + `read` or `read-via-stream`), `$d` (`descriptor`),
/// and `$fp` (`get-directories`).
pub(crate) fn wasi_fs_imports_wat(with_read_stream: bool) -> String {
  let (stream_alias, read_method) = if with_read_stream {
    (
      r#"(alias outer 1 $input-stream (type $is-outer)) (export "input-stream" (type $is (eq $is-outer)))"#,
      r#"(export "[method]descriptor.read-via-stream" (func (param "self" $bdesc) (param "offset" $filesize) (result (result (own $is) (error $error-code)))))"#,
    )
  } else {
    ("", r#"(export "[method]descriptor.read" (func (param "self" $bdesc) (param "length" $filesize) (param "offset" $filesize) (result (result (tuple (list u8) bool) (error $error-code)))))"#)
  };
  format!(
    r#"(import "wasi:filesystem/types@0.2.0" (instance $ft {stream_alias} (export "descriptor" (type $descriptor (sub resource))) (type $filesize' u64) (export "filesize" (type $filesize (eq $filesize'))) (type $path-flags' (flags "symlink-follow")) (export "path-flags" (type $path-flags (eq $path-flags'))) (type $open-flags' (flags "create" "directory" "exclusive" "truncate")) (export "open-flags" (type $open-flags (eq $open-flags'))) (type $descriptor-flags' (flags "read" "write" "file-integrity-sync" "data-integrity-sync" "requested-write-sync" "mutate-directory")) (export "descriptor-flags" (type $descriptor-flags (eq $descriptor-flags'))) (type $error-code' (enum "access" "would-block" "already" "bad-descriptor" "busy" "deadlock" "quota" "exist" "file-too-large" "illegal-byte-sequence" "in-progress" "interrupted" "invalid" "io" "is-directory" "loop" "too-many-links" "message-size" "name-too-long" "no-device" "no-entry" "no-lock" "insufficient-memory" "insufficient-space" "not-directory" "not-empty" "not-recoverable" "unsupported" "no-tty" "no-such-device" "overflow" "not-permitted" "pipe" "read-only" "invalid-seek" "text-file-busy" "cross-device")) (export "error-code" (type $error-code (eq $error-code'))) (type $bdesc (borrow $descriptor)) (type $odesc (own $descriptor)) (export "[method]descriptor.open-at" (func (param "self" $bdesc) (param "path-flags" $path-flags) (param "path" string) (param "open-flags" $open-flags) (param "flags" $descriptor-flags) (result (result $odesc (error $error-code))))) {read_method} )) (alias export $ft "descriptor" (type $d)) (type $od (own $d)) (type $pe (tuple $od string)) (import "wasi:filesystem/preopens@0.2.0" (instance $fp (export "get-directories" (func (result (list $pe))))))"#
  )
}
