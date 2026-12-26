use cordis_package_wasm::encode_postcard;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

#[path = "../../../../tests/common_temp_dir.rs"]
mod common_temp_dir;
pub use common_temp_dir::TempDir;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevTag {
  pub rev: u32,
}

pub fn build_plugin(rev: u32) -> Vec<u8> {
  build_static_plugin_wasm(&encode_postcard(&RevTag { rev }).unwrap(), &[])
}

pub fn escape_wat_bytes(bytes: &[u8]) -> String {
  let mut out = String::with_capacity(bytes.len() * 3);
  for &b in bytes {
    out.push_str(&format!("\\{b:02x}"));
  }
  out
}

/// Standard `cordis:plugin/guest@1.0.0` lift & export block assuming `$impl_inst`, `$memory`, `$realloc`.
pub const GUEST_LIFTS_AND_EXPORT_WAT: &str = r#"
  (func $lifted_apply (param "config" (list u8)) (result (result (error string)))
    (canon lift (core func $impl_inst "apply") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-call") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose
    (canon lift (core func $impl_inst "dispose"))
  )

  (instance $guest_inst
    (export "apply" (func $lifted_apply))
    (export "on-event" (func $lifted_on_event))
    (export "on-call" (func $lifted_on_call))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/guest@1.0.0" (instance $guest_inst))
"#;

pub const REALLOC_WAT: &str = r#"
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32) (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )"#;

pub fn mem_mod_wat(pages: usize, bump_start: usize, data: &str) -> String {
  format!(
    r#"  (core module $mem_mod
    (memory (export "memory") {pages})
    (global $bump (mut i32) (i32.const {bump_start}))
    {REALLOC_WAT}
    {data}
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))"#
  )
}

pub const OK_UNIT_WAT: &str = "(i32.store (i32.const 256) (i32.const 0)) (i32.const 256)";
pub const OK_EMPTY_BYTES_WAT: &str = "(i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256)";

pub struct PluginSpec<'a> {
  pub pages: usize,
  pub bump_start: usize,
  pub host_call: bool,
  pub host_emit: bool,
  pub host_sub: bool,
  pub host_provide: bool,
  pub host_log: bool,
  pub defs: &'a str,
  pub apply: &'a str,
  pub on_event: &'a str,
  pub on_call: &'a str,
  pub dispose: &'a str,
}

impl Default for PluginSpec<'_> {
  fn default() -> Self {
    Self {
      pages: 1,
      bump_start: 4096,
      host_call: false,
      host_emit: false,
      host_sub: false,
      host_provide: false,
      host_log: false,
      defs: "",
      apply: OK_UNIT_WAT,
      on_event: OK_UNIT_WAT,
      on_call: OK_EMPTY_BYTES_WAT,
      dispose: "",
    }
  }
}

pub fn compile_plugin(label: &str, s: PluginSpec<'_>) -> Vec<u8> {
  let has_host = s.host_call || s.host_emit || s.host_sub || s.host_provide || s.host_log;
  let pages = s.pages;
  let bump = s.bump_start;
  let funcs = format!(
    r#"
    {defs}
    (func (export "apply") (param $cfg_ptr i32) (param $cfg_len i32) (result i32) {apply})
    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32) {on_event})
    (func (export "on-call") (param $svc_ptr i32) (param $svc_len i32) (param $meth_ptr i32) (param $meth_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32) {on_call})
    (func (export "dispose") {dispose})"#,
    defs = s.defs,
    apply = s.apply,
    on_event = s.on_event,
    on_call = s.on_call,
    dispose = s.dispose,
  );

  let wat = if !has_host {
    format!(
      r#"(component
  (core module $impl_mod
    (memory (export "memory") {pages})
    (global $bump (mut i32) (i32.const {bump}))
    {REALLOC_WAT}
    {funcs}
  )
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)"#
    )
  } else {
    let mut host_exports = String::new();
    let mut lowers = String::new();
    let mut core_imports = String::new();
    let mut env_exports = String::new();
    if s.host_call {
      host_exports.push_str(r#"    (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))"#);
      lowers.push_str("\n  (alias export $host \"call\" (func $host_call))\n  (core func $core_host_call (canon lower (func $host_call) (memory $memory) (realloc $realloc)))");
      core_imports.push_str("\n    (import \"env\" \"host_call\" (func $host_call (param i32 i32 i32 i32 i32 i32 i32)))");
      env_exports.push_str("\n      (export \"host_call\" (func $core_host_call))");
    }
    if s.host_emit {
      host_exports.push_str("\n    (export \"emit\" (func (param \"topic\" string) (param \"payload\" (list u8)) (result (result u32 (error string)))))");
      lowers.push_str("\n  (alias export $host \"emit\" (func $host_emit))\n  (core func $core_host_emit (canon lower (func $host_emit) (memory $memory) (realloc $realloc)))");
      core_imports.push_str("\n    (import \"env\" \"host_emit\" (func $host_emit (param i32 i32 i32 i32 i32)))");
      env_exports.push_str("\n      (export \"host_emit\" (func $core_host_emit))");
    }
    if s.host_sub {
      host_exports.push_str("\n    (export \"subscribe\" (func (param \"topic\" string) (result (result (error string)))))");
      lowers.push_str("\n  (alias export $host \"subscribe\" (func $host_sub))\n  (core func $core_host_sub (canon lower (func $host_sub) (memory $memory) (realloc $realloc)))");
      core_imports.push_str("\n    (import \"env\" \"host_sub\" (func $host_sub (param i32 i32 i32)))");
      env_exports.push_str("\n      (export \"host_sub\" (func $core_host_sub))");
    }
    if s.host_provide {
      host_exports.push_str("\n    (export \"provide\" (func (param \"service\" string) (result (result (error string)))))");
      lowers.push_str("\n  (alias export $host \"provide\" (func $host_provide))\n  (core func $core_host_provide (canon lower (func $host_provide) (memory $memory) (realloc $realloc)))");
      core_imports.push_str("\n    (import \"env\" \"host_provide\" (func $host_provide (param i32 i32 i32)))");
      env_exports.push_str("\n      (export \"host_provide\" (func $core_host_provide))");
    }
    if s.host_log {
      host_exports.push_str("\n    (type $level' (enum \"trace\" \"debug\" \"info\" \"warn\" \"error\"))\n    (export \"level\" (type $level (eq $level')))\n    (export \"log\" (func (param \"level\" $level) (param \"message\" string)))");
      lowers.push_str("\n  (alias export $host \"log\" (func $host_log))\n  (core func $core_host_log (canon lower (func $host_log) (memory $memory) (realloc $realloc)))");
      core_imports.push_str("\n    (import \"env\" \"host_log\" (func $host_log (param i32 i32 i32)))");
      env_exports.push_str("\n      (export \"host_log\" (func $core_host_log))");
    }
    format!(
      r#"(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    {host_exports}
  ))
  (core module $mem_mod
    (memory (export "memory") {pages})
    (global $bump (mut i32) (i32.const {bump}))
    {REALLOC_WAT}
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))
  {lowers}
  (core module $impl_mod
    (import "env" "memory" (memory {pages}))
    {core_imports}
    {funcs}
  )
  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      {env_exports}
    ))
  ))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)"#
    )
  };

  wat::parse_str(&wat).unwrap_or_else(|e| panic!("{label} WAT failed: {e}\n{wat}"))
}

// ---------------------------------------------------------------------------
// Core plugins
// ---------------------------------------------------------------------------

pub fn build_service_calling_plugin_wasm(service_name: &str, method_name: &str, static_call_response: Option<&[u8]>) -> Vec<u8> {
  build_service_calling_plugin_wasm_with_payload(service_name, method_name, &[], static_call_response)
}

/// Builds a `cordis:plugin@1.0.0` component that calls `apply_service::apply` during `apply()`,
/// traps with `unreachable` in `on-call` when payload starts with `b'T'`, and otherwise forwards
/// `on-call` to `work_service`.
pub fn build_prewarm_and_fault_probe_plugin_wasm(apply_service: &str, work_service: &str) -> Vec<u8> {
  let defs = format!(
    r#"(data (i32.const 64) "{}")
    (data (i32.const 128) "apply")
    (data (i32.const 192) "{}")"#,
    escape_wat_bytes(apply_service.as_bytes()),
    escape_wat_bytes(work_service.as_bytes()),
  );
  let apply = format!("(call $host_call (i32.const 64) (i32.const {}) (i32.const 128) (i32.const 5) (i32.const 2048) (i32.const 0) (i32.const 256)) (i32.const 256)", apply_service.len());
  let on_call = format!(
    r#"(if (i32.gt_u (local.get $payload_len) (i32.const 0)) (then
        (if (i32.eq (i32.load8_u (local.get $payload_ptr)) (i32.const 84)) (then
          (unreachable)
        ))
      ))
      (call $host_call (i32.const 192) (i32.const {}) (local.get $meth_ptr) (local.get $meth_len) (local.get $payload_ptr) (local.get $payload_len) (i32.const 256))
      (i32.const 256)"#,
    work_service.len()
  );
  compile_plugin("build_prewarm_and_fault_probe_plugin_wasm", PluginSpec { pages: 2, host_call: true, defs: &defs, apply: &apply, on_call: &on_call, ..Default::default() })
}

pub fn build_service_calling_plugin_wasm_with_payload(service_name: &str, method_name: &str, init_payload: &[u8], static_call_response: Option<&[u8]>) -> Vec<u8> {
  let svc_hex = escape_wat_bytes(service_name.as_bytes());
  let meth_hex = escape_wat_bytes(method_name.as_bytes());
  let payload_hex = escape_wat_bytes(init_payload);
  let pages = ((init_payload.len() + 4096) / 65536) + 2;
  let bump_start = (2048 + init_payload.len() + 64).max(4096);

  let (call_data, call_body) = match static_call_response {
    Some(bytes) => (
      format!(r#"(data (i32.const 512) "{}")"#, escape_wat_bytes(bytes)),
      format!("(i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 512)) (i32.store (i32.const 264) (i32.const {})) (i32.const 256)", bytes.len()),
    ),
    None => {
      (String::new(), "(i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (local.get $payload_ptr)) (i32.store (i32.const 264) (local.get $payload_len)) (i32.const 256)".to_owned())
    }
  };

  let defs = format!(
    r#"(data (i32.const 64) "{svc_hex}")
    (data (i32.const 192) "{meth_hex}")
    (data (i32.const 2048) "{payload_hex}")
    {call_data}"#
  );
  let apply = format!(
    "(call $host_call (i32.const 64) (i32.const {}) (i32.const 192) (i32.const {}) (i32.const 2048) (i32.const {}) (i32.const 256)) (i32.const 256)",
    service_name.len(),
    method_name.len(),
    init_payload.len()
  );
  compile_plugin("build_service_calling_plugin_wasm", PluginSpec { pages, bump_start, host_call: true, defs: &defs, apply: &apply, on_call: &call_body, ..Default::default() })
}

pub fn build_static_plugin_wasm(tag_bytes: &[u8], call_bytes: &[u8]) -> Vec<u8> {
  let call_off = 512 + tag_bytes.len() + 64;
  let pages = ((call_off + call_bytes.len() + 4096) / 65536) + 2;
  let bump_start = (call_off + call_bytes.len() + 64).max(4096);
  let defs = format!(r#"(data (i32.const 512) "{}") (data (i32.const {call_off}) "{}")"#, escape_wat_bytes(tag_bytes), escape_wat_bytes(call_bytes));
  let on_call = format!("(i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const {call_off})) (i32.store (i32.const 264) (i32.const {})) (i32.const 256)", call_bytes.len());
  compile_plugin("build_static_plugin_wasm", PluginSpec { pages, bump_start, defs: &defs, on_call: &on_call, ..Default::default() })
}

// ---------------------------------------------------------------------------
// Event plugins
// ---------------------------------------------------------------------------

pub fn build_service_dispatch_plugin_wasm(service_name: &str) -> Vec<u8> {
  build_event_forwarding_plugin_wasm(service_name)
}

pub fn build_event_forwarding_plugin_wasm(service_name: &str) -> Vec<u8> {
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

pub fn build_event_pubsub_plugin_wasm(topic: &str, recorder_service: &str) -> Vec<u8> {
  let defs = format!(r#"(data (i32.const 64) "{}") (data (i32.const 128) "{}")"#, escape_wat_bytes(topic.as_bytes()), escape_wat_bytes(recorder_service.as_bytes()));
  let apply = format!("(call $host_sub (i32.const 64) (i32.const {}) (i32.const 256)) (i32.const 256)", topic.len());
  let on_event = format!(
    r#"(if (i32.gt_u (local.get $ev_len) (i32.const 0)) (then
        (if (i32.eq (i32.load8_u (local.get $ev_ptr)) (i32.const 33)) (then
          (call $host_emit (i32.const 64) (i32.const {}) (local.get $payload_ptr) (local.get $payload_len) (i32.const 384))
          (i32.store (i32.const 256) (i32.const 0))
          (return (i32.const 256))
        ))
      ))
      (call $host_call (i32.const 128) (i32.const {}) (local.get $ev_ptr) (local.get $ev_len) (local.get $payload_ptr) (local.get $payload_len) (i32.const 256))
      (i32.const 256)"#,
    topic.len(),
    recorder_service.len()
  );
  compile_plugin("build_event_pubsub_plugin_wasm", PluginSpec { pages: 2, host_call: true, host_emit: true, host_sub: true, defs: &defs, apply: &apply, on_event: &on_event, ..Default::default() })
}

pub fn build_event_emit_plugin_wasm(topic: &str) -> Vec<u8> {
  build_event_emit_plugin_wasm_with_payload(topic, &[])
}

pub fn build_event_emit_plugin_wasm_with_payload(topic: &str, payload: &[u8]) -> Vec<u8> {
  let pages = ((payload.len() + 4096) / 65536) + 4;
  let bump_start = (2048 + payload.len() + 64).max(4096);
  let defs = format!(r#"(data (i32.const 64) "{}") (data (i32.const 2048) "{}")"#, escape_wat_bytes(topic.as_bytes()), escape_wat_bytes(payload));
  let apply = format!("(call $host_emit (i32.const 64) (i32.const {}) (i32.const 2048) (i32.const {}) (i32.const 384)) {OK_UNIT_WAT}", topic.len(), payload.len());
  compile_plugin("build_event_emit_plugin_wasm_with_payload", PluginSpec { pages, bump_start, host_emit: true, defs: &defs, apply: &apply, ..Default::default() })
}

pub fn build_event_multi_subscribe_plugin_wasm(topic_prefix: &str, count: u32) -> Vec<u8> {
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
  let pages = ((offset + 4096) / 65536) + 2;
  let bump_start = (offset + 64).max(4096);
  compile_plugin("build_event_multi_subscribe_plugin_wasm", PluginSpec { pages, bump_start, host_sub: true, defs: &defs, apply: &apply, ..Default::default() })
}

pub fn build_event_bounce_plugin_wasm(topic: &str, recorder_service: &str) -> Vec<u8> {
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
pub fn build_timer_loop_plugin_wasm(topic: &str, recorder_service: &str, schedule_payload: &[u8]) -> Vec<u8> {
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

pub fn build_subscribed_conditional_trap_plugin_wasm(topic: &str, recorder_service: &str) -> Vec<u8> {
  let defs = format!(r#"(data (i32.const 64) "{}") (data (i32.const 192) "{}") (data (i32.const 320) "record")"#, escape_wat_bytes(topic.as_bytes()), escape_wat_bytes(recorder_service.as_bytes()));
  let apply = format!("(call $host_sub (i32.const 64) (i32.const {}) (i32.const 256)) (i32.const 256)", topic.len());
  let on_event = format!(
    r#"(if (i32.gt_u (local.get $payload_len) (i32.const 0)) (then
        (if (i32.eq (i32.load8_u (local.get $payload_ptr)) (i32.const 1)) (then (unreachable)))
        (if (i32.eq (i32.load8_u (local.get $payload_ptr)) (i32.const 2)) (then (loop $spin (br $spin))))
      ))
      (call $host_call (i32.const 192) (i32.const {}) (i32.const 320) (i32.const 6) (local.get $payload_ptr) (local.get $payload_len) (i32.const 256))
      (i32.const 256)"#,
    recorder_service.len()
  );
  compile_plugin("build_subscribed_conditional_trap_plugin_wasm", PluginSpec { pages: 2, host_call: true, host_sub: true, defs: &defs, apply: &apply, on_event: &on_event, ..Default::default() })
}

// ---------------------------------------------------------------------------
// Fault plugins
// ---------------------------------------------------------------------------

pub fn build_trapping_plugin_wasm() -> Vec<u8> {
  compile_plugin("build_trapping_plugin_wasm", PluginSpec { apply: "(unreachable)", on_event: "(unreachable)", on_call: "(unreachable)", ..Default::default() })
}

pub fn build_infinite_loop_plugin_wasm() -> Vec<u8> {
  let spin = "(loop $spin (br $spin)) (i32.const 256)";
  compile_plugin("build_infinite_loop_plugin_wasm", PluginSpec { apply: spin, on_event: spin, on_call: spin, ..Default::default() })
}

pub fn build_memory_bomb_plugin_wasm(pages_to_grow: u32) -> Vec<u8> {
  let apply = format!("(drop (memory.grow (i32.const {pages_to_grow}))) {OK_UNIT_WAT}");
  compile_plugin("build_memory_bomb_plugin_wasm", PluginSpec { apply: &apply, ..Default::default() })
}

pub fn build_spin_and_dispose_tracker_plugin_wasm(ready_service: &str, dispose_service: &str) -> Vec<u8> {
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

pub fn build_gated_loop_plugin_wasm(gate_service: &str, dispose_service: &str, loop_iters: u32, reply_bytes: &[u8]) -> Vec<u8> {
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

pub fn build_stack_overflow_plugin_wasm() -> Vec<u8> {
  let defs = "(func $recurse (param $n i32) (result i32) (i32.add (local.get $n) (call $recurse (i32.add (local.get $n) (i32.const 1)))))";
  let apply = format!("(drop (call $recurse (i32.const 1))) {OK_UNIT_WAT}");
  compile_plugin("build_stack_overflow_plugin_wasm", PluginSpec { defs, apply: &apply, ..Default::default() })
}

pub fn build_heavy_compile_plugin_wasm(fn_count: usize) -> Vec<u8> {
  let mut defs = String::with_capacity(fn_count * 180);
  for i in 0..fn_count {
    let next = (i + 1) % fn_count;
    let mul = (i as u32).wrapping_mul(31).wrapping_add(7);
    let add = (i as u32).wrapping_mul(17).wrapping_add(13);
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

pub fn build_trapping_event_plugin_wasm() -> Vec<u8> {
  compile_plugin("build_trapping_event_plugin_wasm", PluginSpec { on_event: "(unreachable)", on_call: "(unreachable)", ..Default::default() })
}

// ---------------------------------------------------------------------------
// E2E guest wasm32-wasip2 builder
// ---------------------------------------------------------------------------

static E2E_BUILD_LOCK: Mutex<()> = Mutex::new(());
static HAS_WASM32_WASIP2: OnceLock<bool> = OnceLock::new();
static E2E_WASM_PATH: OnceLock<PathBuf> = OnceLock::new();
static E2E_WASM_BYTES: OnceLock<Vec<u8>> = OnceLock::new();

pub fn has_wasm32_wasip2_target() -> bool {
  *HAS_WASM32_WASIP2.get_or_init(|| {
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
  })
}

pub fn compiled_e2e_guest_wasm() -> PathBuf {
  assert!(has_wasm32_wasip2_target(), "Rust target `wasm32-wasip2` is required to run cordis-package-wasm E2E guest tests. Install it with: `rustup target add wasm32-wasip2`");
  if let Some(path) = E2E_WASM_PATH.get() {
    return path.clone();
  }
  let _guard = E2E_BUILD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
  if let Some(path) = E2E_WASM_PATH.get() {
    return path.clone();
  }

  let guest_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("e2e_guest");
  let target_dir = guest_dir.join("target");
  let status = Command::new("cargo")
    .args(["build", "--release", "--manifest-path"])
    .arg(guest_dir.join("Cargo.toml"))
    .args(["--target", "wasm32-wasip2", "--target-dir"])
    .arg(&target_dir)
    .env("CARGO_INCREMENTAL", "0")
    .status()
    .expect("spawn cargo build for e2e_guest");
  assert!(status.success(), "failed to build e2e_guest for wasm32-wasip2: {status}");

  let wasm_path = target_dir.join("wasm32-wasip2").join("release").join("cordis_wasm_e2e_guest.wasm");
  assert!(wasm_path.exists(), "expected compiled e2e_guest wasm at {}", wasm_path.display());

  let _ = E2E_WASM_PATH.set(wasm_path.clone());
  wasm_path
}

#[allow(dead_code)]
pub fn e2e_guest_wasm_bytes() -> &'static [u8] {
  E2E_WASM_BYTES.get_or_init(|| std::fs::read(compiled_e2e_guest_wasm()).expect("read compiled e2e_guest wasm"))
}

// ---------------------------------------------------------------------------
// Shared TCP mock HTTP server helpers
// ---------------------------------------------------------------------------

#[allow(dead_code)]
pub async fn spawn_tcp_server<F, Fut>(max_conns: usize, mut handler: F) -> (String, tokio::task::JoinHandle<()>)
where
  F: FnMut(usize, tokio::net::TcpStream) -> Fut + Send + 'static,
  Fut: std::future::Future<Output = ()> + Send + 'static,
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

#[allow(dead_code)]
pub async fn spawn_tcp_server_concurrent<F, Fut>(max_conns: usize, mut handler: F) -> (String, tokio::task::JoinHandle<()>)
where
  F: FnMut(usize, tokio::net::TcpStream) -> Fut + Send + 'static,
  Fut: std::future::Future<Output = ()> + Send + 'static,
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

#[allow(dead_code)]
pub async fn spawn_holding_tcp_server<F, Fut>(max_conns: Option<usize>, mut handler: F) -> (String, tokio::sync::watch::Sender<bool>, tokio::task::JoinHandle<()>)
where
  F: FnMut(usize, tokio::net::TcpStream) -> Fut + Send + 'static,
  Fut: std::future::Future<Output = Option<tokio::net::TcpStream>> + Send + 'static,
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

#[allow(dead_code)]
pub async fn spawn_static_http_server(max_conns: usize, response: &'static [u8]) -> (String, tokio::task::JoinHandle<()>) {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  spawn_tcp_server(max_conns, move |_, mut sock| async move {
    let mut buf = [0u8; 1024];
    let _ = sock.read(&mut buf).await;
    let _ = sock.write_all(response).await;
    let _ = sock.shutdown().await;
  })
  .await
}

#[allow(dead_code)]
pub async fn read_http_headers(sock: &mut tokio::net::TcpStream) -> (Vec<u8>, usize) {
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
pub async fn poll_once<F: std::future::Future + Unpin>(fut: &mut F) -> Option<F::Output> {
  std::future::poll_fn(|cx| match std::pin::Pin::new(&mut *fut).poll(cx) {
    std::task::Poll::Ready(v) => std::task::Poll::Ready(Some(v)),
    std::task::Poll::Pending => std::task::Poll::Ready(None),
  })
  .await
}

/// Deterministically waits until `pred()` returns `true` by pinning `notify.notified()` and
/// registering the waiter via `enable()` before checking the predicate, preventing lost wakeups.
pub async fn wait_until<F>(notify: &tokio::sync::Notify, timeout: std::time::Duration, msg: &str, mut pred: F)
where
  F: FnMut() -> bool,
{
  tokio::time::timeout(timeout, async {
    loop {
      let notified = notify.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      if pred() {
        break;
      }
      notified.await;
    }
  })
  .await
  .expect(msg);
}

/// Polls `condition()` every `poll_interval` up to `timeout`, returning `true` once satisfied.
pub async fn poll_until(timeout: std::time::Duration, poll_interval: std::time::Duration, mut condition: impl FnMut() -> bool) -> bool {
  tokio::time::timeout(timeout, async {
    let mut ticker = tokio::time::interval(poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
      ticker.tick().await;
      if condition() {
        return;
      }
    }
  })
  .await
  .is_ok()
}

pub async fn compile_bytes(
  loader: &cordis_package_wasm::WasmPluginLoader, name: impl Into<String>, bytes: Vec<u8>, opts: cordis_package_wasm::CompileOptions,
) -> Result<cordis_package_wasm::CompiledWasmPlugin, cordis_package_wasm::WasmHostError> {
  loader.compile(cordis_package_wasm::WasmSource::Bytes { name: name.into(), bytes }, opts).await.map(|o| o.expect("compile_bytes without skip_if_digest returns Some"))
}

pub async fn compile_file(
  loader: &cordis_package_wasm::WasmPluginLoader, path: impl Into<PathBuf>, opts: cordis_package_wasm::CompileOptions,
) -> Result<cordis_package_wasm::CompiledWasmPlugin, cordis_package_wasm::WasmHostError> {
  loader.compile(cordis_package_wasm::WasmSource::File(path.into()), opts).await.map(|o| o.expect("compile_file without skip_if_digest returns Some"))
}

pub fn opts_manifest(manifest: cordis_package_wasm::WasmPluginManifest) -> cordis_package_wasm::CompileOptions {
  cordis_package_wasm::CompileOptions { manifest: Some(manifest), ..cordis_package_wasm::CompileOptions::default() }
}

pub fn opts_envelope(envelope: cordis_package_wasm::WasmSignedEnvelope) -> cordis_package_wasm::CompileOptions {
  cordis_package_wasm::CompileOptions { envelope: Some(envelope), ..cordis_package_wasm::CompileOptions::default() }
}

pub fn comp_opts_manifest(manifest: cordis_package_wasm::WasmPluginManifest, observer: Option<cordis_package_wasm::WasmPluginObserver>) -> cordis_package_wasm::ComponentOptions {
  cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest), observer }
}

pub fn sign_manifest_inline(kp: &cordis_integrity::MlDsa65Keypair, wasm_bytes: &[u8], manifest: &cordis_package_wasm::WasmPluginManifest) -> cordis_package_wasm::WasmSignedEnvelope {
  cordis_package_wasm::sign_wasm_artifact(kp.secret_key(), wasm_bytes, Some(manifest.name.clone()), Some(manifest)).unwrap()
}

pub fn default_loader() -> cordis_package_wasm::WasmPluginLoader {
  cordis_package_wasm::WasmPluginLoader::with_defaults().unwrap().with_trust_policy(cordis_package_wasm::WasmTrustPolicy::AllowUnsigned)
}

pub fn permissive_loader(limits: cordis_package_wasm::WasmResourceLimits) -> cordis_package_wasm::WasmPluginLoader {
  cordis_package_wasm::WasmPluginLoader::new(limits).unwrap().with_trust_policy(cordis_package_wasm::WasmTrustPolicy::AllowUnsigned)
}

pub fn with_inline_sig(kp: &cordis_integrity::MlDsa65Keypair, wasm: &[u8], manifest: cordis_package_wasm::WasmPluginManifest) -> cordis_package_wasm::WasmPluginManifest {
  let sig = sign_manifest_inline(kp, wasm, &manifest);
  manifest.with_signature(sig)
}

pub async fn mount_compiled(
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
pub async fn rpc_call<Req: Serialize, Res: for<'de> Deserialize<'de>>(
  svc: &cordis_package_wasm::WasmRpcService, caller: &cordis_package_wasm::WasmRpcCallerContext, method: &str, req: &Req,
) -> Result<Res, String> {
  let bytes = svc.call_with_context(caller, method, encode_postcard(req).unwrap()).await?;
  cordis_package_wasm::decode_postcard(&bytes).map_err(|e| e.to_string())
}

pub async fn mount_with_manifest(
  ctx: &cordis_core::Context, loader: &cordis_package_wasm::WasmPluginLoader, compiled: cordis_package_wasm::CompiledWasmPlugin, manifest: cordis_package_wasm::WasmPluginManifest,
  cfg: cordis_package_wasm::WasmPluginConfig, observer: Option<cordis_package_wasm::WasmPluginObserver>,
) -> (cordis_core::Fiber, cordis_core::FiberSnapshot) {
  let comp = loader.into_component(compiled, comp_opts_manifest(manifest, observer)).unwrap();
  let fiber = ctx.use_component_with(comp, std::sync::Arc::new(cfg), cordis_core::FiberOptions::default()).unwrap();
  let snap = fiber.settle().await;
  (fiber, snap)
}

#[allow(dead_code)]
pub fn trusted_loader(kp: &cordis_integrity::MlDsa65Keypair) -> cordis_package_wasm::WasmPluginLoader {
  cordis_package_wasm::WasmPluginLoader::with_defaults().unwrap().with_trusted_key(kp.public_key().clone())
}

#[allow(dead_code)]
pub fn standard_loader() -> cordis_package_wasm::WasmPluginLoader {
  cordis_package_wasm::WasmPluginLoader::with_profile(cordis_package_wasm::WasmResourceProfile::Standard).unwrap().with_trust_policy(cordis_package_wasm::WasmTrustPolicy::AllowUnsigned)
}

#[allow(dead_code)]
pub fn sign_bytes(kp: &cordis_integrity::MlDsa65Keypair, wasm: &[u8], name: Option<&str>) -> cordis_package_wasm::WasmSignedEnvelope {
  cordis_package_wasm::sign_wasm_artifact(kp.secret_key(), wasm, name.map(str::to_owned), None).unwrap()
}

#[allow(dead_code)]
pub fn write_sidecar_sig(wasm_path: &Path, env: &cordis_package_wasm::WasmSignedEnvelope) {
  std::fs::write(cordis_package_wasm::wasm_signature_sidecar_path(wasm_path), cordis_package_wasm::encode_wasm_envelope(env).unwrap()).unwrap();
}

#[allow(dead_code)]
pub async fn mount_active(
  ctx: &cordis_core::Context, loader: &cordis_package_wasm::WasmPluginLoader, name: &str, wasm: Vec<u8>, inject: cordis_core::Inject, manifest: Option<cordis_package_wasm::WasmPluginManifest>,
  observer: Option<cordis_package_wasm::WasmPluginObserver>,
) -> (cordis_core::Fiber, cordis_package_wasm::WasmPluginHandle, cordis_package_wasm::WasmPluginObserver) {
  let c_opts = manifest.clone().map(opts_manifest).unwrap_or_default();
  let compiled = compile_bytes(loader, name, wasm, c_opts).await.unwrap();
  mount_compiled(ctx, loader, compiled, inject, manifest, cordis_package_wasm::WasmPluginConfig::empty(), observer).await
}

#[allow(dead_code)]
pub async fn mount_settle(
  ctx: &cordis_core::Context, loader: &cordis_package_wasm::WasmPluginLoader, name: &str, wasm: Vec<u8>, inject: cordis_core::Inject, manifest: Option<cordis_package_wasm::WasmPluginManifest>,
  cfg: cordis_package_wasm::WasmPluginConfig,
) -> (cordis_core::Fiber, cordis_core::FiberSnapshot) {
  let c_opts = manifest.clone().map(opts_manifest).unwrap_or_default();
  let compiled = compile_bytes(loader, name, wasm, c_opts).await.unwrap();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject, manifest, observer: None }).unwrap();
  let fiber = ctx.use_component_with(comp, std::sync::Arc::new(cfg), cordis_core::FiberOptions::default()).unwrap();
  let snap = fiber.settle().await;
  (fiber, snap)
}

#[allow(dead_code)]
pub async fn mount_loaded(
  ctx: &cordis_core::Context, loader: &cordis_package_wasm::WasmPluginLoader, name: &str, wasm: Vec<u8>,
) -> Result<(cordis_core::Fiber, cordis_package_wasm::WasmPluginHandle), cordis_package_wasm::WasmHostError> {
  let obs = cordis_package_wasm::WasmPluginObserver::new();
  let comp = loader.load_bytes(name, wasm, cordis_package_wasm::ComponentOptions::new().with_observer(obs.clone())).await?;
  let fiber = ctx.use_component(comp).map_err(|e| cordis_package_wasm::WasmHostError::GuestError(e.to_string()))?;
  fiber.await_active().await.map_err(|e| cordis_package_wasm::WasmHostError::GuestError(e.to_string()))?;
  let handle = obs.latest_handle().expect("WasmPluginHandle registered");
  Ok((fiber, handle))
}

#[allow(dead_code)]
pub fn rpc_dec<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, String> {
  cordis_package_wasm::decode_postcard(bytes).map_err(|e| e.to_string())
}

#[allow(dead_code)]
pub fn rpc_ok<T: Serialize>(val: &T) -> Result<Vec<u8>, String> {
  encode_postcard(val).map_err(|e| e.to_string())
}

pub trait IntoCfgVal {
  fn into_cfg(self) -> cordis_spec::ConfigValue;
}

impl IntoCfgVal for cordis_spec::ConfigValue {
  fn into_cfg(self) -> cordis_spec::ConfigValue {
    self
  }
}
impl IntoCfgVal for bool {
  fn into_cfg(self) -> cordis_spec::ConfigValue {
    cordis_spec::ConfigValue::Bool(self)
  }
}
impl IntoCfgVal for i64 {
  fn into_cfg(self) -> cordis_spec::ConfigValue {
    cordis_spec::ConfigValue::Int(self)
  }
}
impl IntoCfgVal for f64 {
  fn into_cfg(self) -> cordis_spec::ConfigValue {
    cordis_spec::ConfigValue::Float(self)
  }
}
impl IntoCfgVal for &str {
  fn into_cfg(self) -> cordis_spec::ConfigValue {
    cordis_spec::ConfigValue::String(self.to_owned())
  }
}
impl IntoCfgVal for String {
  fn into_cfg(self) -> cordis_spec::ConfigValue {
    cordis_spec::ConfigValue::String(self)
  }
}

macro_rules! cfg_val {
  (null) => { cordis_spec::ConfigValue::Null };
  ([ $($elem:tt),* $(,)? ]) => { cordis_spec::ConfigValue::Array(vec![ $(crate::common::cfg_val!($elem)),* ]) };
  ({ $($k:expr => $v:tt),* $(,)? }) => {
    cordis_spec::ConfigValue::object(vec![ $(($k.into(), crate::common::cfg_val!($v))),* ])
  };
  ($e:expr) => { crate::common::IntoCfgVal::into_cfg($e) };
}
pub(crate) use cfg_val;

// ---------------------------------------------------------------------------
// Parameterized WASI HTTP 0.2.0 component WAT builder
// ---------------------------------------------------------------------------

#[cfg(feature = "wasi-http")]
#[allow(dead_code)]
pub fn outbound_loader(limits: cordis_package_wasm::WasmResourceLimits, allowed_hosts: impl IntoIterator<Item = impl AsRef<str>>) -> cordis_package_wasm::WasmPluginLoader {
  permissive_loader(limits).with_allowed_outbound_hosts(allowed_hosts).expect("allow host").with_allow_loopback_http(true)
}

#[cfg(feature = "wasi-http")]
#[allow(dead_code)]
pub fn wasi_get_request(authority: &str, path: &str) -> cordis_package_wasm::WasiHttpIncomingRequestData {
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
pub const WASI_HTTP_TYPES_IMPORT_DECL: &str = r#"
  (import "wasi:io/error@0.2.0" (instance $io-error
    (export "error" (type $e (sub resource)))
  ))
  (alias export $io-error "error" (type $error))

  (import "wasi:io/poll@0.2.0" (instance $io-poll
    (export "pollable" (type $p (sub resource)))
    (export "[method]pollable.ready" (func (param "self" (borrow $p)) (result bool)))
    (export "[method]pollable.block" (func (param "self" (borrow $p))))
    (export "poll" (func (param "in" (list (borrow $p))) (result (list u32))))
  ))
  (alias export $io-poll "pollable" (type $pollable))

  (import "wasi:io/streams@0.2.0" (instance $io-streams
    (alias outer 1 $error (type $e-outer))
    (export "error" (type $e (eq $e-outer)))
    (alias outer 1 $pollable (type $p-outer))
    (export "pollable" (type $p (eq $p-outer)))
    (type $se-def (variant (case "last-operation-failed" (own $e)) (case "closed")))
    (export "stream-error" (type $se (eq $se-def)))
    (export "input-stream" (type $is (sub resource)))
    (export "output-stream" (type $os (sub resource)))
    (export "[method]input-stream.blocking-read" (func (param "self" (borrow $is)) (param "len" u64) (result (result (list u8) (error $se)))))
    (export "[method]input-stream.subscribe" (func (param "self" (borrow $is)) (result (own $p))))
    (export "[method]output-stream.check-write" (func (param "self" (borrow $os)) (result (result u64 (error $se)))))
    (export "[method]output-stream.write" (func (param "self" (borrow $os)) (param "contents" (list u8)) (result (result (error $se)))))
    (export "[method]output-stream.blocking-write-and-flush" (func (param "self" (borrow $os)) (param "contents" (list u8)) (result (result (error $se)))))
    (export "[method]output-stream.subscribe" (func (param "self" (borrow $os)) (result (own $p))))
  ))
  (alias export $io-streams "input-stream" (type $input-stream))
  (alias export $io-streams "output-stream" (type $output-stream))

  (import "wasi:http/types@0.2.0" (instance $http-types
    (alias outer 1 $error (type $err-outer))
    (export "io-error" (type $io-err (eq $err-outer)))
    (alias outer 1 $input-stream (type $is-outer))
    (export "input-stream" (type $is (eq $is-outer)))
    (alias outer 1 $output-stream (type $os-outer))
    (export "output-stream" (type $os (eq $os-outer)))
    (alias outer 1 $pollable (type $p-outer))
    (export "pollable" (type $p (eq $p-outer)))
    (type $method-def (variant
      (case "get") (case "head") (case "post") (case "put") (case "delete")
      (case "connect") (case "options") (case "trace") (case "patch") (case "other" string)
    ))
    (export "method" (type $method (eq $method-def)))
    (type $scheme-def (variant (case "HTTP") (case "HTTPS") (case "other" string)))
    (export "scheme" (type $scheme (eq $scheme-def)))
    (type $dns-def (record (field "rcode" (option string)) (field "info-code" (option u16))))
    (export "DNS-error-payload" (type $dns (eq $dns-def)))
    (type $tls-def (record (field "alert-id" (option u8)) (field "alert-message" (option string))))
    (export "TLS-alert-received-payload" (type $tls (eq $tls-def)))
    (type $fsp-def (record (field "field-name" (option string)) (field "field-size" (option u32))))
    (export "field-size-payload" (type $fsp (eq $fsp-def)))
    (type $ec-def (variant
      (case "DNS-timeout")
      (case "DNS-error" $dns)
      (case "destination-not-found")
      (case "destination-unavailable")
      (case "destination-IP-prohibited")
      (case "destination-IP-unroutable")
      (case "connection-refused")
      (case "connection-terminated")
      (case "connection-timeout")
      (case "connection-read-timeout")
      (case "connection-write-timeout")
      (case "connection-limit-reached")
      (case "TLS-protocol-error")
      (case "TLS-certificate-error")
      (case "TLS-alert-received" $tls)
      (case "HTTP-request-denied")
      (case "HTTP-request-length-required")
      (case "HTTP-request-body-size" (option u64))
      (case "HTTP-request-method-invalid")
      (case "HTTP-request-URI-invalid")
      (case "HTTP-request-URI-too-long")
      (case "HTTP-request-header-section-size" (option u32))
      (case "HTTP-request-header-size" (option $fsp))
      (case "HTTP-request-trailer-section-size" (option u32))
      (case "HTTP-request-trailer-size" $fsp)
      (case "HTTP-response-incomplete")
      (case "HTTP-response-header-section-size" (option u32))
      (case "HTTP-response-header-size" $fsp)
      (case "HTTP-response-body-size" (option u64))
      (case "HTTP-response-trailer-section-size" (option u32))
      (case "HTTP-response-trailer-size" $fsp)
      (case "HTTP-response-transfer-coding" (option string))
      (case "HTTP-response-content-coding" (option string))
      (case "HTTP-response-timeout")
      (case "HTTP-upgrade-failed")
      (case "HTTP-protocol-error")
      (case "loop-detected")
      (case "configuration-error")
      (case "internal-error" (option string))
    ))
    (export "error-code" (type $ec (eq $ec-def)))
    (type $he-def (variant (case "invalid-syntax") (case "forbidden") (case "immutable")))
    (export "header-error" (type $he (eq $he-def)))
    (export "fields" (type $fields (sub resource)))
    (export "incoming-request" (type $inc-req (sub resource)))
    (export "outgoing-request" (type $out-req (sub resource)))
    (export "request-options" (type $req-opts (sub resource)))
    (export "response-outparam" (type $resp-out (sub resource)))
    (export "incoming-response" (type $inc-resp (sub resource)))
    (export "incoming-body" (type $inc-body (sub resource)))
    (export "outgoing-response" (type $out-resp (sub resource)))
    (export "outgoing-body" (type $out-body (sub resource)))
    (export "future-incoming-response" (type $fut-resp (sub resource)))

    (export "[constructor]fields" (func (result (own $fields))))
    (export "[method]fields.has" (func (param "self" (borrow $fields)) (param "name" string) (result bool)))
    (export "[method]fields.append" (func (param "self" (borrow $fields)) (param "name" string) (param "value" (list u8)) (result (result (error $he)))))
    (export "[method]fields.clone" (func (param "self" (borrow $fields)) (result (own $fields))))
    (export "[constructor]outgoing-response" (func (param "headers" (own $fields)) (result (own $out-resp))))
    (export "[method]outgoing-response.set-status-code" (func (param "self" (borrow $out-resp)) (param "status-code" u16) (result (result))))
    (export "[method]outgoing-response.headers" (func (param "self" (borrow $out-resp)) (result (own $fields))))
    (export "[method]outgoing-response.body" (func (param "self" (borrow $out-resp)) (result (result (own $out-body)))))
    (export "[method]outgoing-body.write" (func (param "self" (borrow $out-body)) (result (result (own $os)))))
    (export "[static]outgoing-body.finish" (func (param "this" (own $out-body)) (param "trailers" (option (own $fields))) (result (result (error $ec)))))
    (export "[static]response-outparam.set" (func (param "param" (own $resp-out)) (param "response" (result (own $out-resp) (error $ec)))))
    (export "[constructor]outgoing-request" (func (param "headers" (own $fields)) (result (own $out-req))))
    (export "[method]incoming-request.scheme" (func (param "self" (borrow $inc-req)) (result (option $scheme))))
    (export "[method]incoming-request.headers" (func (param "self" (borrow $inc-req)) (result (own $fields))))
    (export "[method]incoming-request.consume" (func (param "self" (borrow $inc-req)) (result (result (own $inc-body)))))
    (export "[constructor]request-options" (func (result (own $req-opts))))
    (export "[method]request-options.set-connect-timeout" (func (param "self" (borrow $req-opts)) (param "duration" (option u64)) (result (result))))
    (export "[method]request-options.set-first-byte-timeout" (func (param "self" (borrow $req-opts)) (param "duration" (option u64)) (result (result))))
    (export "[method]request-options.set-between-bytes-timeout" (func (param "self" (borrow $req-opts)) (param "duration" (option u64)) (result (result))))
    (export "[method]outgoing-request.set-method" (func (param "self" (borrow $out-req)) (param "method" $method) (result (result))))
    (export "[method]outgoing-request.body" (func (param "self" (borrow $out-req)) (result (result (own $out-body)))))
    (export "[method]outgoing-request.set-scheme" (func (param "self" (borrow $out-req)) (param "scheme" (option $scheme)) (result (result))))
    (export "[method]outgoing-request.set-authority" (func (param "self" (borrow $out-req)) (param "authority" (option string)) (result (result))))
    (export "[method]outgoing-request.set-path-with-query" (func (param "self" (borrow $out-req)) (param "path-with-query" (option string)) (result (result))))
    (export "[method]future-incoming-response.subscribe" (func (param "self" (borrow $fut-resp)) (result (own $p))))
    (export "[method]future-incoming-response.get" (func (param "self" (borrow $fut-resp)) (result (option (result (result (own $inc-resp) (error $ec)))))))
    (export "[method]incoming-response.status" (func (param "self" (borrow $inc-resp)) (result u16)))
    (export "[method]incoming-response.consume" (func (param "self" (borrow $inc-resp)) (result (result (own $inc-body)))))
    (export "[method]incoming-body.stream" (func (param "self" (borrow $inc-body)) (result (result (own $is)))))
    (export "http-error-code" (func (param "err" (borrow $io-err)) (result (option $ec))))
  ))
"#;

#[cfg(feature = "wasi-http")]
const WASI_HTTP_OUTGOING_HANDLER_IMPORT_DECL: &str = r#"
  (alias export $http-types "outgoing-request" (type $out-req-ty))
  (alias export $http-types "request-options" (type $req-opts-ty))
  (alias export $http-types "future-incoming-response" (type $fut-resp-ty))
  (alias export $http-types "error-code" (type $err-code-ty))

  (import "wasi:http/outgoing-handler@0.2.0" (instance $outgoing-handler
    (alias outer 1 $out-req-ty (type $or-o))
    (export "outgoing-request" (type $or (eq $or-o)))
    (alias outer 1 $req-opts-ty (type $ro-o))
    (export "request-options" (type $ro (eq $ro-o)))
    (alias outer 1 $fut-resp-ty (type $fr-o))
    (export "future-incoming-response" (type $fr (eq $fr-o)))
    (alias outer 1 $err-code-ty (type $ec-o))
    (export "error-code" (type $ec (eq $ec-o)))
    (export "handle" (func (param "request" (own $or)) (param "options" (option (own $ro))) (result (result (own $fr) (error $ec)))))
  ))
"#;

#[cfg(feature = "wasi-http")]
const WASI_HTTP_INCOMING_EXPORT_WAT: &str = r#"
  (alias export $http-types "incoming-request" (type $inc-req))
  (alias export $http-types "response-outparam" (type $resp-out))
  (func $lifted-handle (param "request" (own $inc-req)) (param "response-out" (own $resp-out))
    (canon lift (core func $impl_inst "handle"))
  )
  (instance $ih
    (export "incoming-request" (type $inc-req))
    (export "response-outparam" (type $resp-out))
    (export "handle" (func $lifted-handle))
  )
  (export "wasi:http/incoming-handler@0.2.0" (instance $ih))
"#;

#[cfg(feature = "wasi-http")]
pub struct WasiHttpWatSpec<'a> {
  pub pages: usize,
  pub bump_start: usize,
  pub outgoing_handler: bool,
  pub mono_clock: bool,
  pub cordis_guest: bool,
  pub data: &'a str,
  pub imports: &'a [&'a str],
  pub extra_imports: &'a str,
  pub extra_aliases: &'a str,
  pub extra_lowers: &'a str,
  pub extra_core_imports: &'a str,
  pub extra_env_exports: &'a str,
  pub defs: &'a str,
  pub body: &'a str,
}

#[cfg(feature = "wasi-http")]
impl Default for WasiHttpWatSpec<'_> {
  fn default() -> Self {
    Self {
      pages: 1,
      bump_start: 4096,
      outgoing_handler: false,
      mono_clock: false,
      cordis_guest: false,
      data: "",
      imports: &[],
      extra_imports: "",
      extra_aliases: "",
      extra_lowers: "",
      extra_core_imports: "",
      extra_env_exports: "",
      defs: "",
      body: "",
    }
  }
}

#[cfg(feature = "wasi-http")]
fn wasi_http_binding_spec(name: &str) -> (&'static str, &'static str, &'static str) {
  // Returns (alias_wat, lower_wat, core_sig) for a named WASI HTTP/IO/clock core import.
  match name {
    "fields-new" => (r#"(alias export $http-types "[constructor]fields" (func $fields-new))"#, "(canon lower (func $fields-new))", "(result i32)"),
    "fields-drop" => (r#"(alias export $http-types "fields" (type $fields-ty))"#, "(canon resource.drop $fields-ty)", "(param i32)"),
    "fields-has" => (r#"(alias export $http-types "[method]fields.has" (func $fields-has))"#, "(canon lower (func $fields-has) (memory $memory))", "(param i32 i32 i32) (result i32)"),
    "fields-clone" => (r#"(alias export $http-types "[method]fields.clone" (func $fields-clone))"#, "(canon lower (func $fields-clone))", "(param i32) (result i32)"),
    "fields-append" => (r#"(alias export $http-types "[method]fields.append" (func $fields-append))"#, "(canon lower (func $fields-append) (memory $memory))", "(param i32 i32 i32 i32 i32 i32)"),
    "resp-new" => (r#"(alias export $http-types "[constructor]outgoing-response" (func $resp-new))"#, "(canon lower (func $resp-new))", "(param i32) (result i32)"),
    "resp-set-status" => (r#"(alias export $http-types "[method]outgoing-response.set-status-code" (func $resp-set-status))"#, "(canon lower (func $resp-set-status))", "(param i32 i32) (result i32)"),
    "resp-headers" => (r#"(alias export $http-types "[method]outgoing-response.headers" (func $resp-headers))"#, "(canon lower (func $resp-headers))", "(param i32) (result i32)"),
    "resp-body" => (r#"(alias export $http-types "[method]outgoing-response.body" (func $resp-body))"#, "(canon lower (func $resp-body) (memory $memory))", "(param i32 i32)"),
    "body-write" => (r#"(alias export $http-types "[method]outgoing-body.write" (func $body-write))"#, "(canon lower (func $body-write) (memory $memory))", "(param i32 i32)"),
    "body-finish" => {
      (r#"(alias export $http-types "[static]outgoing-body.finish" (func $body-finish))"#, "(canon lower (func $body-finish) (memory $memory) (realloc $realloc))", "(param i32 i32 i32 i32)")
    }
    "body-drop" => (r#"(alias export $http-types "outgoing-body" (type $ob-ty))"#, "(canon resource.drop $ob-ty)", "(param i32)"),
    "outparam-set" => {
      (r#"(alias export $http-types "[static]response-outparam.set" (func $outparam-set))"#, "(canon lower (func $outparam-set) (memory $memory))", "(param i32 i32 i32 i32 i64 i32 i32 i32 i32)")
    }
    "stream-write" => (
      r#"(alias export $io-streams "[method]output-stream.blocking-write-and-flush" (func $stream-write))"#, "(canon lower (func $stream-write) (memory $memory) (realloc $realloc))",
      "(param i32 i32 i32 i32)",
    ),
    "stream-drop" => ("", "(canon resource.drop $output-stream)", "(param i32)"),
    "req-scheme" => (r#"(alias export $http-types "[method]incoming-request.scheme" (func $req-scheme))"#, "(canon lower (func $req-scheme) (memory $memory) (realloc $realloc))", "(param i32 i32)"),
    "req-headers" => (r#"(alias export $http-types "[method]incoming-request.headers" (func $req-headers))"#, "(canon lower (func $req-headers))", "(param i32) (result i32)"),
    "req-consume" => (r#"(alias export $http-types "[method]incoming-request.consume" (func $req-consume))"#, "(canon lower (func $req-consume) (memory $memory))", "(param i32 i32)"),
    "opt-new" => (r#"(alias export $http-types "[constructor]request-options" (func $opt-new))"#, "(canon lower (func $opt-new))", "(result i32)"),
    "opt-set-connect" => {
      (r#"(alias export $http-types "[method]request-options.set-connect-timeout" (func $opt-set-connect))"#, "(canon lower (func $opt-set-connect))", "(param i32 i32 i64) (result i32)")
    }
    "opt-set-first-byte" => {
      (r#"(alias export $http-types "[method]request-options.set-first-byte-timeout" (func $opt-set-first-byte))"#, "(canon lower (func $opt-set-first-byte))", "(param i32 i32 i64) (result i32)")
    }
    "opt-set-between-bytes" => (
      r#"(alias export $http-types "[method]request-options.set-between-bytes-timeout" (func $opt-set-between-bytes))"#, "(canon lower (func $opt-set-between-bytes))",
      "(param i32 i32 i64) (result i32)",
    ),
    "stream-check-write" => (
      r#"(alias export $io-streams "[method]output-stream.check-write" (func $stream-check-write))"#, "(canon lower (func $stream-check-write) (memory $memory) (realloc $realloc))", "(param i32 i32)",
    ),
    "stream-write-nb" => {
      (r#"(alias export $io-streams "[method]output-stream.write" (func $stream-write-nb))"#, "(canon lower (func $stream-write-nb) (memory $memory) (realloc $realloc))", "(param i32 i32 i32 i32)")
    }
    "out-req-new" => (r#"(alias export $http-types "[constructor]outgoing-request" (func $out-req-new))"#, "(canon lower (func $out-req-new))", "(param i32) (result i32)"),
    "out-req-set-method" => (
      r#"(alias export $http-types "[method]outgoing-request.set-method" (func $out-req-set-method))"#, "(canon lower (func $out-req-set-method) (memory $memory))",
      "(param i32 i32 i32 i32) (result i32)",
    ),
    "out-req-body" => (r#"(alias export $http-types "[method]outgoing-request.body" (func $out-req-body))"#, "(canon lower (func $out-req-body) (memory $memory))", "(param i32 i32)"),
    "out-req-set-scheme" => (
      r#"(alias export $http-types "[method]outgoing-request.set-scheme" (func $out-req-set-scheme))"#, "(canon lower (func $out-req-set-scheme) (memory $memory))",
      "(param i32 i32 i32 i32 i32) (result i32)",
    ),
    "out-req-set-authority" => (
      r#"(alias export $http-types "[method]outgoing-request.set-authority" (func $out-req-set-authority))"#, "(canon lower (func $out-req-set-authority) (memory $memory))",
      "(param i32 i32 i32 i32) (result i32)",
    ),
    "out-req-set-path" => (
      r#"(alias export $http-types "[method]outgoing-request.set-path-with-query" (func $out-req-set-path))"#, "(canon lower (func $out-req-set-path) (memory $memory))",
      "(param i32 i32 i32 i32) (result i32)",
    ),
    "oh-handle" => (r#"(alias export $outgoing-handler "handle" (func $oh-handle))"#, "(canon lower (func $oh-handle) (memory $memory) (realloc $realloc))", "(param i32 i32 i32 i32)"),
    "fut-sub" => (r#"(alias export $http-types "[method]future-incoming-response.subscribe" (func $fut-sub))"#, "(canon lower (func $fut-sub))", "(param i32) (result i32)"),
    "fut-drop" => ("", "(canon resource.drop $fut-resp-ty)", "(param i32)"),
    "fut-get" => (r#"(alias export $http-types "[method]future-incoming-response.get" (func $fut-get))"#, "(canon lower (func $fut-get) (memory $memory) (realloc $realloc))", "(param i32 i32)"),
    "poll-ready" => (r#"(alias export $io-poll "[method]pollable.ready" (func $poll-ready))"#, "(canon lower (func $poll-ready))", "(param i32) (result i32)"),
    "poll-block" => (r#"(alias export $io-poll "[method]pollable.block" (func $poll-block))"#, "(canon lower (func $poll-block))", "(param i32)"),
    "poll-drop" => ("", "(canon resource.drop $pollable)", "(param i32)"),
    "poll-list" => (r#"(alias export $io-poll "poll" (func $poll-list))"#, "(canon lower (func $poll-list) (memory $memory) (realloc $realloc))", "(param i32 i32 i32)"),
    "clock-sub" => (r#"(alias export $mono-clock "subscribe-duration" (func $clock-sub))"#, "(canon lower (func $clock-sub))", "(param i64) (result i32)"),
    "in-resp-status" => (r#"(alias export $http-types "[method]incoming-response.status" (func $in-resp-status))"#, "(canon lower (func $in-resp-status))", "(param i32) (result i32)"),
    "in-resp-consume" => (r#"(alias export $http-types "[method]incoming-response.consume" (func $in-resp-consume))"#, "(canon lower (func $in-resp-consume) (memory $memory))", "(param i32 i32)"),
    "in-body-stream" => (r#"(alias export $http-types "[method]incoming-body.stream" (func $in-body-stream))"#, "(canon lower (func $in-body-stream) (memory $memory))", "(param i32 i32)"),
    "in-stream-read" => {
      (r#"(alias export $io-streams "[method]input-stream.blocking-read" (func $in-stream-read))"#, "(canon lower (func $in-stream-read) (memory $memory) (realloc $realloc))", "(param i32 i64 i32)")
    }
    "in-stream-sub" => (r#"(alias export $io-streams "[method]input-stream.subscribe" (func $in-stream-sub))"#, "(canon lower (func $in-stream-sub))", "(param i32) (result i32)"),
    "in-stream-drop" => ("", "(canon resource.drop $input-stream)", "(param i32)"),
    "out-stream-sub" => (r#"(alias export $io-streams "[method]output-stream.subscribe" (func $out-stream-sub))"#, "(canon lower (func $out-stream-sub))", "(param i32) (result i32)"),
    "http-error-code" => (r#"(alias export $http-types "http-error-code" (func $http-error-code))"#, "(canon lower (func $http-error-code) (memory $memory) (realloc $realloc))", "(param i32 i32)"),
    "io-err-drop" => ("", "(canon resource.drop $error)", "(param i32)"),
    other => panic!("unknown wasi-http binding: {other}"),
  }
}

#[cfg(feature = "wasi-http")]
pub fn compile_wasi_http_component(label: &str, s: WasiHttpWatSpec<'_>) -> Vec<u8> {
  let mono_import = if s.mono_clock {
    r#"
  (import "wasi:clocks/monotonic-clock@0.2.0" (instance $mono-clock
    (alias outer 1 $pollable (type $p-o))
    (export "pollable" (type $p (eq $p-o)))
    (export "subscribe-duration" (func (param "when" u64) (result (own $p))))
  ))"#
  } else {
    ""
  };
  let oh_import = if s.outgoing_handler { WASI_HTTP_OUTGOING_HANDLER_IMPORT_DECL } else { "" };
  let mem_block = if s.pages > 0 { mem_mod_wat(s.pages, s.bump_start, s.data) } else { String::new() };

  let mut aliases = String::new();
  let mut lowers = String::new();
  let mut core_imports = String::new();
  let mut env_exports = String::new();

  if s.pages > 0 {
    core_imports.push_str(&format!("\n    (import \"env\" \"memory\" (memory {}))", s.pages));
    env_exports.push_str("\n      (export \"memory\" (memory $memory))");
  }
  for &name in s.imports {
    let (alias, lower, sig) = wasi_http_binding_spec(name);
    if !alias.is_empty() {
      aliases.push_str(&format!("\n  {alias}"));
    }
    lowers.push_str(&format!("\n  (core func $c-{name} {lower})"));
    core_imports.push_str(&format!("\n    (import \"env\" \"{name}\" (func ${name} {sig}))"));
    env_exports.push_str(&format!("\n      (export \"{name}\" (func $c-{name}))"));
  }
  aliases.push_str(s.extra_aliases);
  lowers.push_str(s.extra_lowers);
  core_imports.push_str(s.extra_core_imports);
  env_exports.push_str(s.extra_env_exports);

  let impl_body = if s.cordis_guest {
    format!("{defs}\n{body}", defs = s.defs, body = s.body)
  } else {
    format!("{defs}\n    (func (export \"handle\") (param $req i32) (param $out i32)\n{body}\n    )", defs = s.defs, body = s.body)
  };
  let instantiate = if env_exports.is_empty() {
    "(core instance $impl_inst (instantiate $impl))".to_owned()
  } else {
    format!("(core instance $impl_inst (instantiate $impl (with \"env\" (instance {env_exports}\n  ))))")
  };
  let export_wat = if s.cordis_guest { GUEST_LIFTS_AND_EXPORT_WAT } else { WASI_HTTP_INCOMING_EXPORT_WAT };

  let wat = format!(
    r#"(component
  {WASI_HTTP_TYPES_IMPORT_DECL}
  {mono_import}
  {oh_import}
  {extra_imports}
  {mem_block}
  {aliases}
  {lowers}
  (core module $impl
    {core_imports}
    {impl_body}
  )
  {instantiate}
  {export_wat}
)"#,
    extra_imports = s.extra_imports,
  );
  wat::parse_str(&wat).unwrap_or_else(|e| panic!("{label} WAT failed: {e}\n{wat}"))
}

// ---------------------------------------------------------------------------
// Parameterized WASI cloud (keyvalue / logging) component WAT builder
// ---------------------------------------------------------------------------

#[cfg(feature = "wasi-cloud")]
#[allow(dead_code)]
pub const WASI_LOGGING_IMPORT_DECL: &str = r#"
  (import "wasi:logging/logging@0.1.0-draft" (instance $log
    (type $lvl (enum "trace" "debug" "info" "warn" "error" "critical"))
    (export "level" (type $lvl-t (eq $lvl)))
    (export "log" (func (param "level" $lvl-t) (param "context" string) (param "message" string)))
  ))"#;

#[cfg(feature = "wasi-cloud")]
#[allow(dead_code)]
#[derive(Default)]
pub struct WasiKvWatSpec<'a> {
  pub data: &'a str,
  pub with_atomics: bool,
  pub with_get: bool,
  pub with_drop_bucket: bool,
  pub with_logging: bool,
  pub impl_body: &'a str,
}

#[cfg(feature = "wasi-cloud")]
#[allow(dead_code)]
pub fn compile_wasi_kv_component(label: &str, spec: WasiKvWatSpec<'_>) -> Vec<u8> {
  let mem = mem_mod_wat(2, 16384, spec.data);
  let get_export =
    if spec.with_get { "\n    (export \"[method]bucket.get\" (func (param \"self\" (borrow $bucket)) (param \"key\" string) (result (result (option (list u8)) (error $err)))))" } else { "" };
  let atomics_decl = if spec.with_atomics {
    r#"
  (alias export $kv-store "error" (type $store-err))
  (alias export $kv-store "bucket" (type $bucket-t))
  (import "wasi:keyvalue/atomics@0.2.0-draft2" (instance $atomics
    (export "error" (type $a-err (eq $store-err)))
    (export "bucket" (type $a-bucket (eq $bucket-t)))
    (export "cas" (type $cas (sub resource)))
    (type $cas-err-def (variant (case "store-error" $a-err) (case "cas-failed" (own $cas))))
    (export "cas-error" (type $cas-err (eq $cas-err-def)))
    (export "[static]cas.new" (func (param "bucket" (borrow $a-bucket)) (param "key" string) (result (result (own $cas) (error $a-err)))))
    (export "[method]cas.current" (func (param "self" (borrow $cas)) (result (result (option (list u8)) (error $a-err)))))
    (export "swap" (func (param "cas" (own $cas)) (param "value" (list u8)) (result (result (error $cas-err)))))
  ))
  (alias export $atomics "[static]cas.new" (func $cas-new))
  (alias export $atomics "[method]cas.current" (func $cas-current))
  (alias export $atomics "swap" (func $cas-swap))"#
  } else {
    ""
  };
  let logging_decl = if spec.with_logging { WASI_LOGGING_IMPORT_DECL } else { "" };
  let (mut aliases, mut lowers, mut core_imports, mut env_exports) = (String::new(), String::new(), String::new(), String::new());
  if spec.with_get {
    aliases.push_str("\n  (alias export $kv-store \"[method]bucket.get\" (func $f-get))");
    lowers.push_str("\n  (core func $c-get (canon lower (func $f-get) (memory $memory) (realloc $realloc)))");
    core_imports.push_str("\n    (import \"env\" \"get\" (func $get (param i32 i32 i32 i32)))");
    env_exports.push_str("\n    (export \"get\" (func $c-get))");
  }
  if spec.with_drop_bucket {
    aliases.push_str("\n  (alias export $kv-store \"bucket\" (type $bucket-drop))");
    lowers.push_str("\n  (core func $c-drop (canon resource.drop $bucket-drop))");
    core_imports.push_str("\n    (import \"env\" \"drop-bucket\" (func $drop-bucket (param i32)))");
    env_exports.push_str("\n    (export \"drop-bucket\" (func $c-drop))");
  }
  if spec.with_atomics {
    lowers.push_str(
      "\n  (core func $c-cas-new (canon lower (func $cas-new) (memory $memory) (realloc $realloc)))\n  (core func $c-cas-current (canon lower (func $cas-current) (memory $memory) (realloc $realloc)))\n  (core func $c-cas-swap (canon lower (func $cas-swap) (memory $memory) (realloc $realloc)))",
    );
    core_imports.push_str(
      "\n    (import \"env\" \"cas-new\" (func $cas-new (param i32 i32 i32 i32)))\n    (import \"env\" \"cas-current\" (func $cas-current (param i32 i32)))\n    (import \"env\" \"cas-swap\" (func $cas-swap (param i32 i32 i32 i32)))",
    );
    env_exports.push_str("\n    (export \"cas-new\" (func $c-cas-new))\n    (export \"cas-current\" (func $c-cas-current))\n    (export \"cas-swap\" (func $c-cas-swap))");
  }
  if spec.with_logging {
    aliases.push_str("\n  (alias export $log \"log\" (func $wasi-log))");
    lowers.push_str("\n  (core func $c-log (canon lower (func $wasi-log) (memory $memory)))");
    core_imports.push_str("\n    (import \"env\" \"wasi-log\" (func $wasi-log (param i32 i32 i32 i32 i32)))");
    env_exports.push_str("\n    (export \"wasi-log\" (func $c-log))");
  }
  let impl_body = spec.impl_body;
  let wat = format!(
    r#"(component
  (import "wasi:keyvalue/store@0.2.0-draft2" (instance $kv-store
    (type $err-def (variant (case "no-such-store") (case "access-denied") (case "other" string)))
    (export "error" (type $err (eq $err-def)))
    (export "bucket" (type $bucket (sub resource)))
    (export "open" (func (param "identifier" string) (result (result (own $bucket) (error $err)))))
    (export "[method]bucket.set" (func (param "self" (borrow $bucket)) (param "key" string) (param "value" (list u8)) (result (result (error $err))))){get_export}
  )){atomics_decl}{logging_decl}
  (alias export $kv-store "open" (func $f-open))
  (alias export $kv-store "[method]bucket.set" (func $f-set)){aliases}
  {mem}
  (core func $c-open (canon lower (func $f-open) (memory $memory) (realloc $realloc)))
  (core func $c-set (canon lower (func $f-set) (memory $memory) (realloc $realloc))){lowers}
  (core module $impl
    (import "env" "memory" (memory 2))
    (import "env" "open" (func $open (param i32 i32 i32)))
    (import "env" "set" (func $set (param i32 i32 i32 i32 i32 i32))){core_imports}
    {impl_body}
  )
  (core instance $impl_inst (instantiate $impl (with "env" (instance
    (export "memory" (memory $memory))
    (export "open" (func $c-open))
    (export "set" (func $c-set)){env_exports}
  ))))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)"#
  );
  wat::parse_str(&wat).unwrap_or_else(|e| panic!("parse {label} WAT: {e}\n{wat}"))
}
