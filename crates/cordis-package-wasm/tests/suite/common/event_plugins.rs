use super::{GUEST_LIFTS_AND_EXPORT_WAT, escape_wat_bytes};

/// Builds a `cordis:plugin@1.0.0` component that:
/// - In `apply`: subscribes to `topic` via `host.subscribe`.
/// - In `on-event(topic, payload)`:
///   - If `topic` starts with `'!'`: emits `topic` with `payload` via `host.emit`.
///   - Otherwise: forwards `(topic, payload)` to `host.call(recorder_service, topic, payload)`.
/// - In `on-call`: returns `Ok([])`.
pub fn build_event_pubsub_plugin_wasm(topic: &str, recorder_service: &str) -> Vec<u8> {
  let topic_hex = escape_wat_bytes(topic.as_bytes());
  let topic_len = topic.len();
  let svc_hex = escape_wat_bytes(recorder_service.as_bytes());
  let svc_len = recorder_service.len();

  let wat = format!(
    r#"
(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
    (export "emit" (func (param "topic" string) (param "payload" (list u8)) (result u32)))
    (export "subscribe" (func (param "topic" string) (result (result (error string)))))
  ))

  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32) (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $host "call" (func $host_call))
  (alias export $host "emit" (func $host_emit))
  (alias export $host "subscribe" (func $host_sub))
  (core func $core_host_call (canon lower (func $host_call) (memory $memory) (realloc $realloc)))
  (core func $core_host_emit (canon lower (func $host_emit) (memory $memory) (realloc $realloc)))
  (core func $core_host_sub (canon lower (func $host_sub) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "host_call" (func $host_call (param i32 i32 i32 i32 i32 i32 i32)))
    (import "env" "host_emit" (func $host_emit (param i32 i32 i32 i32) (result i32)))
    (import "env" "host_sub" (func $host_sub (param i32 i32 i32)))

    (data (i32.const 64) "{topic_hex}")
    (data (i32.const 128) "{svc_hex}")

    (func (export "apply") (param i32 i32) (result i32)
      (call $host_sub (i32.const 64) (i32.const {topic_len}) (i32.const 256))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (if (i32.gt_u (local.get $ev_len) (i32.const 0))
        (then
          (if (i32.eq (i32.load8_u (local.get $ev_ptr)) (i32.const 33))
            (then
              (drop (call $host_emit (i32.const 64) (i32.const {topic_len}) (local.get $payload_ptr) (local.get $payload_len)))
              (i32.store (i32.const 256) (i32.const 0))
              (return (i32.const 256))
            )
          )
        )
      )
      (call $host_call
        (i32.const 128) (i32.const {svc_len})
        (local.get $ev_ptr) (local.get $ev_len)
        (local.get $payload_ptr) (local.get $payload_len)
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "dispose"))
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "host_call" (func $core_host_call))
      (export "host_emit" (func $core_host_emit))
      (export "host_sub" (func $core_host_sub))
    ))
  ))

  {GUEST_LIFTS_AND_EXPORT_WAT}
)
"#
  );

  wat::parse_str(&wat).unwrap_or_else(|e| panic!("build_event_pubsub_plugin_wasm WAT failed: {e}\n{wat}"))
}

/// Builds a `cordis:plugin@1.0.0` component that emits `topic` with `payload` inside `apply`.
pub fn build_event_emit_plugin_wasm(topic: &str) -> Vec<u8> {
  build_event_emit_plugin_wasm_with_payload(topic, &[])
}

pub fn build_event_emit_plugin_wasm_with_payload(topic: &str, payload: &[u8]) -> Vec<u8> {
  let topic_hex = escape_wat_bytes(topic.as_bytes());
  let topic_len = topic.len();
  let payload_hex = escape_wat_bytes(payload);
  let payload_len = payload.len();
  let pages = ((payload_len + 4096) / 65536) + 4;
  let bump_start = (2048 + payload_len + 64).max(4096);

  let wat = format!(
    r#"
(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "emit" (func (param "topic" string) (param "payload" (list u8)) (result u32)))
  ))

  (core module $mem_mod
    (memory (export "memory") {pages})
    (global $bump (mut i32) (i32.const {bump_start}))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32) (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $host "emit" (func $host_emit))
  (core func $core_host_emit (canon lower (func $host_emit) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory {pages}))
    (import "env" "host_emit" (func $host_emit (param i32 i32 i32 i32) (result i32)))

    (data (i32.const 64) "{topic_hex}")
    (data (i32.const 2048) "{payload_hex}")

    (func (export "apply") (param i32 i32) (result i32)
      (drop (call $host_emit (i32.const 64) (i32.const {topic_len}) (i32.const 2048) (i32.const {payload_len})))
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "dispose"))
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "host_emit" (func $core_host_emit))
    ))
  ))

  {GUEST_LIFTS_AND_EXPORT_WAT}
)
"#
  );

  wat::parse_str(&wat).unwrap_or_else(|e| panic!("build_event_emit_plugin_wasm_with_payload WAT failed: {e}\n{wat}"))
}

/// Builds a `cordis:plugin@1.0.0` component that subscribes to distinct topics `"{prefix}:{i}"`
/// `count` times during `apply`, returning the host error string immediately if any call fails.
pub fn build_event_multi_subscribe_plugin_wasm(topic_prefix: &str, count: u32) -> Vec<u8> {
  let mut data_segs = String::new();
  let mut sub_calls = String::new();
  let mut offset = 512usize;
  for i in 0..count {
    let t = format!("{topic_prefix}:{i}");
    let hex = escape_wat_bytes(t.as_bytes());
    let len = t.len();
    data_segs.push_str(&format!("    (data (i32.const {offset}) \"{hex}\")\n"));
    sub_calls.push_str(&format!(
      "      (call $host_sub (i32.const {offset}) (i32.const {len}) (i32.const 256))\n      (if (i32.ne (i32.load8_u (i32.const 256)) (i32.const 0)) (then (return (i32.const 256))))\n"
    ));
    offset += len + 4;
  }
  let pages = ((offset + 4096) / 65536) + 2;
  let bump = (offset + 64).max(4096);

  let wat = format!(
    r#"
(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "subscribe" (func (param "topic" string) (result (result (error string)))))
  ))

  (core module $mem_mod
    (memory (export "memory") {pages})
    (global $bump (mut i32) (i32.const {bump}))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32) (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $host "subscribe" (func $host_sub))
  (core func $core_host_sub (canon lower (func $host_sub) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory {pages}))
    (import "env" "host_sub" (func $host_sub (param i32 i32 i32)))

{data_segs}

    (func (export "apply") (param i32 i32) (result i32)
{sub_calls}
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "dispose"))
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "host_sub" (func $core_host_sub))
    ))
  ))

  {GUEST_LIFTS_AND_EXPORT_WAT}
)
"#
  );

  wat::parse_str(&wat).unwrap_or_else(|e| panic!("build_event_multi_subscribe_plugin_wasm WAT failed: {e}\n{wat}"))
}

/// Builds a `cordis:plugin@1.0.0` component that subscribes to `topic` in `apply`,
/// and on every `on-event` records the delivery via `recorder_service#bounce`
/// and immediately re-emits `topic`.
pub fn build_event_bounce_plugin_wasm(topic: &str, recorder_service: &str) -> Vec<u8> {
  let topic_hex = escape_wat_bytes(topic.as_bytes());
  let topic_len = topic.len();
  let svc_hex = escape_wat_bytes(recorder_service.as_bytes());
  let svc_len = recorder_service.len();

  let wat = format!(
    r#"
(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
    (export "emit" (func (param "topic" string) (param "payload" (list u8)) (result u32)))
    (export "subscribe" (func (param "topic" string) (result (result (error string)))))
  ))

  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32) (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $host "call" (func $host_call))
  (alias export $host "emit" (func $host_emit))
  (alias export $host "subscribe" (func $host_sub))
  (core func $core_host_call (canon lower (func $host_call) (memory $memory) (realloc $realloc)))
  (core func $core_host_emit (canon lower (func $host_emit) (memory $memory) (realloc $realloc)))
  (core func $core_host_sub (canon lower (func $host_sub) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "host_call" (func $host_call (param i32 i32 i32 i32 i32 i32 i32)))
    (import "env" "host_emit" (func $host_emit (param i32 i32 i32 i32) (result i32)))
    (import "env" "host_sub" (func $host_sub (param i32 i32 i32)))

    (data (i32.const 64) "{topic_hex}")
    (data (i32.const 128) "{svc_hex}")
    (data (i32.const 192) "bounce")

    (func (export "apply") (param i32 i32) (result i32)
      (call $host_sub (i32.const 64) (i32.const {topic_len}) (i32.const 256))
      (i32.const 256)
    )

    (func (export "on-event") (param i32 i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (call $host_call
        (i32.const 128) (i32.const {svc_len})
        (i32.const 192) (i32.const 6)
        (local.get $payload_ptr) (local.get $payload_len)
        (i32.const 384)
      )
      (drop (call $host_emit (i32.const 64) (i32.const {topic_len}) (local.get $payload_ptr) (local.get $payload_len)))
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "dispose"))
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "host_call" (func $core_host_call))
      (export "host_emit" (func $core_host_emit))
      (export "host_sub" (func $core_host_sub))
    ))
  ))

  {GUEST_LIFTS_AND_EXPORT_WAT}
)
"#
  );

  wat::parse_str(&wat).unwrap_or_else(|e| panic!("build_event_bounce_plugin_wasm WAT failed: {e}\n{wat}"))
}

/// Builds a `cordis:plugin@1.0.0` component whose `on-event(topic, payload)` forwards to
/// `host.call(service_name, topic, payload)`.
pub fn build_event_forwarding_plugin_wasm(service_name: &str) -> Vec<u8> {
  super::build_service_dispatch_plugin_wasm(service_name)
}

/// Builds a `cordis:plugin@1.0.0` component that subscribes to `topic` during `apply`.
/// In `on-event`:
/// - If `payload[0] == 1`: executes `unreachable`.
/// - If `payload[0] == 2`: loops infinitely (OutOfFuel trap).
/// - Otherwise: calls `host.call(recorder_service, "record", payload)`.
pub fn build_subscribed_conditional_trap_plugin_wasm(topic: &str, recorder_service: &str) -> Vec<u8> {
  let topic_hex = escape_wat_bytes(topic.as_bytes());
  let topic_len = topic.len();
  let svc_hex = escape_wat_bytes(recorder_service.as_bytes());
  let svc_len = recorder_service.len();

  let wat = format!(
    r#"
(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "subscribe" (func (param "topic" string) (result (result (error string)))))
    (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))

  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32) (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $host "subscribe" (func $host_sub))
  (alias export $host "call" (func $host_call))
  (core func $core_host_sub (canon lower (func $host_sub) (memory $memory) (realloc $realloc)))
  (core func $core_host_call (canon lower (func $host_call) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "host_sub" (func $host_sub (param i32 i32 i32)))
    (import "env" "host_call" (func $host_call (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 64) "{topic_hex}")
    (data (i32.const 192) "{svc_hex}")
    (data (i32.const 320) "record")

    (func (export "apply") (param i32 i32) (result i32)
      (call $host_sub (i32.const 64) (i32.const {topic_len}) (i32.const 256))
      (i32.const 256)
    )

    (func (export "on-event") (param i32 i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (if (i32.gt_u (local.get $payload_len) (i32.const 0))
        (then
          (if (i32.eq (i32.load8_u (local.get $payload_ptr)) (i32.const 1))
            (then (unreachable))
          )
          (if (i32.eq (i32.load8_u (local.get $payload_ptr)) (i32.const 2))
            (then (loop $spin (br $spin)))
          )
        )
      )
      (call $host_call
        (i32.const 192) (i32.const {svc_len})
        (i32.const 320) (i32.const 6)
        (local.get $payload_ptr) (local.get $payload_len)
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "dispose"))
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "host_sub" (func $core_host_sub))
      (export "host_call" (func $core_host_call))
    ))
  ))

  {GUEST_LIFTS_AND_EXPORT_WAT}
)
"#
  );

  wat::parse_str(&wat).unwrap_or_else(|e| panic!("build_subscribed_conditional_trap_plugin_wasm WAT failed: {e}\n{wat}"))
}
