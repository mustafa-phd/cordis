use super::{GUEST_LIFTS_AND_EXPORT_WAT, escape_wat_bytes};

/// Builds a `cordis:plugin@1.0.0` component that:
/// - In `guest.apply`: calls `host.call(service_name, method_name, init_payload)` and propagates any `Err(string)`.
/// - In `guest.on-event`: returns `Ok(())`.
/// - In `guest.on-call`: returns `Ok(static_call_response)` if `Some`, otherwise echoes `payload`.
/// - In `guest.dispose`: no-op.
pub fn build_service_calling_plugin_wasm(service_name: &str, method_name: &str, static_call_response: Option<&[u8]>) -> Vec<u8> {
  build_service_calling_plugin_wasm_with_payload(service_name, method_name, &[], static_call_response)
}

pub fn build_service_calling_plugin_wasm_with_payload(service_name: &str, method_name: &str, init_payload: &[u8], static_call_response: Option<&[u8]>) -> Vec<u8> {
  let svc_hex = escape_wat_bytes(service_name.as_bytes());
  let svc_len = service_name.len();
  let meth_hex = escape_wat_bytes(method_name.as_bytes());
  let meth_len = method_name.len();
  let payload_hex = escape_wat_bytes(init_payload);
  let payload_len = init_payload.len();
  let pages = ((payload_len + 4096) / 65536) + 2;
  let bump_start = (2048 + payload_len + 64).max(4096);

  let (call_data, call_body) = match static_call_response {
    Some(bytes) => {
      let hex = escape_wat_bytes(bytes);
      let len = bytes.len();
      (
        format!(r#"(data (i32.const 512) "{hex}")"#),
        format!(
          r#"
            (i32.store (i32.const 256) (i32.const 0))
            (i32.store (i32.const 260) (i32.const 512))
            (i32.store (i32.const 264) (i32.const {len}))
            (i32.const 256)
          "#
        ),
      )
    }
    None => (
      String::new(),
      r#"
        (i32.store (i32.const 256) (i32.const 0))
        (i32.store (i32.const 260) (local.get $payload_ptr))
        (i32.store (i32.const 264) (local.get $payload_len))
        (i32.const 256)
      "#
      .to_owned(),
    ),
  };

  let wat = format!(
    r#"
(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))

  (core module $mem_mod
    (memory (export "memory") {pages})
    (global $bump (mut i32) (i32.const {bump_start}))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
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
  (core func $core_host_call (canon lower (func $host_call) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory {pages}))
    (import "env" "host_call" (func $host_call (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 64) "{svc_hex}")
    (data (i32.const 192) "{meth_hex}")
    (data (i32.const 2048) "{payload_hex}")
    {call_data}

    (func (export "apply") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (call $host_call
        (i32.const 64) (i32.const {svc_len})
        (i32.const 192) (i32.const {meth_len})
        (i32.const 2048) (i32.const {payload_len})
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-call") (param i32 i32 i32 i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      {call_body}
    )

    (func (export "dispose"))
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "host_call" (func $core_host_call))
    ))
  ))

  {GUEST_LIFTS_AND_EXPORT_WAT}
)
"#
  );

  wat::parse_str(&wat).unwrap_or_else(|e| panic!("build_service_calling_plugin_wasm WAT failed: {e}\n{wat}"))
}

/// Builds a `cordis:plugin@1.0.0` component that succeeds in `apply` and `on-event`,
/// and returns fixed `call_bytes` from `on-call`.
/// `tag_bytes` is embedded in a data segment so distinct inputs produce distinct BLAKE3 digests.
pub fn build_static_plugin_wasm(tag_bytes: &[u8], call_bytes: &[u8]) -> Vec<u8> {
  let tag_hex = escape_wat_bytes(tag_bytes);
  let call_hex = escape_wat_bytes(call_bytes);
  let call_len = call_bytes.len();
  let call_off = 512 + tag_bytes.len() + 64;
  let pages = ((call_off + call_len + 4096) / 65536) + 2;
  let bump_start = (call_off + call_len + 64).max(4096);

  let wat = format!(
    r#"
(component
  (core module $impl_mod
    (memory (export "memory") {pages})
    (global $bump (mut i32) (i32.const {bump_start}))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )

    (data (i32.const 512) "{tag_hex}")
    (data (i32.const {call_off}) "{call_hex}")

    (func (export "apply") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const {call_off}))
      (i32.store (i32.const 264) (i32.const {call_len}))
      (i32.const 256)
    )

    (func (export "dispose"))
  )

  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))

  {GUEST_LIFTS_AND_EXPORT_WAT}
)
"#
  );

  wat::parse_str(&wat).unwrap_or_else(|e| panic!("build_static_plugin_wasm WAT failed: {e}\n{wat}"))
}

/// Builds a `cordis:plugin@1.0.0` component whose `on-call(service, method, payload)` forwards
/// to `host.call(service_name, method, payload)` and returns its result directly.
pub fn build_service_dispatch_plugin_wasm(service_name: &str) -> Vec<u8> {
  let svc_hex = escape_wat_bytes(service_name.as_bytes());
  let svc_len = service_name.len();

  let wat = format!(
    r#"
(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))

  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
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
  (core func $core_host_call (canon lower (func $host_call) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "host_call" (func $host_call (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 64) "{svc_hex}")

    (func (export "apply") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (call $host_call
        (i32.const 64) (i32.const {svc_len})
        (local.get $ev_ptr) (local.get $ev_len)
        (local.get $payload_ptr) (local.get $payload_len)
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "on-call") (param i32 i32) (param $meth_ptr i32) (param $meth_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (call $host_call
        (i32.const 64) (i32.const {svc_len})
        (local.get $meth_ptr) (local.get $meth_len)
        (local.get $payload_ptr) (local.get $payload_len)
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "dispose"))
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "host_call" (func $core_host_call))
    ))
  ))

  {GUEST_LIFTS_AND_EXPORT_WAT}
)
"#
  );

  wat::parse_str(&wat).unwrap_or_else(|e| panic!("build_service_dispatch_plugin_wasm WAT failed: {e}\n{wat}"))
}
