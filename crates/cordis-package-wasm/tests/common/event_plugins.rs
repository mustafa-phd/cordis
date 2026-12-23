use super::escape_wat_bytes;

/// Builds a Component Model `.wasm` binary that:
/// - In `lifecycle.init`: subscribes to `topic` via `cordis:plugin/events@0.1.0#subscribe`,
///   stores the returned `u64` subscription ID, and returns its 8 little-endian bytes.
/// - In `lifecycle.on-event(event_name, payload)`:
///   - If `event_name` starts with `'!'`, emits `topic` with `payload` via `events#emit`.
///   - If `event_name` starts with `'~'`, unsubscribes the stored subscription ID via `events#unsubscribe`.
///   - Otherwise, forwards `(event_name, payload)` to `service#call(recorder_service, event_name, payload)`.
/// - In `lifecycle.dispose`: returns `Ok(())`.
pub fn build_event_pubsub_plugin_wasm(topic: &str, recorder_service: &str) -> Vec<u8> {
    let topic_hex = escape_wat_bytes(topic.as_bytes());
    let topic_len = topic.len();
    let svc_hex = escape_wat_bytes(recorder_service.as_bytes());
    let svc_len = recorder_service.len();

    let wat = format!(
        r#"
(component
  (import "cordis:plugin/service@0.1.0" (instance $svc
    (export "call" (func (param "service-name" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))
  (import "cordis:plugin/events@0.1.0" (instance $events
    (export "emit" (func (param "event-name" string) (param "payload" (list u8)) (result (result (error string)))))
    (export "subscribe" (func (param "event-name" string) (result (result u64 (error string)))))
    (export "unsubscribe" (func (param "subscription-id" u64) (result (result (error string)))))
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

  (alias export $svc "call" (func $svc_call))
  (alias export $events "emit" (func $ev_emit))
  (alias export $events "subscribe" (func $ev_sub))
  (alias export $events "unsubscribe" (func $ev_unsub))

  (core func $core_svc_call (canon lower (func $svc_call) (memory $memory) (realloc $realloc)))
  (core func $core_ev_emit (canon lower (func $ev_emit) (memory $memory) (realloc $realloc)))
  (core func $core_ev_sub (canon lower (func $ev_sub) (memory $memory) (realloc $realloc)))
  (core func $core_ev_unsub (canon lower (func $ev_unsub) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "svc_call" (func $svc_call (param i32 i32 i32 i32 i32 i32 i32)))
    (import "env" "ev_emit" (func $ev_emit (param i32 i32 i32 i32 i32)))
    (import "env" "ev_sub" (func $ev_sub (param i32 i32 i32)))
    (import "env" "ev_unsub" (func $ev_unsub (param i64 i32)))

    (global $sub_id (mut i64) (i64.const 0))

    (data (i32.const 64) "{topic_hex}")
    (data (i32.const 128) "{svc_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (call $ev_sub (i32.const 64) (i32.const {topic_len}) (i32.const 256))
      (if (i32.ne (i32.load8_u (i32.const 256)) (i32.const 0))
        (then (unreachable))
      )
      (global.set $sub_id (i64.load (i32.const 264)))
      (i64.store (i32.const 512) (global.get $sub_id))
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 512))
      (i32.store (i32.const 264) (i32.const 8))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (local $first i32)
      (if (i32.gt_u (local.get $ev_len) (i32.const 0))
        (then
          (local.set $first (i32.load8_u (local.get $ev_ptr)))
          ;; '!' (0x21) => emit subscribed topic with payload
          (if (i32.eq (local.get $first) (i32.const 33))
            (then
              (call $ev_emit
                (i32.const 64) (i32.const {topic_len})
                (local.get $payload_ptr) (local.get $payload_len)
                (i32.const 320)
              )
              (if (i32.ne (i32.load8_u (i32.const 320)) (i32.const 0))
                (then (unreachable))
              )
              (i32.store (i32.const 256) (i32.const 0))
              (i32.store (i32.const 260) (i32.const 0))
              (i32.store (i32.const 264) (i32.const 0))
              (return (i32.const 256))
            )
          )
          ;; '~' (0x7e) => unsubscribe stored subscription ID
          (if (i32.eq (local.get $first) (i32.const 126))
            (then
              (call $ev_unsub (global.get $sub_id) (i32.const 320))
              (if (i32.ne (i32.load8_u (i32.const 320)) (i32.const 0))
                (then (unreachable))
              )
              (i32.store (i32.const 256) (i32.const 0))
              (i32.store (i32.const 260) (i32.const 0))
              (i32.store (i32.const 264) (i32.const 0))
              (return (i32.const 256))
            )
          )
        )
      )
      (call $svc_call
        (i32.const 128) (i32.const {svc_len})
        (local.get $ev_ptr) (local.get $ev_len)
        (local.get $payload_ptr) (local.get $payload_len)
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "svc_call" (func $core_svc_call))
      (export "ev_emit" (func $core_ev_emit))
      (export "ev_sub" (func $core_ev_sub))
      (export "ev_unsub" (func $core_ev_unsub))
    ))
  ))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#
    );

    super::parse_v2_component_wat(&wat)
}

/// Builds a Component Model `.wasm` binary that emits `topic` with the `config` bytes
/// inside `lifecycle.init` and propagates any host error string directly as `Err(string)`.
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
  (import "cordis:plugin/events@0.2.0" (instance $events
    (export "emit" (func (param "event-name" string) (param "payload" (list u8)) (result (result (error string)))))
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

  (alias export $events "emit" (func $ev_emit))
  (core func $core_ev_emit (canon lower (func $ev_emit) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory {pages}))
    (import "env" "ev_emit" (func $ev_emit (param i32 i32 i32 i32 i32)))

    (data (i32.const 64) "{topic_hex}")
    (data (i32.const 2048) "{payload_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (call $ev_emit
        (i32.const 64) (i32.const {topic_len})
        (i32.const 2048) (i32.const {payload_len})
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "ev_emit" (func $core_ev_emit))
    ))
  ))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.2.0" (instance $lifecycle_inst))
)
"#
    );

    super::parse_v2_component_wat(&wat)
}

/// Builds a Component Model `.wasm` binary that subscribes to `topic` `count` times
/// during `lifecycle.init`, returning the host error string immediately if any call fails.
pub fn build_event_multi_subscribe_plugin_wasm(topic: &str, count: u32) -> Vec<u8> {
    let topic_hex = escape_wat_bytes(topic.as_bytes());
    let topic_len = topic.len();

    let wat = format!(
        r#"
(component
  (import "cordis:plugin/events@0.1.0" (instance $events
    (export "subscribe" (func (param "event-name" string) (result (result u64 (error string)))))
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

  (alias export $events "subscribe" (func $ev_sub))
  (core func $core_ev_sub (canon lower (func $ev_sub) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "ev_sub" (func $ev_sub (param i32 i32 i32)))

    (data (i32.const 64) "{topic_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (local $i i32)
      (local.set $i (i32.const 0))
      (loop $sub_loop
        (if (i32.lt_u (local.get $i) (i32.const {count}))
          (then
            ;; result<u64, string> layout at 320:
            ;;   offset 320: discriminant (u8: 0 = ok, 1 = err)
            ;;   offset 328: ok u64 OR err (ptr: i32 at 328, len: i32 at 332)
            (call $ev_sub (i32.const 64) (i32.const {topic_len}) (i32.const 320))
            (if (i32.ne (i32.load8_u (i32.const 320)) (i32.const 0))
              (then
                (i32.store (i32.const 256) (i32.const 1))
                (i32.store (i32.const 260) (i32.load (i32.const 328)))
                (i32.store (i32.const 264) (i32.load (i32.const 332)))
                (return (i32.const 256))
              )
            )
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $sub_loop)
          )
        )
      )
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "ev_sub" (func $core_ev_sub))
    ))
  ))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#
    );

    super::parse_v2_component_wat(&wat)
}

/// Builds a Component Model `.wasm` binary that subscribes to `topic` in `init`
/// and on every `on-event` records the delivery via `recorder_service#bounce`
/// and immediately re-emits `topic`, propagating any hop-limit error.
pub fn build_event_bounce_plugin_wasm(topic: &str, recorder_service: &str) -> Vec<u8> {
    let topic_hex = escape_wat_bytes(topic.as_bytes());
    let topic_len = topic.len();
    let svc_hex = escape_wat_bytes(recorder_service.as_bytes());
    let svc_len = recorder_service.len();

    let wat = format!(
        r#"
(component
  (import "cordis:plugin/service@0.1.0" (instance $svc
    (export "call" (func (param "service-name" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))
  (import "cordis:plugin/events@0.1.0" (instance $events
    (export "emit" (func (param "event-name" string) (param "payload" (list u8)) (result (result (error string)))))
    (export "subscribe" (func (param "event-name" string) (result (result u64 (error string)))))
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

  (alias export $svc "call" (func $svc_call))
  (alias export $events "emit" (func $ev_emit))
  (alias export $events "subscribe" (func $ev_sub))

  (core func $core_svc_call (canon lower (func $svc_call) (memory $memory) (realloc $realloc)))
  (core func $core_ev_emit (canon lower (func $ev_emit) (memory $memory) (realloc $realloc)))
  (core func $core_ev_sub (canon lower (func $ev_sub) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "svc_call" (func $svc_call (param i32 i32 i32 i32 i32 i32 i32)))
    (import "env" "ev_emit" (func $ev_emit (param i32 i32 i32 i32 i32)))
    (import "env" "ev_sub" (func $ev_sub (param i32 i32 i32)))

    (data (i32.const 64) "{topic_hex}")
    (data (i32.const 128) "{svc_hex}")
    (data (i32.const 192) "bounce")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (call $ev_sub (i32.const 64) (i32.const {topic_len}) (i32.const 320))
      (if (i32.ne (i32.load8_u (i32.const 320)) (i32.const 0))
        (then
          (i32.store (i32.const 256) (i32.const 1))
          (i32.store (i32.const 260) (i32.load (i32.const 328)))
          (i32.store (i32.const 264) (i32.load (i32.const 332)))
          (return (i32.const 256))
        )
      )
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (call $svc_call
        (i32.const 128) (i32.const {svc_len})
        (i32.const 192) (i32.const 6)
        (local.get $payload_ptr) (local.get $payload_len)
        (i32.const 384)
      )
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (call $ev_emit
        (i32.const 64) (i32.const {topic_len})
        (local.get $payload_ptr) (local.get $payload_len)
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "svc_call" (func $core_svc_call))
      (export "ev_emit" (func $core_ev_emit))
      (export "ev_sub" (func $core_ev_sub))
    ))
  ))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#
    );

    super::parse_v2_component_wat(&wat)
}

/// Builds a Component Model `.wasm` binary whose `lifecycle.on-event(event_name, payload)`
/// forwards `(event_name, payload)` to `cordis:plugin/service@0.1.0#call(service_name, event_name, payload)`
/// and returns the resulting `result<list<u8>, string>` directly.
pub fn build_event_forwarding_plugin_wasm(service_name: &str) -> Vec<u8> {
    let svc_hex = escape_wat_bytes(service_name.as_bytes());
    let svc_len = service_name.len();

    let wat = format!(
        r#"
(component
  (import "cordis:plugin/service@0.1.0" (instance $svc
    (export "call" (func (param "service-name" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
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

  (alias export $svc "call" (func $svc_call))
  (core func $core_svc_call (canon lower (func $svc_call) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "svc_call" (func $svc_call (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 64) "{svc_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (call $svc_call
        (i32.const 64) (i32.const {svc_len})
        (local.get $ev_ptr) (local.get $ev_len)
        (local.get $payload_ptr) (local.get $payload_len)
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "svc_call" (func $core_svc_call))
    ))
  ))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#
    );

    super::parse_v2_component_wat(&wat)
}

/// Builds a Component Model `.wasm` binary that subscribes to `topic` during `init`.
/// In `on-event`:
/// - If `payload.len() > 0 && payload[0] == 1`: executes `unreachable` (Wasmtime trap).
/// - If `payload.len() > 0 && payload[0] == 2`: loops infinitely (OutOfFuel trap).
/// - Otherwise: invokes `service::call(recorder_service, "record", payload)` and returns its result
///   (allowing the host service to return `Ok` or `Err` for `GuestError` testing).
pub fn build_subscribed_conditional_trap_plugin_wasm(
    topic: &str,
    recorder_service: &str,
) -> Vec<u8> {
    let topic_hex = escape_wat_bytes(topic.as_bytes());
    let topic_len = topic.len();
    let svc_hex = escape_wat_bytes(recorder_service.as_bytes());
    let svc_len = recorder_service.len();

    let wat = format!(
        r#"
(component
  (import "cordis:plugin/events@0.1.0" (instance $ev
    (export "emit" (func (param "event-name" string) (param "payload" (list u8)) (result (result (error string)))))
    (export "subscribe" (func (param "event-name" string) (result (result u64 (error string)))))
    (export "unsubscribe" (func (param "subscription-id" u64) (result (result (error string)))))
  ))
  (import "cordis:plugin/service@0.1.0" (instance $svc
    (export "call" (func (param "service-name" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
    (export "has-service" (func (param "service-name" string) (result bool)))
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

  (alias export $ev "subscribe" (func $ev_sub))
  (core func $core_ev_sub (canon lower (func $ev_sub) (memory $memory) (realloc $realloc)))
  (alias export $svc "call" (func $svc_call))
  (core func $core_svc_call (canon lower (func $svc_call) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "ev_sub" (func $ev_sub (param i32 i32 i32)))
    (import "env" "svc_call" (func $svc_call (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 64) "{topic_hex}")
    (data (i32.const 192) "{svc_hex}")
    (data (i32.const 320) "record")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (call $ev_sub (i32.const 64) (i32.const {topic_len}) (i32.const 512))
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (if (i32.gt_u (local.get $payload_len) (i32.const 0))
        (then
          (if (i32.eq (i32.load8_u (local.get $payload_ptr)) (i32.const 1))
            (then (unreachable))
          )
          (if (i32.eq (i32.load8_u (local.get $payload_ptr)) (i32.const 2))
            (then
              (loop $spin
                (br $spin)
              )
            )
          )
        )
      )
      (call $svc_call
        (i32.const 192) (i32.const {svc_len})
        (i32.const 320) (i32.const 6)
        (local.get $payload_ptr) (local.get $payload_len)
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "ev_sub" (func $core_ev_sub))
      (export "svc_call" (func $core_svc_call))
    ))
  ))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#
    );

    super::parse_v2_component_wat(&wat)
}

/// Builds a Component Model `.wasm` binary that:
/// - In `lifecycle.init(config)`: subscribes to `topic` via `events#subscribe`, then schedules a timer
///   by calling `service#call("timer", "schedule", config)` and returns its result.
/// - In `lifecycle.on-event(_event_name, payload)`: schedules another timer by calling
///   `service#call("timer", "schedule", payload)` and returns its result.
/// - In `lifecycle.dispose`: returns `Ok(())`.
pub fn build_timer_hop_loop_plugin_wasm(topic: &str) -> Vec<u8> {
    build_timer_hop_loop_plugin_wasm_with_payload(topic, &[])
}

pub fn build_timer_hop_loop_plugin_wasm_with_payload(topic: &str, init_payload: &[u8]) -> Vec<u8> {
    let topic_hex = escape_wat_bytes(topic.as_bytes());
    let topic_len = topic.len();
    let payload_hex = escape_wat_bytes(init_payload);
    let payload_len = init_payload.len();
    let pages = ((payload_len + 4096) / 65536) + 2;
    let bump = (2048 + payload_len + 64).max(4096);

    let wat = format!(
        r#"
(component
  (import "cordis:plugin/service@0.2.0" (instance $svc
    (export "call" (func (param "service-name" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))
  (import "cordis:plugin/events@0.2.0" (instance $events
    (export "subscribe" (func (param "event-name" string) (result (result u64 (error string)))))
  ))

  (core module $mem_mod
    (memory (export "memory") {pages})
    (global $bump (mut i32) (i32.const {bump}))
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

  (alias export $svc "call" (func $svc_call))
  (alias export $events "subscribe" (func $ev_sub))
  (core func $core_svc_call (canon lower (func $svc_call) (memory $memory) (realloc $realloc)))
  (core func $core_ev_sub (canon lower (func $ev_sub) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory {pages}))
    (import "env" "svc_call" (func $svc_call (param i32 i32 i32 i32 i32 i32 i32)))
    (import "env" "ev_sub" (func $ev_sub (param i32 i32 i32)))

    (data (i32.const 64) "{topic_hex}")
    (data (i32.const 192) "timer")
    (data (i32.const 208) "schedule")
    (data (i32.const 2048) "{payload_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (call $ev_sub (i32.const 64) (i32.const {topic_len}) (i32.const 320))
      (if (i32.ne (i32.load8_u (i32.const 320)) (i32.const 0))
        (then (unreachable))
      )
      (call $svc_call
        (i32.const 192) (i32.const 5)
        (i32.const 208) (i32.const 8)
        (i32.const 2048) (i32.const {payload_len})
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (call $svc_call
        (i32.const 192) (i32.const 5)
        (i32.const 208) (i32.const 8)
        (local.get $payload_ptr) (local.get $payload_len)
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "svc_call" (func $core_svc_call))
      (export "ev_sub" (func $core_ev_sub))
    ))
  ))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#
    );

    super::parse_v2_component_wat(&wat)
}
