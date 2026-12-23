use super::{GUEST_LIFTS_AND_EXPORT_WAT, escape_wat_bytes};

/// Builds a `cordis:plugin@1.0.0` component that traps (`unreachable`) inside `guest.apply`.
pub fn build_trapping_plugin_wasm() -> Vec<u8> {
  let wat = format!(
    r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $ptr i32)
      (local.set $ptr (global.get $bump))
      (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
      (local.get $ptr)
    )
    (func (export "apply") (param i32 i32) (result i32) (unreachable))
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) (unreachable))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (unreachable))
    (func (export "dispose"))
  )
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)
"#
  );
  wat::parse_str(&wat).expect("build_trapping_plugin_wasm WAT")
}

/// Builds a `cordis:plugin@1.0.0` component that enters an infinite loop inside `guest.apply`.
pub fn build_infinite_loop_plugin_wasm() -> Vec<u8> {
  let wat = format!(
    r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $ptr i32)
      (local.set $ptr (global.get $bump))
      (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
      (local.get $ptr)
    )
    (func (export "apply") (param i32 i32) (result i32)
      (loop $spin (br $spin))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (loop $spin (br $spin))
      (i32.const 256)
    )
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (loop $spin (br $spin))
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
  wat::parse_str(&wat).expect("build_infinite_loop_plugin_wasm WAT")
}

/// Builds a `cordis:plugin@1.0.0` component that attempts to grow linear memory beyond `StoreLimits`.
pub fn build_memory_bomb_plugin_wasm(pages_to_grow: u32) -> Vec<u8> {
  let wat = format!(
    r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $ptr i32)
      (local.set $ptr (global.get $bump))
      (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
      (local.get $ptr)
    )
    (func (export "apply") (param i32 i32) (result i32)
      (drop (memory.grow (i32.const {pages_to_grow})))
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
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)
"#
  );
  wat::parse_str(&wat).expect("build_memory_bomb_plugin_wasm WAT")
}

/// Builds a `cordis:plugin@1.0.0` component that:
/// - In `apply`: succeeds.
/// - In `on-event`: calls `ready_service#ready`, then spins infinitely.
/// - In `dispose`: calls `dispose_service#disposed`.
pub fn build_spin_and_dispose_tracker_plugin_wasm(ready_service: &str, dispose_service: &str) -> Vec<u8> {
  let ready_hex = escape_wat_bytes(ready_service.as_bytes());
  let ready_len = ready_service.len();
  let disp_hex = escape_wat_bytes(dispose_service.as_bytes());
  let disp_len = dispose_service.len();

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
  (core func $core_host_call (canon lower (func $host_call) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "host_call" (func $host_call (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 64) "{ready_hex}")
    (data (i32.const 128) "{disp_hex}")
    (data (i32.const 192) "ready")
    (data (i32.const 208) "disposed")

    (func (export "apply") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (call $host_call
        (i32.const 64) (i32.const {ready_len})
        (i32.const 192) (i32.const 5)
        (i32.const 0) (i32.const 0)
        (i32.const 256)
      )
      (loop $spin (br $spin))
      (i32.const 256)
    )

    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "dispose")
      (call $host_call
        (i32.const 128) (i32.const {disp_len})
        (i32.const 208) (i32.const 8)
        (i32.const 0) (i32.const 0)
        (i32.const 320)
      )
    )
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
  wat::parse_str(&wat).expect("build_spin_and_dispose_tracker_plugin_wasm WAT")
}

/// Builds a `cordis:plugin@1.0.0` component that:
/// - In `apply`: succeeds.
/// - In `on-call`: calls `gate_service#wait`, runs `loop_iters` iterations, returns `Ok(reply_bytes)`.
/// - In `dispose`: calls `dispose_service#disposed`.
pub fn build_gated_loop_plugin_wasm(gate_service: &str, dispose_service: &str, loop_iters: u32, reply_bytes: &[u8]) -> Vec<u8> {
  let gate_hex = escape_wat_bytes(gate_service.as_bytes());
  let gate_len = gate_service.len();
  let disp_hex = escape_wat_bytes(dispose_service.as_bytes());
  let disp_len = dispose_service.len();
  let reply_hex = escape_wat_bytes(reply_bytes);
  let reply_len = reply_bytes.len();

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
  (core func $core_host_call (canon lower (func $host_call) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "host_call" (func $host_call (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 64) "{gate_hex}")
    (data (i32.const 128) "{disp_hex}")
    (data (i32.const 192) "wait")
    (data (i32.const 208) "disposed")
    (data (i32.const 512) "{reply_hex}")

    (func (export "apply") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (local $i i32)
      (call $host_call
        (i32.const 64) (i32.const {gate_len})
        (i32.const 192) (i32.const 4)
        (i32.const 0) (i32.const 0)
        (i32.const 320)
      )
      (local.set $i (i32.const {loop_iters}))
      (loop $work
        (local.set $i (i32.sub (local.get $i) (i32.const 1)))
        (br_if $work (i32.gt_u (local.get $i) (i32.const 0)))
      )
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (local $i i32)
      (call $host_call
        (i32.const 64) (i32.const {gate_len})
        (i32.const 192) (i32.const 4)
        (i32.const 0) (i32.const 0)
        (i32.const 320)
      )
      (local.set $i (i32.const {loop_iters}))
      (loop $work
        (local.set $i (i32.sub (local.get $i) (i32.const 1)))
        (br_if $work (i32.gt_u (local.get $i) (i32.const 0)))
      )
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 512))
      (i32.store (i32.const 264) (i32.const {reply_len}))
      (i32.const 256)
    )

    (func (export "dispose")
      (call $host_call
        (i32.const 128) (i32.const {disp_len})
        (i32.const 208) (i32.const 8)
        (i32.const 0) (i32.const 0)
        (i32.const 320)
      )
    )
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
  wat::parse_str(&wat).expect("build_gated_loop_plugin_wasm WAT")
}

/// Builds a `cordis:plugin@1.0.0` component that infinitely recurses inside `guest.apply`.
pub fn build_stack_overflow_plugin_wasm() -> Vec<u8> {
  let wat = format!(
    r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $ptr i32)
      (local.set $ptr (global.get $bump))
      (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
      (local.get $ptr)
    )
    (func $recurse (param $n i32) (result i32)
      (i32.add (local.get $n) (call $recurse (i32.add (local.get $n) (i32.const 1))))
    )
    (func (export "apply") (param i32 i32) (result i32)
      (drop (call $recurse (i32.const 1)))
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
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)
"#
  );
  wat::parse_str(&wat).expect("build_stack_overflow_plugin_wasm WAT")
}

/// Builds a multi-function `cordis:plugin@1.0.0` component with `fn_count` arithmetic functions.
pub fn build_heavy_compile_plugin_wasm(fn_count: usize) -> Vec<u8> {
  let mut funcs = String::with_capacity(fn_count * 180);
  for i in 0..fn_count {
    let next = (i + 1) % fn_count;
    funcs.push_str(&format!(
      r#"
    (func $f_{i} (param $x i32) (result i32)
      (local $acc i32)
      (local.set $acc (i32.xor (i32.mul (local.get $x) (i32.const {mul})) (i32.const {add})))
      (local.set $acc (i32.add (i32.rotl (local.get $acc) (i32.const 5)) (i32.const {next})))
      (local.set $acc (i32.xor (local.get $acc) (i32.shr_u (local.get $acc) (i32.const 3))))
      (local.get $acc)
    )
"#,
      mul = (i as u32).wrapping_mul(31).wrapping_add(7),
      add = (i as u32).wrapping_mul(17).wrapping_add(13),
    ));
  }

  let wat = format!(
    r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32) (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
    {funcs}
    (func (export "apply") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (drop (call $f_0 (local.get $cfg_len)))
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
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)
"#
  );

  wat::parse_str(&wat).expect("build_heavy_compile_plugin_wasm WAT")
}

/// Builds a `cordis:plugin@1.0.0` component whose `guest.dispose()` loops infinitely.
pub fn build_infinite_dispose_plugin_wasm() -> Vec<u8> {
  let wat = format!(
    r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32) (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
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
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "dispose")
      (loop $spin (br $spin))
    )
  )
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)
"#
  );
  wat::parse_str(&wat).expect("build_infinite_dispose_plugin_wasm WAT")
}

/// Builds a `cordis:plugin@1.0.0` component that initializes cleanly and traps in `on-event` and `on-call`.
pub fn build_trapping_event_plugin_wasm() -> Vec<u8> {
  let wat = format!(
    r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32) (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
    (func (export "apply") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) (unreachable))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (unreachable))
    (func (export "dispose"))
  )
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)
"#
  );
  wat::parse_str(&wat).expect("build_trapping_event_plugin_wasm WAT")
}
