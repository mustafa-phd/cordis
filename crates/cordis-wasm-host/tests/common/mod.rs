#![allow(dead_code)]

/// Builds a Component Model `.wasm` binary that:
/// - In `lifecycle.init(config)`: calls host `cordis:plugin/service@0.1.0#call(service_name, method, config)`
///   and returns the host service's `result<list<u8>, string>` directly!
/// - In `lifecycle.on-event(event_name, payload)`: returns `Ok(static_response_bytes)` if
///   `static_event_response` is `Some`, otherwise echoes `payload` back as `Ok(payload)`.
/// - In `lifecycle.dispose()`: returns `Ok(())`.
pub fn build_service_calling_plugin_wasm(
    service_name: &str,
    method_name: &str,
    static_event_response: Option<&[u8]>,
) -> Vec<u8> {
    let svc_hex = escape_wat_bytes(service_name.as_bytes());
    let svc_len = service_name.len();
    let meth_hex = escape_wat_bytes(method_name.as_bytes());
    let meth_len = method_name.len();

    let (ev_data, ev_body) = match static_event_response {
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

  (alias export $svc "call" (func $svc_call))
  (core func $core_svc_call (canon lower (func $svc_call) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "svc_call" (func $svc_call (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 64) "{svc_hex}")
    (data (i32.const 192) "{meth_hex}")
    {ev_data}

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (call $svc_call
        (i32.const 64) (i32.const {svc_len})
        (i32.const 192) (i32.const {meth_len})
        (local.get $cfg_ptr) (local.get $cfg_len)
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      {ev_body}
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

    wat::parse_str(&wat).expect("valid service-calling component WAT")
}

/// Builds a Component Model `.wasm` binary that returns fixed `postcard`-encoded bytes
/// from `lifecycle.init` and `lifecycle.on-event`.
pub fn build_static_plugin_wasm(init_bytes: &[u8], event_bytes: &[u8]) -> Vec<u8> {
    let init_hex = escape_wat_bytes(init_bytes);
    let init_len = init_bytes.len();
    let event_hex = escape_wat_bytes(event_bytes);
    let event_len = event_bytes.len();

    let wat = format!(
        r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )

    (data (i32.const 512) "{init_hex}")
    (data (i32.const 1536) "{event_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 512))
      (i32.store (i32.const 264) (i32.const {init_len}))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 1536))
      (i32.store (i32.const 264) (i32.const {event_len}))
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))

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

    wat::parse_str(&wat).expect("valid static component WAT")
}

/// Builds a Component Model `.wasm` binary that invokes a unary `cordis:plugin/fs@0.1.0`
/// import (`read-file`, `stat`, or `read-dir`) during `lifecycle.init` and returns its bytes.
fn build_fs_unary_plugin_wasm(func_name: &str, virtual_path: &str) -> Vec<u8> {
    let path_hex = escape_wat_bytes(virtual_path.as_bytes());
    let path_len = virtual_path.len();

    let wat = format!(
        r#"
(component
  (import "cordis:plugin/fs@0.1.0" (instance $fs
    (export "{func_name}" (func (param "virtual-path" string) (result (result (list u8) (error string)))))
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

  (alias export $fs "{func_name}" (func $fs_op))
  (core func $core_fs_op (canon lower (func $fs_op) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "fs_op" (func $fs_op (param i32 i32 i32)))

    (data (i32.const 64) "{path_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (call $fs_op (i32.const 64) (i32.const {path_len}) (i32.const 256))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get $payload_ptr))
      (i32.store (i32.const 264) (local.get $payload_len))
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
      (export "fs_op" (func $core_fs_op))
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

    wat::parse_str(&wat).expect("valid fs-unary component WAT")
}

/// Builds a Component Model `.wasm` binary that reads a virtual file via `cordis:plugin/fs@0.1.0#read-file`
/// during `lifecycle.init` and returns its bytes.
pub fn build_fs_reader_plugin_wasm(virtual_path: &str) -> Vec<u8> {
    build_fs_unary_plugin_wasm("read-file", virtual_path)
}

/// Builds a Component Model `.wasm` binary that stats a virtual path via `cordis:plugin/fs@0.1.0#stat`
/// during `lifecycle.init` and returns the postcard-encoded `Stats`.
pub fn build_fs_stat_plugin_wasm(virtual_path: &str) -> Vec<u8> {
    build_fs_unary_plugin_wasm("stat", virtual_path)
}

/// Builds a Component Model `.wasm` binary that lists a virtual directory via `cordis:plugin/fs@0.1.0#read-dir`
/// during `lifecycle.init` and returns the postcard-encoded `Vec<DirEntry>`.
pub fn build_fs_readdir_plugin_wasm(virtual_path: &str) -> Vec<u8> {
    build_fs_unary_plugin_wasm("read-dir", virtual_path)
}

/// Builds a Component Model `.wasm` binary that writes bytes to a virtual file via
/// `cordis:plugin/fs@0.1.0#write-file` during `lifecycle.init`.
pub fn build_fs_writer_plugin_wasm(virtual_path: &str, data: &[u8]) -> Vec<u8> {
    let path_hex = escape_wat_bytes(virtual_path.as_bytes());
    let path_len = virtual_path.len();
    let data_hex = escape_wat_bytes(data);
    let data_len = data.len();

    let wat = format!(
        r#"
(component
  (import "cordis:plugin/fs@0.1.0" (instance $fs
    (export "write-file" (func (param "virtual-path" string) (param "data" (list u8)) (result (result (error string)))))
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

  (alias export $fs "write-file" (func $fs_write))
  (core func $core_fs_write (canon lower (func $fs_write) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "fs_write" (func $fs_write (param i32 i32 i32 i32 i32)))

    (data (i32.const 64) "{path_hex}")
    (data (i32.const 512) "{data_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (call $fs_write
        (i32.const 64) (i32.const {path_len})
        (i32.const 512) (i32.const {data_len})
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get $payload_ptr))
      (i32.store (i32.const 264) (local.get $payload_len))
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
      (export "fs_write" (func $core_fs_write))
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

    wat::parse_str(&wat).expect("valid fs-writer component WAT")
}

/// Builds a Component Model `.wasm` binary that traps (`unreachable`) inside `lifecycle.init`.
pub fn build_trapping_plugin_wasm() -> Vec<u8> {
    let wat = r#"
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
    (func (export "init") (param i32 i32) (result i32)
      (unreachable)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (unreachable)
    )
    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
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
"#;
    wat::parse_str(wat).expect("valid trapping component WAT")
}

/// Builds a Component Model `.wasm` binary that enters an infinite loop inside `lifecycle.init`.
pub fn build_infinite_loop_plugin_wasm() -> Vec<u8> {
    let wat = r#"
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
    (func (export "init") (param i32 i32) (result i32)
      (loop $spin
        (br $spin)
      )
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (loop $spin
        (br $spin)
      )
      (i32.const 256)
    )
    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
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
"#;
    wat::parse_str(wat).expect("valid infinite-loop component WAT")
}

/// Builds a Component Model `.wasm` binary that attempts to grow linear memory beyond `StoreLimits`.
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
    (func (export "init") (param i32 i32) (result i32)
      (drop (memory.grow (i32.const {pages_to_grow})))
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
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
    wat::parse_str(&wat).expect("valid memory-bomb component WAT")
}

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

    wat::parse_str(&wat).expect("valid event-pubsub component WAT")
}

/// Builds a Component Model `.wasm` binary that:
/// - In `lifecycle.init`: succeeds immediately.
/// - In `lifecycle.on-event`: calls `ready_service#ready`, then spins in an infinite loop.
/// - In `lifecycle.dispose`: calls `dispose_service#disposed`, then returns `Ok(())`.
pub fn build_spin_and_dispose_tracker_plugin_wasm(
    ready_service: &str,
    dispose_service: &str,
) -> Vec<u8> {
    let ready_hex = escape_wat_bytes(ready_service.as_bytes());
    let ready_len = ready_service.len();
    let disp_hex = escape_wat_bytes(dispose_service.as_bytes());
    let disp_len = dispose_service.len();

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

    (data (i32.const 64) "{ready_hex}")
    (data (i32.const 128) "{disp_hex}")
    (data (i32.const 192) "ready")
    (data (i32.const 208) "disposed")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (call $svc_call
        (i32.const 64) (i32.const {ready_len})
        (i32.const 192) (i32.const 5)
        (i32.const 0) (i32.const 0)
        (i32.const 256)
      )
      (loop $spin
        (br $spin)
      )
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (call $svc_call
        (i32.const 128) (i32.const {disp_len})
        (i32.const 208) (i32.const 8)
        (i32.const 0) (i32.const 0)
        (i32.const 320)
      )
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

    wat::parse_str(&wat).expect("valid spin-and-dispose-tracker component WAT")
}

/// Builds a Component Model `.wasm` binary that:
/// - In `lifecycle.init`: succeeds immediately.
/// - In `lifecycle.on-event`: calls `gate_service#wait`, runs a bounded loop of
///   `loop_iters` iterations (exercising epoch checks), and returns `Ok(reply_bytes)`.
/// - In `lifecycle.dispose`: calls `dispose_service#disposed`, then returns `Ok(())`.
pub fn build_gated_loop_plugin_wasm(
    gate_service: &str,
    dispose_service: &str,
    loop_iters: u32,
    reply_bytes: &[u8],
) -> Vec<u8> {
    let gate_hex = escape_wat_bytes(gate_service.as_bytes());
    let gate_len = gate_service.len();
    let disp_hex = escape_wat_bytes(dispose_service.as_bytes());
    let disp_len = dispose_service.len();
    let reply_hex = escape_wat_bytes(reply_bytes);
    let reply_len = reply_bytes.len();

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

    (data (i32.const 64) "{gate_hex}")
    (data (i32.const 128) "{disp_hex}")
    (data (i32.const 192) "wait")
    (data (i32.const 208) "disposed")
    (data (i32.const 512) "{reply_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (local $i i32)
      (call $svc_call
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

    (func (export "dispose") (result i32)
      (call $svc_call
        (i32.const 128) (i32.const {disp_len})
        (i32.const 208) (i32.const 8)
        (i32.const 0) (i32.const 0)
        (i32.const 320)
      )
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

    wat::parse_str(&wat).expect("valid gated-loop component WAT")
}

/// Builds a Component Model `.wasm` binary that infinitely recurses inside `lifecycle.init`
/// to trigger Wasmtime's `max_wasm_stack` overflow trap.
pub fn build_stack_overflow_plugin_wasm() -> Vec<u8> {
    let wat = r#"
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
    (func (export "init") (param i32 i32) (result i32)
      (drop (call $recurse (i32.const 1)))
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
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
"#;
    wat::parse_str(wat).expect("valid stack-overflow component WAT")
}

/// Builds a Component Model `.wasm` binary that emits `topic` with the `config` bytes
/// inside `lifecycle.init` and propagates any host error string directly as `Err(string)`.
pub fn build_event_emit_plugin_wasm(topic: &str) -> Vec<u8> {
    let topic_hex = escape_wat_bytes(topic.as_bytes());
    let topic_len = topic.len();

    let wat = format!(
        r#"
(component
  (import "cordis:plugin/events@0.1.0" (instance $events
    (export "emit" (func (param "event-name" string) (param "payload" (list u8)) (result (result (error string)))))
  ))

  (core module $mem_mod
    (memory (export "memory") 4)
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

  (alias export $events "emit" (func $ev_emit))
  (core func $core_ev_emit (canon lower (func $ev_emit) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 4))
    (import "env" "ev_emit" (func $ev_emit (param i32 i32 i32 i32 i32)))

    (data (i32.const 64) "{topic_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (call $ev_emit
        (i32.const 64) (i32.const {topic_len})
        (local.get $cfg_ptr) (local.get $cfg_len)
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
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#
    );

    wat::parse_str(&wat).expect("valid event-emit component WAT")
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

    wat::parse_str(&wat).expect("valid event-multi-subscribe component WAT")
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

    wat::parse_str(&wat).expect("valid event-bounce component WAT")
}

/// Builds a multi-function Component Model `.wasm` binary with `fn_count` arithmetic
/// functions so Cranelift JIT compilation performs measurable CPU work during async
/// offload / timer-jitter regression tests.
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
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
    {funcs}
    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (drop (call $f_0 (local.get $cfg_len)))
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
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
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

    wat::parse_str(&wat).expect("valid heavy-compile component WAT")
}

/// Builds a Component Model `.wasm` binary whose `lifecycle.dispose()` returns
/// `Err(error_message)`.
pub fn build_failing_dispose_plugin_wasm(error_message: &str) -> Vec<u8> {
    let err_hex = escape_wat_bytes(error_message.as_bytes());
    let err_len = error_message.len();

    let wat = format!(
        r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )

    (data (i32.const 512) "{err_hex}")

    (func (export "init") (param i32 i32) (result i32)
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
      (i32.store (i32.const 256) (i32.const 1))
      (i32.store (i32.const 260) (i32.const 512))
      (i32.store (i32.const 264) (i32.const {err_len}))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))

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

    wat::parse_str(&wat).expect("valid failing-dispose component WAT")
}

/// Builds a Component Model `.wasm` binary whose `lifecycle.dispose()` enters an
/// infinite loop so it exhausts `dispose_fuel`.
pub fn build_infinite_dispose_plugin_wasm() -> Vec<u8> {
    let wat = r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )

    (func (export "init") (param i32 i32) (result i32)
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
      (loop $spin
        (br $spin)
      )
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))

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
"#;

    wat::parse_str(wat).expect("valid infinite-dispose component WAT")
}

/// Builds a Component Model `.wasm` binary that initializes cleanly and traps
/// with `unreachable` when `lifecycle.on-event` is invoked.
pub fn build_trapping_event_plugin_wasm() -> Vec<u8> {
    let wat = r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )

    (func (export "init") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (unreachable)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))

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
"#;

    wat::parse_str(wat).expect("valid trapping-event component WAT")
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

    wat::parse_str(&wat).expect("valid event-forwarding component WAT")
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

    wat::parse_str(&wat).expect("valid subscribed conditional trap component WAT")
}

/// Builds a Component Model `.wasm` binary that:
/// - In `lifecycle.init`: returns `Ok([])` immediately.
/// - In `lifecycle.on-event(method, payload)`: calls `cordis:plugin/service@0.1.0#call(service_name, method, payload)`
///   and returns the host service's `result<list<u8>, string>` directly.
/// - In `lifecycle.dispose`: returns `Ok(())`.
pub fn build_service_dispatch_plugin_wasm(service_name: &str) -> Vec<u8> {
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

    wat::parse_str(&wat).expect("valid service-dispatch component WAT")
}

/// Builds a Component Model `.wasm` binary that:
/// - In `lifecycle.init(config)`: subscribes to `topic` via `events#subscribe`, then schedules a timer
///   by calling `service#call("timer", "schedule", config)` and returns its result.
/// - In `lifecycle.on-event(_event_name, payload)`: schedules another timer by calling
///   `service#call("timer", "schedule", payload)` and returns its result.
/// - In `lifecycle.dispose`: returns `Ok(())`.
pub fn build_timer_hop_loop_plugin_wasm(topic: &str) -> Vec<u8> {
    let topic_hex = escape_wat_bytes(topic.as_bytes());
    let topic_len = topic.len();

    let wat = format!(
        r#"
(component
  (import "cordis:plugin/service@0.1.0" (instance $svc
    (export "call" (func (param "service-name" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))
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

  (alias export $svc "call" (func $svc_call))
  (alias export $events "subscribe" (func $ev_sub))
  (core func $core_svc_call (canon lower (func $svc_call) (memory $memory) (realloc $realloc)))
  (core func $core_ev_sub (canon lower (func $ev_sub) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "svc_call" (func $svc_call (param i32 i32 i32 i32 i32 i32 i32)))
    (import "env" "ev_sub" (func $ev_sub (param i32 i32 i32)))

    (data (i32.const 64) "{topic_hex}")
    (data (i32.const 192) "timer")
    (data (i32.const 208) "schedule")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (call $ev_sub (i32.const 64) (i32.const {topic_len}) (i32.const 320))
      (if (i32.ne (i32.load8_u (i32.const 320)) (i32.const 0))
        (then (unreachable))
      )
      (call $svc_call
        (i32.const 192) (i32.const 5)
        (i32.const 208) (i32.const 8)
        (local.get $cfg_ptr) (local.get $cfg_len)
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

    wat::parse_str(&wat).expect("valid timer-hop-loop component WAT")
}

/// Builds a Component Model `.wasm` binary exporting both `cordis:plugin/lifecycle@0.1.0`
/// and `cordis:plugin/config-schema@0.1.0`, whose `schema()` returns `Ok(schema_bytes)`.
pub fn build_schema_plugin_wasm(schema_bytes: &[u8]) -> Vec<u8> {
    let schema_hex = escape_wat_bytes(schema_bytes);
    let schema_len = schema_bytes.len();
    let pages = (schema_len / 65536) + 2;

    let wat = format!(
        r#"
(component
  (core module $mem_mod
    (memory (export "memory") {pages})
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

  (core module $impl_mod
    (import "env" "memory" (memory {pages}))
    (data (i32.const 1024) "{schema_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "schema") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 1024))
      (i32.store (i32.const 264) (i32.const {schema_len}))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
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
  (func $lifted_schema (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "schema") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))

  (instance $schema_inst
    (export "schema" (func $lifted_schema))
  )
  (export "cordis:plugin/config-schema@0.1.0" (instance $schema_inst))
)
"#
    );

    wat::parse_str(&wat).expect("valid config-schema component WAT")
}

fn escape_wat_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        out.push_str(&format!("\\{b:02x}"));
    }
    out
}
