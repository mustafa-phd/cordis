use super::escape_wat_bytes;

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

    super::parse_v2_component_wat(&wat)
}

/// Builds a Component Model `.wasm` binary that reads a virtual file via `cordis:plugin/fs@0.1.0#read-file`
/// during `lifecycle.init` and returns its bytes.
pub fn build_fs_reader_plugin_wasm(virtual_path: &str) -> Vec<u8> {
    build_fs_unary_plugin_wasm("read-file", virtual_path)
}

/// Builds a Component Model v0.2.0 `.wasm` binary that stats a virtual path via
/// `cordis:plugin/fs@0.2.0#stat` during `lifecycle.init` and returns `Ok(b"ok")` or `Err(msg)`.
pub fn build_fs_stat_plugin_wasm(virtual_path: &str) -> Vec<u8> {
    let path_hex = escape_wat_bytes(virtual_path.as_bytes());
    let path_len = virtual_path.len();

    let wat = format!(
        r#"
(component
  (import "cordis:plugin/fs@0.2.0" (instance $fs
    (type $entry-type (enum "file" "directory" "symlink" "other"))
    (export "entry-type" (type $entry-type-t (eq $entry-type)))
    (type $stats (record
      (field "entry-type" $entry-type-t)
      (field "size" u64)
      (field "mtime-ms" s64)
      (field "mode" (option u32))
      (field "ino" (option u64))
      (field "dev" (option u64))
      (field "version" (option string))
    ))
    (export "stats" (type $stats-t (eq $stats)))
    (export "stat" (func (param "virtual-path" string) (result (result $stats-t (error string)))))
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

  (alias export $fs "stat" (func $fs_stat))
  (core func $core_fs_stat (canon lower (func $fs_stat) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "fs_stat" (func $fs_stat (param i32 i32 i32)))

    (data (i32.const 64) "{path_hex}")
    (data (i32.const 192) "ok")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (call $fs_stat (i32.const 64) (i32.const {path_len}) (i32.const 512))
      (if (i32.eq (i32.load8_u (i32.const 512)) (i32.const 0))
        (then
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 192))
          (i32.store (i32.const 264) (i32.const 2))
        )
        (else
          ;; result<stats, string> has align 8, so Err(string) payload starts at offset 8
          (i32.store (i32.const 256) (i32.const 1))
          (i32.store (i32.const 260) (i32.load (i32.const 520)))
          (i32.store (i32.const 264) (i32.load (i32.const 524)))
        )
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
      (export "fs_stat" (func $core_fs_stat))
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

/// Builds a Component Model v0.2.0 `.wasm` binary that lists a virtual directory via
/// `cordis:plugin/fs@0.2.0#read-dir` during `lifecycle.init` and returns the 4-byte LE
/// entry count on `Ok` or propagates `Err(msg)`.
pub fn build_fs_readdir_plugin_wasm(virtual_path: &str) -> Vec<u8> {
    let path_hex = escape_wat_bytes(virtual_path.as_bytes());
    let path_len = virtual_path.len();

    let wat = format!(
        r#"
(component
  (import "cordis:plugin/fs@0.2.0" (instance $fs
    (type $entry-type (enum "file" "directory" "symlink" "other"))
    (export "entry-type" (type $entry-type-t (eq $entry-type)))
    (type $dir-entry (record
      (field "name" string)
      (field "entry-type" $entry-type-t)
    ))
    (export "dir-entry" (type $dir-entry-t (eq $dir-entry)))
    (export "read-dir" (func (param "virtual-path" string) (result (result (list $dir-entry-t) (error string)))))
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

  (alias export $fs "read-dir" (func $fs_readdir))
  (core func $core_fs_readdir (canon lower (func $fs_readdir) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "fs_readdir" (func $fs_readdir (param i32 i32 i32)))

    (data (i32.const 64) "{path_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (call $fs_readdir (i32.const 64) (i32.const {path_len}) (i32.const 512))
      (if (i32.eq (i32.load8_u (i32.const 512)) (i32.const 0))
        (then
          ;; Store entry count (4-byte LE u32) at offset 192
          (i32.store (i32.const 192) (i32.load (i32.const 520)))
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 192))
          (i32.store (i32.const 264) (i32.const 4))
        )
        (else
          (i32.store (i32.const 256) (i32.const 1))
          (i32.store (i32.const 260) (i32.load (i32.const 516)))
          (i32.store (i32.const 264) (i32.load (i32.const 520)))
        )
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
      (export "fs_readdir" (func $core_fs_readdir))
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

    super::parse_v2_component_wat(&wat)
}
