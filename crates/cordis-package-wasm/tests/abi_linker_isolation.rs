use cordis_package_wasm::{WasmPluginAbiVersion, WasmPluginLoader, WasmTrustPolicy};

/// Minimal valid `cordis:plugin@0.2.0` component WAT that imports `events_import` (either
/// `cordis:plugin/events@0.2.0` or mismatched `cordis:plugin/events@0.1.0`) and exports
/// `cordis:plugin/lifecycle@0.2.0`.
fn v2_component_wat(events_import: &str) -> String {
    format!(
        r#"
(component
  (import "{events_import}" (instance $events
    (export "emit" (func (param "event-name" string) (param "payload" (list u8)) (result (result (error string)))))
    (export "subscribe" (func (param "event-name" string) (result (result u64 (error string)))))
    (export "unsubscribe" (func (param "subscription-id" u64) (result (result (error string)))))
  ))

  (type $header' (record (field "name" string) (field "value" string)))
  (export $header "header" (type $header'))
  (type $key-value' (record (field "key" string) (field "value" string)))
  (export $key-value "key-value" (type $key-value'))
  (type $config-field' (record (field "key" string) (field "node" u32)))
  (export $config-field "config-field" (type $config-field'))
  (type $config-value' (variant
    (case "null-val")
    (case "bool-val" bool)
    (case "int-val" s64)
    (case "float-val" f64)
    (case "string-val" string)
    (case "array-val" (list u32))
    (case "object-val" (list $config-field))
  ))
  (export $config-value "config-value" (type $config-value'))
  (type $config-entry' (record (field "key" string) (field "value" $config-value) (field "nodes" (list $config-value))))
  (export $config-entry "config-entry" (type $config-entry'))
  (type $http-request-envelope' (record
    (field "method" string)
    (field "url" string)
    (field "path" string)
    (field "query" (list $key-value))
    (field "headers" (list $header))
    (field "params" (list $key-value))
    (field "body" (list u8))
  ))
  (export $http-request-envelope "http-request-envelope" (type $http-request-envelope'))
  (type $http-response-envelope' (record
    (field "status" u16)
    (field "status-text" string)
    (field "headers" (list $header))
    (field "body" (list u8))
  ))
  (export $http-response-envelope "http-response-envelope" (type $http-response-envelope'))
  (type $watch-event-kind' (enum "create" "modify" "remove" "any" "create-dir" "remove-dir"))
  (export $watch-event-kind "watch-event-kind" (type $watch-event-kind'))
  (type $watch-event' (record (field "path" string) (field "kind" $watch-event-kind)))
  (export $watch-event "watch-event" (type $watch-event'))
  (type $page-info' (record (field "path" string) (field "title" string)))
  (export $page-info "page-info" (type $page-info'))
  (type $meta-element' (record (field "name" string) (field "content" string)))
  (export $meta-element "meta-element" (type $meta-element'))
  (type $link-element' (record (field "rel" string) (field "href" string)))
  (export $link-element "link-element" (type $link-element'))
  (type $head-element' (variant
    (case "meta" $meta-element)
    (case "link" $link-element)
    (case "style" string)
  ))
  (export $head-element "head-element" (type $head-element'))

  (core module $mem_mod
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
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (core module $impl_mod
    (import "env" "memory" (memory 1))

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
    (func (export "on-http-request") (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store16 (i32.const 260) (i32.const 200))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.store (i32.const 268) (i32.const 0))
      (i32.store (i32.const 272) (i32.const 0))
      (i32.store (i32.const 276) (i32.const 0))
      (i32.store (i32.const 280) (i32.const 0))
      (i32.store (i32.const 284) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-fs-watch") (param i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-ssr-head") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-ssr-slot") (param i32 i32 i32 i32 i32 i32) (result i32)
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
    ))
  ))

  (func $lifted_init (param "config" (list $config-entry)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_http_request (param "event-name" string) (param "request" $http-request-envelope) (result (result $http-response-envelope (error string)))
    (canon lift (core func $impl_inst "on-http-request") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_fs_watch (param "event-name" string) (param "event" $watch-event) (result (result (error string)))
    (canon lift (core func $impl_inst "on-fs-watch") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_ssr_head (param "event-name" string) (param "page" $page-info) (result (result (list $head-element) (error string)))
    (canon lift (core func $impl_inst "on-ssr-head") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_ssr_slot (param "event-name" string) (param "slot-name" string) (param "props" (list $config-entry)) (result (result string (error string)))
    (canon lift (core func $impl_inst "on-ssr-slot") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "on-http-request" (func $lifted_on_http_request))
    (export "on-fs-watch" (func $lifted_on_fs_watch))
    (export "on-ssr-head" (func $lifted_on_ssr_head))
    (export "on-ssr-slot" (func $lifted_on_ssr_slot))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.2.0" (instance $lifecycle_inst))
)
"#
    )
}

/// Minimal `cordis:plugin@0.1.0` component WAT that imports `events_import` (either
/// `cordis:plugin/events@0.1.0` or mismatched `cordis:plugin/events@0.2.0`) and exports
/// `cordis:plugin/lifecycle@0.1.0`.
fn v1_component_wat(events_import: &str) -> String {
    format!(
        r#"
(component
  (import "{events_import}" (instance $events
    (export "emit" (func (param "event-name" string) (param "payload" (list u8)) (result (result (error string)))))
    (export "subscribe" (func (param "event-name" string) (result (result u64 (error string)))))
    (export "unsubscribe" (func (param "subscription-id" u64) (result (result (error string)))))
  ))

  (core module $mem_mod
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
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (core module $impl_mod
    (import "env" "memory" (memory 1))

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
      (i32.store (i32.const 256) (i32.const 0))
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

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#
    )
}

#[tokio::test]
async fn loader_rejects_v2_component_importing_v1_events_and_accepts_matching_abis() {
    let loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    // 1. Valid 0.1.0 component (imports 0.1.0 events) compiles cleanly.
    let valid_v1 = wat::parse_str(v1_component_wat("cordis:plugin/events@0.1.0"))
        .expect("valid v1 component WAT");
    let compiled_v1 = loader
        .compile_bytes("valid-v1", &valid_v1)
        .expect("valid 0.1.0 component must compile");
    assert_eq!(compiled_v1.abi_version(), WasmPluginAbiVersion::V0_1_0);

    // 2. Valid 0.2.0 component (imports 0.2.0 events) compiles cleanly on the same loader.
    let valid_v2 = wat::parse_str(v2_component_wat("cordis:plugin/events@0.2.0"))
        .expect("valid v2 component WAT");
    let compiled_v2 = loader
        .compile_bytes("valid-v2", &valid_v2)
        .expect("valid 0.2.0 component must compile");
    assert_eq!(compiled_v2.abi_version(), WasmPluginAbiVersion::V0_2_0);

    // 3. Mismatched 0.2.0 component importing 0.1.0 events MUST be rejected (sync & async).
    let mismatched_v2 = wat::parse_str(v2_component_wat("cordis:plugin/events@0.1.0"))
        .expect("mismatched v2 component WAT");
    let err_sync = loader
        .compile_bytes("mismatched-v2", &mismatched_v2)
        .err()
        .expect("0.2.0 component importing 0.1.0 events must fail pre-instantiation");
    let msg_sync = err_sync.to_string();
    assert!(
        msg_sync.contains("ABI mismatch") && msg_sync.contains("cordis:plugin/events@0.1.0"),
        "expected clear ABI mismatch error mentioning cordis:plugin/events@0.1.0, got: {msg_sync}"
    );

    let err_async = loader
        .compile_bytes_async("mismatched-v2-async", mismatched_v2)
        .await
        .err()
        .expect("async compile must also reject 0.2.0 component importing 0.1.0 events");
    let msg_async = err_async.to_string();
    assert!(
        msg_async.contains("ABI mismatch") && msg_async.contains("cordis:plugin/events@0.1.0"),
        "expected clear async ABI mismatch error, got: {msg_async}"
    );

    // 4. Mismatched 0.1.0 component importing 0.2.0 events MUST also be rejected.
    let mismatched_v1 = wat::parse_str(v1_component_wat("cordis:plugin/events@0.2.0"))
        .expect("mismatched v1 component WAT");
    let err_v1 = loader
        .compile_bytes("mismatched-v1", &mismatched_v1)
        .err()
        .expect("0.1.0 component importing 0.2.0 events must fail pre-instantiation");
    let msg_v1 = err_v1.to_string();
    assert!(
        msg_v1.contains("ABI mismatch") && msg_v1.contains("cordis:plugin/events@0.2.0"),
        "expected clear ABI mismatch error mentioning cordis:plugin/events@0.2.0, got: {msg_v1}"
    );
}
