use super::escape_wat_bytes;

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
    build_service_calling_plugin_wasm_with_payload(
        service_name,
        method_name,
        &[],
        static_event_response,
    )
}

/// Builds a Component Model v0.2.0 `.wasm` binary that:
/// - In `lifecycle.init`: calls host `cordis:plugin/service@0.2.0#call(service_name, method, payload)`
///   and returns the host service's `result<list<u8>, string>` directly.
pub fn build_service_calling_plugin_wasm_with_payload(
    service_name: &str,
    method_name: &str,
    init_payload: &[u8],
    static_event_response: Option<&[u8]>,
) -> Vec<u8> {
    let svc_hex = escape_wat_bytes(service_name.as_bytes());
    let svc_len = service_name.len();
    let meth_hex = escape_wat_bytes(method_name.as_bytes());
    let meth_len = method_name.len();
    let payload_hex = escape_wat_bytes(init_payload);
    let payload_len = init_payload.len();
    let pages = ((payload_len + 4096) / 65536) + 2;
    let bump_start = (2048 + payload_len + 64).max(4096);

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
  (import "cordis:plugin/service@0.2.0" (instance $svc
    (export "call" (func (param "service-name" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
    (export "has-service" (func (param "service-name" string) (result bool)))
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

  (alias export $svc "call" (func $svc_call))
  (core func $core_svc_call (canon lower (func $svc_call) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory {pages}))
    (import "env" "svc_call" (func $svc_call (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 64) "{svc_hex}")
    (data (i32.const 192) "{meth_hex}")
    (data (i32.const 2048) "{payload_hex}")
    {ev_data}

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (call $svc_call
        (i32.const 64) (i32.const {svc_len})
        (i32.const 192) (i32.const {meth_len})
        (i32.const 2048) (i32.const {payload_len})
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
  (export "cordis:plugin/lifecycle@0.2.0" (instance $lifecycle_inst))
)
"#
    );

    super::parse_v2_component_wat(&wat)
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

    super::parse_v2_component_wat(&wat)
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

    super::parse_v2_component_wat(&wat)
}

/// Encodes a `cordis:plugin/config-schema@0.2.0` `result<option<config-schema>, string>`
/// into a `(data_segments, schema_func_body)` pair for WAT fixtures.
pub fn encode_v2_schema_wat(schema_bytes: &[u8]) -> (String, String) {
    use cordis_package_wasm::{WasmConfigFieldType, WasmConfigSchema, decode_postcard};

    if schema_bytes.is_empty() {
        return (
            String::new(),
            r#"
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.const 256)
            "#
            .to_owned(),
        );
    }

    let Ok(schema) = decode_postcard::<WasmConfigSchema>(schema_bytes) else {
        let err_msg = "invalid config schema";
        let hex = escape_wat_bytes(err_msg.as_bytes());
        let len = err_msg.len();
        return (
            format!(r#"(data (i32.const 1024) "{hex}")"#),
            format!(
                r#"
      (i32.store (i32.const 256) (i32.const 1))
      (i32.store (i32.const 260) (i32.const 1024))
      (i32.store (i32.const 264) (i32.const {len}))
      (i32.const 256)
                "#
            ),
        );
    };

    // Layout: field descriptors at 1024 (12 bytes each), strings right after.
    let mut fields: Vec<_> = schema.fields.iter().collect();
    fields.sort_by_key(|(a, _)| *a);
    let fields_base = 1024usize;
    let fields_len = fields.len();
    let mut str_cursor = fields_base + fields_len * 12;
    let mut desc_buf = Vec::with_capacity(fields_len * 12);
    let mut str_buf = Vec::new();
    for (name, spec) in &fields {
        let name_ptr = str_cursor as u32;
        let name_len = name.len() as u32;
        str_buf.extend_from_slice(name.as_bytes());
        str_cursor += name.len();
        let ty_disc: u8 = match spec.field_type {
            WasmConfigFieldType::String => 0,
            WasmConfigFieldType::Int => 1,
            WasmConfigFieldType::Float => 2,
            WasmConfigFieldType::Number => 3,
            WasmConfigFieldType::Bool => 4,
            WasmConfigFieldType::Array => 5,
            WasmConfigFieldType::Object => 6,
            WasmConfigFieldType::Any => 7,
        };
        desc_buf.extend_from_slice(&name_ptr.to_le_bytes());
        desc_buf.extend_from_slice(&name_len.to_le_bytes());
        desc_buf.push(ty_disc);
        desc_buf.push(u8::from(spec.required));
        desc_buf.extend_from_slice(&[0u8, 0u8]);
    }
    let mut blob = desc_buf;
    blob.extend_from_slice(&str_buf);
    let hex = escape_wat_bytes(&blob);
    let strict_u8 = u8::from(schema.strict);

    (
        format!(r#"(data (i32.const {fields_base}) "{hex}")"#),
        format!(
            r#"
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 1))
      (i32.store (i32.const 264) (i32.const {fields_base}))
      (i32.store (i32.const 268) (i32.const {fields_len}))
      (i32.store8 (i32.const 272) (i32.const {strict_u8}))
      (i32.const 256)
            "#
        ),
    )
}

/// Builds a Component Model `.wasm` binary exporting both `cordis:plugin/lifecycle@0.2.0`
/// and `cordis:plugin/config-schema@0.2.0`, whose `schema()` returns the typed v0.2.0 schema.
pub fn build_schema_plugin_wasm(schema_bytes: &[u8]) -> Vec<u8> {
    let (schema_data, schema_body) = encode_v2_schema_wat(schema_bytes);
    let pages = (schema_bytes.len() / 65536) + 2;

    let wat = format!(
        r#"
(component
  (type $config-field-type' (enum "string-type" "int-type" "float-type" "number-type" "bool-type" "array-type" "object-type" "any-type"))
  (export $config-field-type "config-field-type" (type $config-field-type'))
  (type $config-field-schema' (record (field "name" string) (field "field-type" $config-field-type) (field "required" bool)))
  (export $config-field-schema "config-field-schema" (type $config-field-schema'))
  (type $config-schema' (record (field "fields" (list $config-field-schema)) (field "strict" bool)))
  (export $config-schema "config-schema" (type $config-schema'))

  (core module $mem_mod
    (memory (export "memory") {pages})
    (global $bump (mut i32) (i32.const 8192))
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
    {schema_data}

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
      {schema_body}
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
  (func $lifted_schema (result (result (option $config-schema) (error string)))
    (canon lift (core func $impl_inst "schema") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.2.0" (instance $lifecycle_inst))

  (instance $schema_inst
    (export "schema" (func $lifted_schema))
  )
  (export "cordis:plugin/config-schema@0.2.0" (instance $schema_inst))
)
"#
    );

    super::parse_v2_component_wat(&wat)
}

/// Builds a v0.2.0 Component Model `.wasm` binary that invokes `service.call` during `init`
/// (typically `server.register_route`) with `init_payload` and returns `response` from
/// `lifecycle.on-http-request`.
#[allow(dead_code)]
pub fn build_http_route_plugin_wasm(
    init_payload: &[u8],
    response: &cordis_package_wasm::HttpResponseEnvelope,
) -> Vec<u8> {
    build_http_plugin_wat(
        Some(("server", "register_route", init_payload)),
        Ok(response),
    )
}

/// Builds a v0.2.0 Component Model `.wasm` binary that succeeds in `init` and returns
/// `response` from `lifecycle.on-http-request`.
#[allow(dead_code)]
pub fn build_static_http_plugin_wasm(
    response: &cordis_package_wasm::HttpResponseEnvelope,
) -> Vec<u8> {
    build_http_plugin_wat(None, Ok(response))
}

/// Builds a v0.2.0 Component Model `.wasm` binary that succeeds in `init` and returns
/// `Err(err_msg)` from `lifecycle.on-http-request`.
#[allow(dead_code)]
pub fn build_failing_http_plugin_wasm(err_msg: &str) -> Vec<u8> {
    build_http_plugin_wat(None, Err(err_msg))
}

/// Builds a v0.2.0 Component Model `.wasm` binary that succeeds in `init` and traps
/// (`unreachable`) inside `lifecycle.on-http-request`.
#[allow(dead_code)]
pub fn build_trapping_http_plugin_wasm() -> Vec<u8> {
    let wat = format!(
        r#"
(component
{types}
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
    (func (export "init") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (unreachable)
    )
    (func (export "on-http-request") (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)
      (unreachable)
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
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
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
"#,
        types = super::V2_TYPES_WAT,
    );
    wat::parse_str(&wat).expect("build_trapping_http_plugin_wasm WAT should parse")
}

fn build_http_plugin_wat(
    init_service_call: Option<(&str, &str, &[u8])>,
    http_outcome: Result<&cordis_package_wasm::HttpResponseEnvelope, &str>,
) -> Vec<u8> {
    let (svc_import, svc_alias, svc_env_import, svc_env_export, init_data, init_body) =
        if let Some((service, method, init_payload)) = init_service_call {
            let svc_hex = escape_wat_bytes(service.as_bytes());
            let svc_len = service.len();
            let method_hex = escape_wat_bytes(method.as_bytes());
            let method_len = method.len();
            let payload_hex = escape_wat_bytes(init_payload);
            let payload_len = init_payload.len();
            (
                r#"  (import "cordis:plugin/service@0.2.0" (instance $svc
    (export "call" (func (param "service-name" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))"#,
                r#"  (alias export $svc "call" (func $svc_call))
  (core func $core_svc_call (canon lower (func $svc_call) (memory $memory) (realloc $realloc)))"#,
                r#"    (import "env" "svc_call" (func $svc_call (param i32 i32 i32 i32 i32 i32 i32)))"#,
                r#"      (export "svc_call" (func $core_svc_call))"#,
                format!(
                    "    (data (i32.const 64) \"{svc_hex}\")\n    (data (i32.const 128) \"{method_hex}\")\n    (data (i32.const 1024) \"{payload_hex}\")"
                ),
                format!(
                    r#"      (call $svc_call
        (i32.const 64) (i32.const {svc_len})
        (i32.const 128) (i32.const {method_len})
        (i32.const 1024) (i32.const {payload_len})
        (i32.const 256)
      )
      (i32.const 256)"#
                ),
            )
        } else {
            (
                "",
                "",
                "",
                "",
                String::new(),
                r#"      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)"#
                    .to_owned(),
            )
        };

    let (http_data, http_body) = match http_outcome {
        Ok(response) => {
            let status = response.status;
            let st_hex = escape_wat_bytes(response.status_text.as_bytes());
            let st_len = response.status_text.len();
            let body_hex = escape_wat_bytes(&response.body);
            let body_len = response.body.len();
            let mut hdr_data = String::new();
            let mut hdr_stores = String::new();
            let mut hdr_off = 4096usize;
            let hdr_arr = 3072usize;
            let hdr_count = response.headers.len();
            for (i, (k, v)) in response.headers.iter().enumerate() {
                let kh = escape_wat_bytes(k.as_bytes());
                let vh = escape_wat_bytes(v.as_bytes());
                let k_ptr = hdr_off;
                hdr_data.push_str(&format!("    (data (i32.const {k_ptr}) \"{kh}\")\n"));
                hdr_off += k.len().max(1);
                let v_ptr = hdr_off;
                hdr_data.push_str(&format!("    (data (i32.const {v_ptr}) \"{vh}\")\n"));
                hdr_off += v.len().max(1);
                let slot = hdr_arr + i * 16;
                hdr_stores.push_str(&format!(
                    "      (i32.store (i32.const {slot}) (i32.const {k_ptr}))\n"
                ));
                hdr_stores.push_str(&format!(
                    "      (i32.store (i32.const {}) (i32.const {}))\n",
                    slot + 4,
                    k.len()
                ));
                hdr_stores.push_str(&format!(
                    "      (i32.store (i32.const {}) (i32.const {v_ptr}))\n",
                    slot + 8
                ));
                hdr_stores.push_str(&format!(
                    "      (i32.store (i32.const {}) (i32.const {}))\n",
                    slot + 12,
                    v.len()
                ));
            }
            (
                format!(
                    "    (data (i32.const 2048) \"{st_hex}\")\n    (data (i32.const 8192) \"{body_hex}\")\n{hdr_data}"
                ),
                format!(
                    r#"{hdr_stores}      (i32.store (i32.const 512) (i32.const 0))
      (i32.store16 (i32.const 516) (i32.const {status}))
      (i32.store (i32.const 520) (i32.const 2048))
      (i32.store (i32.const 524) (i32.const {st_len}))
      (i32.store (i32.const 528) (i32.const {hdr_arr}))
      (i32.store (i32.const 532) (i32.const {hdr_count}))
      (i32.store (i32.const 536) (i32.const 8192))
      (i32.store (i32.const 540) (i32.const {body_len}))
      (i32.const 512)"#
                ),
            )
        }
        Err(msg) => {
            let err_hex = escape_wat_bytes(msg.as_bytes());
            let err_len = msg.len();
            (
                format!("    (data (i32.const 2048) \"{err_hex}\")"),
                format!(
                    r#"      (i32.store (i32.const 512) (i32.const 1))
      (i32.store (i32.const 516) (i32.const 2048))
      (i32.store (i32.const 520) (i32.const {err_len}))
      (i32.const 512)"#
                ),
            )
        }
    };

    let wat = format!(
        r#"
(component
{types}
{svc_import}
  (core module $mem_mod
    (memory (export "memory") 4)
    (global $bump (mut i32) (i32.const 16384))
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
{svc_alias}

  (core module $impl_mod
    (import "env" "memory" (memory 4))
{svc_env_import}
{init_data}
{http_data}
    (func (export "init") (param i32 i32) (result i32)
{init_body}
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-http-request") (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)
{http_body}
    )
    (func (export "on-fs-watch") (param i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 512) (i32.const 0))
      (i32.const 512)
    )
    (func (export "on-ssr-head") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 512) (i32.const 0))
      (i32.store (i32.const 516) (i32.const 0))
      (i32.store (i32.const 520) (i32.const 0))
      (i32.const 512)
    )
    (func (export "on-ssr-slot") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 512) (i32.const 0))
      (i32.store (i32.const 516) (i32.const 0))
      (i32.store (i32.const 520) (i32.const 0))
      (i32.const 512)
    )
    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )
  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
{svc_env_export}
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
"#,
        types = super::V2_TYPES_WAT,
    );
    wat::parse_str(&wat).expect("build_http_plugin_wat WAT should parse")
}
