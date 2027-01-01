#![forbid(unsafe_code)]
#![allow(dead_code)]

#[cfg(not(target_arch = "wasm32"))]
mod imp {
  use std::fmt::Write;

  /// Escapes raw bytes into WAT string hex escape sequences (`\xx`).
  pub(crate) fn escape_wat_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
      let _ = write!(out, "\\{b:02x}");
    }
    out
  }

  /// Standard `cordis:plugin/guest@1.0.0` lift & export block assuming `$impl_inst`, `$memory`, `$realloc`.
  pub(crate) const GUEST_LIFTS_AND_EXPORT_WAT: &str = r#"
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

  pub(crate) const REALLOC_WAT: &str = r#"
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32) (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )"#;

  pub(crate) fn mem_mod_wat(pages: usize, bump_start: usize, data: &str) -> String {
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

  pub(crate) const OK_UNIT_WAT: &str = "(i32.store (i32.const 256) (i32.const 0)) (i32.const 256)";
  pub(crate) const OK_EMPTY_BYTES_WAT: &str = "(i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256)";

  /// Declarative specification for compiling a `cordis:plugin/guest@1.0.0` test component.
  pub(crate) struct PluginSpec<'a> {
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

  /// Compiles a `cordis:plugin/guest@1.0.0` component from a `PluginSpec`.
  pub(crate) fn compile_plugin(label: &str, s: PluginSpec<'_>) -> Vec<u8> {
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
        host_exports
          .push_str("\n    (type $level' (enum \"trace\" \"debug\" \"info\" \"warn\" \"error\"))\n    (export \"level\" (type $level (eq $level')))\n    (export \"log\" (func (param \"level\" $level) (param \"message\" string)))");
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

  /// Selects which `cordis:plugin/host@1.0.0` functions a custom guest component imports under `"host"`.
  #[derive(Clone, Copy, Default)]
  pub(crate) struct HostImports {
    pub call: bool,
    pub provide: bool,
    pub emit: bool,
    pub log: bool,
  }

  impl HostImports {
    pub(crate) const NONE: Self = Self { call: false, provide: false, emit: false, log: false };
    pub(crate) const CALL_ONLY: Self = Self { call: true, provide: false, emit: false, log: false };
  }

  /// Builds a Component Model `.wasm` binary implementing `cordis:plugin/guest@1.0.0` with a
  /// raw core module body (`impl_body`) and optional `"host"` imports (`$call`, `$provide`, `$emit`, `$log`).
  pub(crate) fn build_guest_component_wasm(imports: HostImports, init_pages: usize, heap_start: usize, impl_body: &str) -> Vec<u8> {
    let any_host = imports.call || imports.provide || imports.emit || imports.log;

    let mut host_import_block = String::new();
    let mut host_lower_block = String::new();
    let mut impl_host_imports = String::new();
    let mut host_with_exports = String::new();

    if any_host {
      host_import_block.push_str("  (import \"cordis:plugin/host@1.0.0\" (instance $host\n");
      if imports.log {
        host_import_block.push_str("    (type $level (enum \"trace\" \"debug\" \"info\" \"warn\" \"error\"))\n");
        host_import_block.push_str("    (export \"level\" (type $level_t (eq $level)))\n");
        host_import_block.push_str("    (export \"log\" (func $log (param \"level\" $level_t) (param \"message\" string)))\n");
        host_lower_block.push_str("  (alias export $host \"log\" (func $host_log))\n");
        host_lower_block.push_str("  (core func $host_log_lower (canon lower (func $host_log) (memory $memory)))\n");
        impl_host_imports.push_str("    (import \"host\" \"log\" (func $log (param i32 i32 i32)))\n");
        host_with_exports.push_str("      (export \"log\" (func $host_log_lower))\n");
      }
      if imports.emit {
        host_import_block.push_str("    (export \"emit\" (func $emit (param \"topic\" string) (param \"payload\" (list u8)) (result (result u32 (error string)))))\n");
        host_lower_block.push_str("  (alias export $host \"emit\" (func $host_emit))\n");
        host_lower_block.push_str("  (core func $host_emit_lower (canon lower (func $host_emit) (memory $memory) (realloc $realloc)))\n");
        impl_host_imports.push_str("    (import \"host\" \"emit\" (func $emit (param i32 i32 i32 i32 i32)))\n");
        host_with_exports.push_str("      (export \"emit\" (func $host_emit_lower))\n");
      }
      if imports.provide {
        host_import_block.push_str("    (export \"provide\" (func $provide (param \"service\" string) (result (result (error string)))))\n");
        host_lower_block.push_str("  (alias export $host \"provide\" (func $host_provide))\n");
        host_lower_block.push_str("  (core func $host_provide_lower (canon lower (func $host_provide) (memory $memory) (realloc $realloc)))\n");
        impl_host_imports.push_str("    (import \"host\" \"provide\" (func $provide (param i32 i32 i32)))\n");
        host_with_exports.push_str("      (export \"provide\" (func $host_provide_lower))\n");
      }
      if imports.call {
        host_import_block
          .push_str("    (export \"call\" (func $call (param \"service\" string) (param \"method\" string) (param \"payload\" (list u8)) (result (result (list u8) (error string)))))\n");
        host_lower_block.push_str("  (alias export $host \"call\" (func $host_call))\n");
        host_lower_block.push_str("  (core func $host_call_lower (canon lower (func $host_call) (memory $memory) (realloc $realloc)))\n");
        impl_host_imports.push_str("    (import \"host\" \"call\" (func $call (param i32 i32 i32 i32 i32 i32 i32)))\n");
        host_with_exports.push_str("      (export \"call\" (func $host_call_lower))\n");
      }
      host_import_block.push_str("  ))\n");
    }

    let mem_block = mem_mod_wat(init_pages, heap_start, "");
    let host_with_clause = if any_host { format!("    (with \"host\" (instance\n{host_with_exports}    ))\n") } else { String::new() };

    let wat = format!(
      r#"(component
{host_import_block}{mem_block}
{host_lower_block}  (core module $impl_mod
    (import "env" "memory" (memory 1))
{impl_host_imports}{impl_body}
  )
  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance (export "memory" (memory $memory))))
{host_with_clause}  ))
{GUEST_LIFTS_AND_EXPORT_WAT}
)"#
    );

    wat::parse_str(&wat).expect("valid guest component WAT")
  }

  /// Builds a Component Model `.wasm` binary that executes each `(service, method, payload)` host
  /// `$call` during `apply` (optionally propagating the first error) and returns `on_call_bytes`
  /// from `on-call`.
  pub(crate) fn build_apply_calls_wasm(calls: &[(&str, &str, &[u8])], on_call_bytes: &[u8], propagate_apply_err: bool) -> Vec<u8> {
    let mut data_segs = String::new();
    let mut apply_calls = String::new();
    let mut off = 512usize;
    let align16 = |x: usize| (x + 15) & !15;
    for &(svc, method, payload) in calls {
      let svc_off = off;
      off = align16(off + svc.len().max(1));
      let m_off = off;
      off = align16(off + method.len().max(1));
      let p_off = off;
      off = align16(off + payload.len().max(1));
      let _ = writeln!(data_segs, "    (data (i32.const {svc_off}) \"{}\")", escape_wat_bytes(svc.as_bytes()));
      let _ = writeln!(data_segs, "    (data (i32.const {m_off}) \"{}\")", escape_wat_bytes(method.as_bytes()));
      if !payload.is_empty() {
        let _ = writeln!(data_segs, "    (data (i32.const {p_off}) \"{}\")", escape_wat_bytes(payload));
      }
      let _ = writeln!(
        apply_calls,
        "      (call $call (i32.const {svc_off}) (i32.const {}) (i32.const {m_off}) (i32.const {}) (i32.const {p_off}) (i32.const {}) (i32.const 128))",
        svc.len(),
        method.len(),
        payload.len()
      );
      if propagate_apply_err {
        apply_calls.push_str(
          "      (if (i32.ne (i32.load8_u (i32.const 128)) (i32.const 0)) (then (i32.store (i32.const 256) (i32.const 1)) (i32.store (i32.const 260) (i32.load (i32.const 132))) (i32.store (i32.const 264) (i32.load (i32.const 136))) (return (i32.const 256))))\n",
        );
      }
    }
    let resp_off = off;
    let resp_len = on_call_bytes.len();
    if resp_len > 0 {
      let _ = writeln!(data_segs, "    (data (i32.const {resp_off}) \"{}\")", escape_wat_bytes(on_call_bytes));
      off = align16(off + resp_len);
    }
    let heap_start = align16(off.max(4096) + 64);
    let init_pages = (heap_start + 65536).div_ceil(65536);
    let imports = if calls.is_empty() { HostImports::NONE } else { HostImports::CALL_ONLY };
    let body = format!(
      r#"{data_segs}    (func (export "apply") (param i32 i32) (result i32)
{apply_calls}      {OK_UNIT_WAT}
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      {OK_UNIT_WAT}
    )
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const {resp_off}))
      (i32.store (i32.const 264) (i32.const {resp_len}))
      (i32.const 256)
    )
    (func (export "dispose"))"#
    );
    build_guest_component_wasm(imports, init_pages, heap_start, &body)
  }

  /// Builds a minimal Component Model `.wasm` binary embedding `tag_bytes` and returning `call_bytes` from `on-call`.
  pub(crate) fn build_static_plugin_wasm(tag_bytes: &[u8], call_bytes: &[u8]) -> Vec<u8> {
    let call_off = 512 + tag_bytes.len() + 64;
    let pages = ((call_off + call_bytes.len() + 4096) / 65536) + 2;
    let bump_start = (call_off + call_bytes.len() + 64).max(4096);
    let defs = format!(r#"(data (i32.const 512) "{}") (data (i32.const {call_off}) "{}")"#, escape_wat_bytes(tag_bytes), escape_wat_bytes(call_bytes));
    let on_call = format!("(i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const {call_off})) (i32.store (i32.const 264) (i32.const {})) (i32.const 256)", call_bytes.len());
    compile_plugin("build_static_plugin_wasm", PluginSpec { pages, bump_start, defs: &defs, on_call: &on_call, ..Default::default() })
  }

  // ---------------------------------------------------------------------------
  // Parameterized WASI HTTP 0.2.0 component WAT builder
  // ---------------------------------------------------------------------------

  pub(crate) const WASI_HTTP_TYPES_IMPORT_DECL: &str = r#"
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

  pub(crate) struct WasiHttpWatSpec<'a> {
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

  fn wasi_http_binding_spec(name: &str) -> (&'static str, &'static str, &'static str) {
    match name {
      "fields-new" => (r#"(alias export $http-types "[constructor]fields" (func $fields-new))"#, "(canon lower (func $fields-new))", "(result i32)"),
      "fields-drop" => (r#"(alias export $http-types "fields" (type $fields-ty))"#, "(canon resource.drop $fields-ty)", "(param i32)"),
      "fields-has" => (r#"(alias export $http-types "[method]fields.has" (func $fields-has))"#, "(canon lower (func $fields-has) (memory $memory))", "(param i32 i32 i32) (result i32)"),
      "fields-clone" => (r#"(alias export $http-types "[method]fields.clone" (func $fields-clone))"#, "(canon lower (func $fields-clone))", "(param i32) (result i32)"),
      "fields-append" => (r#"(alias export $http-types "[method]fields.append" (func $fields-append))"#, "(canon lower (func $fields-append) (memory $memory))", "(param i32 i32 i32 i32 i32 i32)"),
      "resp-new" => (r#"(alias export $http-types "[constructor]outgoing-response" (func $resp-new))"#, "(canon lower (func $resp-new))", "(param i32) (result i32)"),
      "resp-set-status" => {
        (r#"(alias export $http-types "[method]outgoing-response.set-status-code" (func $resp-set-status))"#, "(canon lower (func $resp-set-status))", "(param i32 i32) (result i32)")
      }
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
        r#"(alias export $io-streams "[method]output-stream.check-write" (func $stream-check-write))"#, "(canon lower (func $stream-check-write) (memory $memory) (realloc $realloc))",
        "(param i32 i32)",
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

  pub(crate) fn compile_wasi_http_component(label: &str, s: WasiHttpWatSpec<'_>) -> Vec<u8> {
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
      let _ = write!(core_imports, "\n    (import \"env\" \"memory\" (memory {}))", s.pages);
      env_exports.push_str("\n      (export \"memory\" (memory $memory))");
    }
    for &name in s.imports {
      let (alias, lower, sig) = wasi_http_binding_spec(name);
      if !alias.is_empty() {
        let _ = write!(aliases, "\n  {alias}");
      }
      let _ = write!(lowers, "\n  (core func $c-{name} {lower})");
      let _ = write!(core_imports, "\n    (import \"env\" \"{name}\" (func ${name} {sig}))");
      let _ = write!(env_exports, "\n      (export \"{name}\" (func $c-{name}))");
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

  /// Builds a `wasi:http/incoming-handler@0.2.0` component returning `status`, `content-type: text/plain`
  /// (unless `extra_headers` already sets `content-type`), any `extra_headers`, and `body`.
  pub(crate) fn build_wasi_http_responder_wasm(status: u16, body: &str, extra_headers: &[(&str, &str)]) -> Vec<u8> {
    let has_content_type = extra_headers.iter().any(|&(k, _)| k.eq_ignore_ascii_case("content-type"));
    let (mut data, mut header_appends, mut off) = if has_content_type {
      (String::new(), String::new(), 1024usize)
    } else {
      (
        String::from(r#"(data (i32.const 1024) "content-type") (data (i32.const 1040) "text/plain")"#),
        String::from("\n      (call $fields-append (local.get $hdrs) (i32.const 1024) (i32.const 12) (i32.const 1040) (i32.const 10) (i32.const 2048))"),
        1056usize,
      )
    };
    let align16 = |x: usize| (x + 15) & !15;
    for &(k, v) in extra_headers {
      let k_off = off;
      off = align16(off + k.len().max(1));
      let v_off = off;
      off = align16(off + v.len().max(1));
      let _ = write!(data, "\n      (data (i32.const {k_off}) \"{}\") (data (i32.const {v_off}) \"{}\")", escape_wat_bytes(k.as_bytes()), escape_wat_bytes(v.as_bytes()));
      let _ = write!(header_appends, "\n      (call $fields-append (local.get $hdrs) (i32.const {k_off}) (i32.const {}) (i32.const {v_off}) (i32.const {}) (i32.const 2048))", k.len(), v.len());
    }
    let body_off = off.max(1100);
    let _ = write!(data, "\n      (data (i32.const {body_off}) \"{}\")", escape_wat_bytes(body.as_bytes()));
    let bump_start = align16((body_off + body.len() + 64).max(4096));
    let pages = (bump_start + 65536).div_ceil(65536);
    let handle = format!(
      r#"(local $hdrs i32) (local $resp i32) (local $body i32) (local $stream i32)
      (local.set $hdrs (call $fields-new)){header_appends}
      (local.set $resp (call $resp-new (local.get $hdrs)))
      (drop (call $resp-set-status (local.get $resp) (i32.const {status})))
      (call $resp-body (local.get $resp) (i32.const 2048))
      (local.set $body (i32.load (i32.const 2052)))
      (call $body-write (local.get $body) (i32.const 2048))
      (local.set $stream (i32.load (i32.const 2052)))
      (call $stream-write (local.get $stream) (i32.const {body_off}) (i32.const {}) (i32.const 2048))
      (call $stream-drop (local.get $stream))
      (call $body-finish (local.get $body) (i32.const 0) (i32.const 0) (i32.const 2048))
      (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      body.len()
    );
    compile_wasi_http_component(
      "wasi:http responder",
      WasiHttpWatSpec {
        pages,
        bump_start,
        data: &data,
        imports: &["fields-new", "fields-append", "resp-new", "resp-set-status", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write", "stream-drop"],
        body: &handle,
        ..Default::default()
      },
    )
  }

  // ---------------------------------------------------------------------------
  // Parameterized WASI cloud (keyvalue / logging) component WAT builder
  // ---------------------------------------------------------------------------

  pub(crate) const WASI_LOGGING_IMPORT_DECL: &str = r#"
  (import "wasi:logging/logging@0.1.0-draft" (instance $log
    (type $lvl (enum "trace" "debug" "info" "warn" "error" "critical"))
    (export "level" (type $lvl-t (eq $lvl)))
    (export "log" (func (param "level" $lvl-t) (param "context" string) (param "message" string)))
  ))"#;

  #[derive(Default)]
  pub(crate) struct WasiKvWatSpec<'a> {
    pub data: &'a str,
    pub with_atomics: bool,
    pub with_get: bool,
    pub with_drop_bucket: bool,
    pub with_logging: bool,
    pub impl_body: &'a str,
  }

  pub(crate) fn compile_wasi_kv_component(label: &str, spec: WasiKvWatSpec<'_>) -> Vec<u8> {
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

  /// Imports `wasi:io/error@0.2.0` and aliases `$error`.
  pub(crate) const WAT_IO_ERROR: &str = r#"
  (import "wasi:io/error@0.2.0" (instance $io_err
    (export "error" (type (sub resource)))
  ))
  (alias export $io_err "error" (type $error))
"#;

  /// Imports `wasi:io/poll@0.2.0` and aliases `$pollable`.
  pub(crate) const WAT_IO_POLL: &str = r#"
  (import "wasi:io/poll@0.2.0" (instance $poll
    (export "pollable" (type (sub resource)))
  ))
  (alias export $poll "pollable" (type $pollable))
"#;

  /// Imports `wasi:io/streams@0.2.0` with `output-stream` + `blocking-write-and-flush`
  /// (requires `$error` in outer scope) and aliases `$out_stream`.
  pub(crate) const WAT_STREAMS_OUT_BWF: &str = r#"
  (import "wasi:io/streams@0.2.0" (instance $streams
    (alias outer 1 $error (type $se))
    (type $serr_def (variant (case "last-operation-failed" (own $se)) (case "closed")))
    (export "stream-error" (type $serr (eq $serr_def)))
    (export "output-stream" (type $os_self (sub resource)))
    (export "[method]output-stream.blocking-write-and-flush" (func
      (param "self" (borrow $os_self))
      (param "contents" (list u8))
      (result (result (error $serr)))))
  ))
  (alias export $streams "output-stream" (type $out_stream))
"#;

  /// Imports `wasi:cli/stdin@0.2.0` (requires `$in_stream` in outer scope).
  pub(crate) const WAT_CLI_STDIN: &str = r#"
  (import "wasi:cli/stdin@0.2.0" (instance $stdin
    (alias outer 1 $in_stream (type $is))
    (export "get-stdin" (func (result (own $is))))
  ))
"#;

  /// Imports `wasi:cli/stdout@0.2.0` (requires `$out_stream` in outer scope).
  pub(crate) const WAT_CLI_STDOUT: &str = r#"
  (import "wasi:cli/stdout@0.2.0" (instance $stdout
    (alias outer 1 $out_stream (type $os))
    (export "get-stdout" (func (result (own $os))))
  ))
"#;

  /// Imports `wasi:cli/stderr@0.2.0` (requires `$out_stream` in outer scope).
  pub(crate) const WAT_CLI_STDERR: &str = r#"
  (import "wasi:cli/stderr@0.2.0" (instance $stderr
    (alias outer 1 $out_stream (type $es))
    (export "get-stderr" (func (result (own $es))))
  ))
"#;

  /// Imports `wasi:cli/stdout@0.2.0` referencing `$output-stream` (for WASI HTTP proxy WAT harnesses).
  pub(crate) const WAT_HTTP_CLI_STDOUT: &str = r#"(import "wasi:cli/stdout@0.2.0" (instance $cli-stdout (alias outer 1 $output-stream (type $os-outer)) (export "output-stream" (type $os (eq $os-outer))) (export "get-stdout" (func (result (own $os)))) ))"#;

  /// Imports `wasi:cli/stderr@0.2.0` referencing `$output-stream` (for WASI HTTP proxy WAT harnesses).
  pub(crate) const WAT_HTTP_CLI_STDERR: &str = r#"(import "wasi:cli/stderr@0.2.0" (instance $cli-stderr (alias outer 1 $output-stream (type $os-outer)) (export "output-stream" (type $os (eq $os-outer))) (export "get-stderr" (func (result (own $os)))) ))"#;

  /// Exports `wasi:cli/run@0.2.0` lifting core function `$i "run"`.
  pub(crate) const WAT_CLI_RUN_EXPORT: &str = r#"
  (func $run (result (result)) (canon lift (core func $i "run")))
  (instance $cli_run (export "run" (func $run)))
  (export "wasi:cli/run@0.2.0" (instance $cli_run))
"#;

  /// Imports `wasi:http/types@0.2.0` as `$http-types` with `fields`, `request-options`,
  /// `incoming-request`, `response-outparam`, and header/field methods for lightweight HTTP tests.
  pub(crate) const WAT_HTTP_TYPES_FIELDS_IMPORT: &str = r#"
  (import "wasi:http/types@0.2.0" (instance $http-types
    (type $hdr-err-def (variant (case "invalid-syntax") (case "forbidden") (case "immutable")))
    (export "header-error" (type $hdr-err (eq $hdr-err-def)))
    (export "fields" (type $fields (sub resource)))
    (export "request-options" (type $req-opts (sub resource)))
    (export "incoming-request" (type $inc-req (sub resource)))
    (export "response-outparam" (type $resp-out (sub resource)))
    (export "[constructor]fields" (func (result (own $fields))))
    (export "[constructor]request-options" (func (result (own $req-opts))))
    (export "[static]fields.from-list" (func (param "entries" (list (tuple string (list u8)))) (result (result (own $fields) (error $hdr-err)))))
    (export "[method]fields.set" (func (param "self" (borrow $fields)) (param "name" string) (param "value" (list (list u8))) (result (result (error $hdr-err)))))
    (export "[method]fields.append" (func (param "self" (borrow $fields)) (param "name" string) (param "value" (list u8)) (result (result (error $hdr-err)))))
    (export "[method]fields.entries" (func (param "self" (borrow $fields)) (result (list (tuple string (list u8))))))
    (export "[method]incoming-request.headers" (func (param "self" (borrow $inc-req)) (result (own $fields))))
  ))
"#;

  /// Exports `wasi:http/incoming-handler@0.2.0` lifting `$impl_inst "handle"` (requires `$http-types`).
  pub(crate) const WAT_HTTP_INCOMING_HANDLER_EXPORT: &str = WASI_HTTP_INCOMING_EXPORT_WAT;

  /// Builds a `wasi:otel/tracing@0.2.0-rc.2` WAT instance import, either defining `datetime`,
  /// `key-value`, and `instrumentation-scope` inline (`shared_types = None`) or aliasing outer
  /// `(dt, kv, scope)` types (`shared_types = Some(...)`).
  pub(crate) fn wat_otel_tracing_import(instance_name: &str, shared_types: Option<(&str, &str, &str)>, with_outer_and_start: bool) -> String {
    let type_preamble = match shared_types {
      Some((dt, kv, scope)) => format!("    (alias outer 1 {dt} (type $tdt))\n    (alias outer 1 {kv} (type $tkv))\n    (alias outer 1 {scope} (type $tscope))"),
      None => concat!(
        "    (type $dt-def (record (field \"seconds\" u64) (field \"nanoseconds\" u32)))\n", "    (export \"datetime\" (type $tdt (eq $dt-def)))\n",
        "    (type $kv-def (record (field \"key\" string) (field \"value\" string)))\n", "    (export \"key-value\" (type $tkv (eq $kv-def)))\n",
        "    (type $scope-def (record (field \"name\" string) (field \"version\" (option string)) (field \"schema-url\" (option string)) (field \"attributes\" (list $tkv))))\n",
        "    (export \"instrumentation-scope\" (type $tscope (eq $scope-def)))",
      )
      .to_owned(),
    };
    let extra_funcs = if with_outer_and_start { "\n    (export \"outer-span-context\" (func (result $ctx)))\n    (export \"on-start\" (func (param \"context\" $ctx)))" } else { "" };
    format!(
      r#"
  (import "wasi:otel/tracing@0.2.0-rc.2" (instance {instance_name}
{type_preamble}
    (type $flags-def (flags "sampled"))
    (export "trace-flags" (type $flags (eq $flags-def)))
    (type $ctx-def (record (field "trace-id" string) (field "span-id" string) (field "trace-flags" $flags) (field "is-remote" bool) (field "trace-state" (list (tuple string string)))))
    (export "span-context" (type $ctx (eq $ctx-def)))
    (type $kind-def (enum "client" "server" "producer" "consumer" "internal"))
    (export "span-kind" (type $kind (eq $kind-def)))
    (type $ev-def (record (field "name" string) (field "time" $tdt) (field "attributes" (list $tkv))))
    (export "event" (type $ev (eq $ev-def)))
    (type $link-def (record (field "span-context" $ctx) (field "attributes" (list $tkv))))
    (export "link" (type $link (eq $link-def)))
    (type $status-def (variant (case "unset") (case "ok") (case "error" string)))
    (export "status" (type $status (eq $status-def)))
    (type $sd-def (record
      (field "name" string) (field "span-context" $ctx) (field "parent-span-id" string) (field "span-kind" $kind)
      (field "start-time" $tdt) (field "end-time" $tdt) (field "attributes" (list $tkv)) (field "events" (list $ev))
      (field "links" (list $link)) (field "status" $status) (field "instrumentation-scope" $tscope)
      (field "dropped-attributes" u32) (field "dropped-events" u32) (field "dropped-links" u32)
    ))
    (export "span-data" (type $sd (eq $sd-def))){extra_funcs}
    (export "on-end" (func (param "span-data" $sd)))
  ))
"#
    )
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(unused_imports)]
pub(crate) use imp::{
  GUEST_LIFTS_AND_EXPORT_WAT, HostImports, OK_EMPTY_BYTES_WAT, OK_UNIT_WAT, PluginSpec, REALLOC_WAT, WASI_HTTP_TYPES_IMPORT_DECL, WASI_LOGGING_IMPORT_DECL, WAT_CLI_RUN_EXPORT, WAT_CLI_STDERR,
  WAT_CLI_STDIN, WAT_CLI_STDOUT, WAT_HTTP_CLI_STDERR, WAT_HTTP_CLI_STDOUT, WAT_HTTP_INCOMING_HANDLER_EXPORT, WAT_HTTP_TYPES_FIELDS_IMPORT, WAT_IO_ERROR, WAT_IO_POLL, WAT_STREAMS_OUT_BWF,
  WasiHttpWatSpec, WasiKvWatSpec, build_apply_calls_wasm, build_guest_component_wasm, build_static_plugin_wasm, build_wasi_http_responder_wasm, compile_plugin, compile_wasi_http_component,
  compile_wasi_kv_component, escape_wat_bytes, mem_mod_wat, wat_otel_tracing_import,
};
