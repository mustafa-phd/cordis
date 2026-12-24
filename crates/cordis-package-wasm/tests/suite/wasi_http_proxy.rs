//! Real compiled WASI 0.2.0 `wasi:http/proxy@0.2.0` component conformance tests.

use cordis_core::Context;
use cordis_integrity::MlDsa65Keypair;
use cordis_package_wasm::{
  CompileOptions, ComponentOptions, WasiHttpIncomingRequestData, WasmComponentWorld, WasmHostError, WasmPluginLoader, WasmPluginObserver, WasmResourceLimits, WasmSource, WasmTrapKind,
  WasmTrustPolicy, sign_wasm_artifact,
};

const WASI_HTTP_TYPES_IMPORT_DECL: &str = r#"
  (import "wasi:io/error@0.2.0" (instance $io-error
    (export "error" (type $e (sub resource)))
  ))
  (alias export $io-error "error" (type $error))

  (import "wasi:io/poll@0.2.0" (instance $io-poll
    (export "pollable" (type $p (sub resource)))
    (export "[method]pollable.ready" (func (param "self" (borrow $p)) (result bool)))
    (export "[method]pollable.block" (func (param "self" (borrow $p))))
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
    (export "[method]output-stream.blocking-write-and-flush" (func (param "self" (borrow $os)) (param "contents" (list u8)) (result (result (error $se)))))
  ))
  (alias export $io-streams "input-stream" (type $input-stream))
  (alias export $io-streams "output-stream" (type $output-stream))

  (import "wasi:http/types@0.2.0" (instance $http-types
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
    (type $he-def (variant (case "invalid-syntax") (case "forbidden") (case "immutable") (case "other" string)))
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
    (export "[method]fields.append" (func (param "self" (borrow $fields)) (param "name" string) (param "value" (list u8)) (result (result (error $he)))))
    (export "[constructor]outgoing-response" (func (param "headers" (own $fields)) (result (own $out-resp))))
    (export "[method]outgoing-response.set-status-code" (func (param "self" (borrow $out-resp)) (param "status-code" u16) (result (result))))
    (export "[method]outgoing-response.body" (func (param "self" (borrow $out-resp)) (result (result (own $out-body)))))
    (export "[method]outgoing-body.write" (func (param "self" (borrow $out-body)) (result (result (own $os)))))
    (export "[static]outgoing-body.finish" (func (param "this" (own $out-body)) (param "trailers" (option (own $fields))) (result (result (error $ec)))))
    (export "[static]response-outparam.set" (func (param "param" (own $resp-out)) (param "response" (result (own $out-resp) (error $ec)))))
    (export "[constructor]outgoing-request" (func (param "headers" (own $fields)) (result (own $out-req))))
    (export "[method]outgoing-request.set-scheme" (func (param "self" (borrow $out-req)) (param "scheme" (option $scheme)) (result (result))))
    (export "[method]outgoing-request.set-authority" (func (param "self" (borrow $out-req)) (param "authority" (option string)) (result (result))))
    (export "[method]outgoing-request.set-path-with-query" (func (param "self" (borrow $out-req)) (param "path-with-query" (option string)) (result (result))))
    (export "[method]future-incoming-response.subscribe" (func (param "self" (borrow $fut-resp)) (result (own $p))))
    (export "[method]future-incoming-response.get" (func (param "self" (borrow $fut-resp)) (result (option (result (result (own $inc-resp) (error $ec)))))))
    (export "[method]incoming-response.status" (func (param "self" (borrow $inc-resp)) (result u16)))
    (export "[method]incoming-response.consume" (func (param "self" (borrow $inc-resp)) (result (result (own $inc-body)))))
    (export "[method]incoming-body.stream" (func (param "self" (borrow $inc-body)) (result (result (own $is)))))
  ))
"#;

/// Builds a real compiled WASI 0.2.0 `wasi:http/proxy@0.2.0` component that sets
/// status `status`, appends `content-type: text/plain` and `x-wasi-http: native-ntex`,
/// writes `body` to `outgoing-body`, finishes it, and calls `response-outparam::set`.
fn build_wasi_http_responder_wasm(status: u16, body: &str) -> Vec<u8> {
  let body_len = body.len();
  let wat = format!(
    r#"(component
  {WASI_HTTP_TYPES_IMPORT_DECL}

  (core module $mem-mod
    (memory (export "memory") 1)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      i32.const 4096)
    (data (i32.const 1024) "content-type")
    (data (i32.const 1040) "text/plain")
    (data (i32.const 1056) "x-wasi-http")
    (data (i32.const 1072) "native-ntex")
    (data (i32.const 1100) "{body}")
  )
  (core instance $mem-inst (instantiate $mem-mod))
  (alias core export $mem-inst "memory" (core memory $mem))
  (alias core export $mem-inst "realloc" (core func $realloc))

  (alias export $http-types "[constructor]fields" (func $fields-new))
  (alias export $http-types "[method]fields.append" (func $fields-append))
  (alias export $http-types "[constructor]outgoing-response" (func $resp-new))
  (alias export $http-types "[method]outgoing-response.set-status-code" (func $resp-set-status))
  (alias export $http-types "[method]outgoing-response.body" (func $resp-body))
  (alias export $http-types "[method]outgoing-body.write" (func $body-write))
  (alias export $http-types "[static]outgoing-body.finish" (func $body-finish))
  (alias export $http-types "[static]response-outparam.set" (func $outparam-set))
  (alias export $io-streams "[method]output-stream.blocking-write-and-flush" (func $stream-write))
  (alias export $io-streams "output-stream" (type $os-ty))

  (core func $c-fields-new (canon lower (func $fields-new)))
  (core func $c-fields-append (canon lower (func $fields-append) (memory $mem) (realloc $realloc)))
  (core func $c-resp-new (canon lower (func $resp-new)))
  (core func $c-resp-set-status (canon lower (func $resp-set-status)))
  (core func $c-resp-body (canon lower (func $resp-body) (memory $mem)))
  (core func $c-body-write (canon lower (func $body-write) (memory $mem)))
  (core func $c-body-finish (canon lower (func $body-finish) (memory $mem) (realloc $realloc)))
  (core func $c-outparam-set (canon lower (func $outparam-set) (memory $mem)))
  (core func $c-stream-write (canon lower (func $stream-write) (memory $mem) (realloc $realloc)))
  (core func $c-stream-drop (canon resource.drop $os-ty))

  (core module $impl
    (import "env" "memory" (memory 1))
    (import "env" "fields-new" (func $fields-new (result i32)))
    (import "env" "fields-append" (func $fields-append (param i32 i32 i32 i32 i32 i32)))
    (import "env" "resp-new" (func $resp-new (param i32) (result i32)))
    (import "env" "resp-set-status" (func $resp-set-status (param i32 i32) (result i32)))
    (import "env" "resp-body" (func $resp-body (param i32 i32)))
    (import "env" "body-write" (func $body-write (param i32 i32)))
    (import "env" "body-finish" (func $body-finish (param i32 i32 i32 i32)))
    (import "env" "outparam-set" (func $outparam-set (param i32 i32 i32 i32 i64 i32 i32 i32 i32)))
    (import "env" "stream-write" (func $stream-write (param i32 i32 i32 i32)))
    (import "env" "stream-drop" (func $stream-drop (param i32)))

    (func (export "handle") (param $req i32) (param $out i32)
      (local $hdrs i32)
      (local $resp i32)
      (local $body i32)
      (local $stream i32)

      (local.set $hdrs (call $fields-new))
      ;; append content-type: text/plain
      (call $fields-append (local.get $hdrs) (i32.const 1024) (i32.const 12) (i32.const 1040) (i32.const 10) (i32.const 2048))
      ;; append x-wasi-http: native-ntex
      (call $fields-append (local.get $hdrs) (i32.const 1056) (i32.const 11) (i32.const 1072) (i32.const 11) (i32.const 2048))

      (local.set $resp (call $resp-new (local.get $hdrs)))
      (drop (call $resp-set-status (local.get $resp) (i32.const {status})))

      ;; body = resp.body()
      (call $resp-body (local.get $resp) (i32.const 2048))
      (local.set $body (i32.load (i32.const 2052)))

      ;; stream = body.write()
      (call $body-write (local.get $body) (i32.const 2048))
      (local.set $stream (i32.load (i32.const 2052)))

      ;; stream.blocking-write-and-flush(body)
      (call $stream-write (local.get $stream) (i32.const 1100) (i32.const {body_len}) (i32.const 2048))
      (call $stream-drop (local.get $stream))

      ;; outgoing-body.finish(body, none)
      (call $body-finish (local.get $body) (i32.const 0) (i32.const 0) (i32.const 2048))

      ;; response-outparam.set(out, ok(resp))
      (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
    )
  )

  (core instance $impl-inst (instantiate $impl
    (with "env" (instance
      (export "memory" (memory $mem))
      (export "fields-new" (func $c-fields-new))
      (export "fields-append" (func $c-fields-append))
      (export "resp-new" (func $c-resp-new))
      (export "resp-set-status" (func $c-resp-set-status))
      (export "resp-body" (func $c-resp-body))
      (export "body-write" (func $c-body-write))
      (export "body-finish" (func $c-body-finish))
      (export "outparam-set" (func $c-outparam-set))
      (export "stream-write" (func $c-stream-write))
      (export "stream-drop" (func $c-stream-drop))
    ))
  ))

  (alias export $http-types "incoming-request" (type $inc-req))
  (alias export $http-types "response-outparam" (type $resp-out))
  (func $lifted-handle (param "request" (own $inc-req)) (param "response-out" (own $resp-out))
    (canon lift (core func $impl-inst "handle"))
  )
  (instance $ih
    (export "incoming-request" (type $inc-req))
    (export "response-outparam" (type $resp-out))
    (export "handle" (func $lifted-handle))
  )
  (export "wasi:http/incoming-handler@0.2.0" (instance $ih))
)"#
  );
  wat::parse_str(&wat).expect("parse wasi:http responder component WAT")
}

/// Builds a WASI 0.2.0 HTTP component that drops `response-outparam` without setting a response.
fn build_wasi_http_dropped_outparam_wasm() -> Vec<u8> {
  let wat = format!(
    r#"(component
  {WASI_HTTP_TYPES_IMPORT_DECL}

  (core module $impl
    (func (export "handle") (param $req i32) (param $out i32))
  )
  (core instance $impl-inst (instantiate $impl))

  (alias export $http-types "incoming-request" (type $inc-req))
  (alias export $http-types "response-outparam" (type $resp-out))
  (func $lifted-handle (param "request" (own $inc-req)) (param "response-out" (own $resp-out))
    (canon lift (core func $impl-inst "handle"))
  )
  (instance $ih
    (export "incoming-request" (type $inc-req))
    (export "response-outparam" (type $resp-out))
    (export "handle" (func $lifted-handle))
  )
  (export "wasi:http/incoming-handler@0.2.0" (instance $ih))
)"#
  );
  wat::parse_str(&wat).expect("parse dropped-outparam WASI HTTP WAT")
}

/// Builds a WASI 0.2.0 HTTP component that spins in an infinite loop to test fuel metering.
fn build_wasi_http_spin_wasm() -> Vec<u8> {
  let wat = format!(
    r#"(component
  {WASI_HTTP_TYPES_IMPORT_DECL}

  (core module $impl
    (func (export "handle") (param $req i32) (param $out i32)
      (loop $spin (br $spin))
    )
  )
  (core instance $impl-inst (instantiate $impl))

  (alias export $http-types "incoming-request" (type $inc-req))
  (alias export $http-types "response-outparam" (type $resp-out))
  (func $lifted-handle (param "request" (own $inc-req)) (param "response-out" (own $resp-out))
    (canon lift (core func $impl-inst "handle"))
  )
  (instance $ih
    (export "incoming-request" (type $inc-req))
    (export "response-outparam" (type $resp-out))
    (export "handle" (func $lifted-handle))
  )
  (export "wasi:http/incoming-handler@0.2.0" (instance $ih))
)"#
  );
  wat::parse_str(&wat).expect("parse spin WASI HTTP WAT")
}

/// Builds a WASI 0.2.0 HTTP component that tests malformed header rejection
/// (`HeaderError::InvalidSyntax` = 0, `HeaderError::Forbidden` = 1) without trapping,
/// and reports the result codes in `x-invalid-err` and `x-forbidden-err` response headers.
fn build_wasi_http_header_validation_wasm() -> Vec<u8> {
  let wat = format!(
    r#"(component
  {WASI_HTTP_TYPES_IMPORT_DECL}

  (core module $mem-mod
    (memory (export "memory") 1)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      i32.const 4096)
    (data (i32.const 1024) "bad\0d\0aname")
    (data (i32.const 1040) "connection")
    (data (i32.const 1056) "keep-alive")
    (data (i32.const 1072) "x-checks")
    (data (i32.const 1088) "ok")
    (data (i32.const 1096) "fail")
  )
  (core instance $mem-inst (instantiate $mem-mod))
  (alias core export $mem-inst "memory" (core memory $mem))
  (alias core export $mem-inst "realloc" (core func $realloc))

  (alias export $http-types "[constructor]fields" (func $fields-new))
  (alias export $http-types "[method]fields.append" (func $fields-append))
  (alias export $http-types "[constructor]outgoing-response" (func $resp-new))
  (alias export $http-types "[static]response-outparam.set" (func $outparam-set))

  (core func $c-fields-new (canon lower (func $fields-new)))
  (core func $c-fields-append (canon lower (func $fields-append) (memory $mem) (realloc $realloc)))
  (core func $c-resp-new (canon lower (func $resp-new)))
  (core func $c-outparam-set (canon lower (func $outparam-set) (memory $mem)))

  (core module $impl
    (import "env" "memory" (memory 1))
    (import "env" "fields-new" (func $fields-new (result i32)))
    (import "env" "fields-append" (func $fields-append (param i32 i32 i32 i32 i32 i32)))
    (import "env" "resp-new" (func $resp-new (param i32) (result i32)))
    (import "env" "outparam-set" (func $outparam-set (param i32 i32 i32 i32 i64 i32 i32 i32 i32)))

    (func (export "handle") (param $req i32) (param $out i32)
      (local $hdrs i32)
      (local $resp i32)
      (local $r1_tag i32)
      (local $r1_err i32)
      (local $r2_tag i32)
      (local $r2_err i32)

      (local.set $hdrs (call $fields-new))
      ;; 1. Malformed header name containing CRLF -> Err(InvalidSyntax = 0)
      (call $fields-append (local.get $hdrs) (i32.const 1024) (i32.const 9) (i32.const 1088) (i32.const 2) (i32.const 2048))
      (local.set $r1_tag (i32.load8_u (i32.const 2048)))
      (local.set $r1_err (i32.load8_u (i32.const 2052)))

      ;; 2. Forbidden header name ("connection") -> Err(Forbidden = 1)
      (call $fields-append (local.get $hdrs) (i32.const 1040) (i32.const 10) (i32.const 1056) (i32.const 10) (i32.const 2048))
      (local.set $r2_tag (i32.load8_u (i32.const 2048)))
      (local.set $r2_err (i32.load8_u (i32.const 2052)))

      ;; If both returned expected error variants (r1: tag=1, err=0; r2: tag=1, err=1), set x-checks: ok
      (if (i32.and
            (i32.and (i32.eq (local.get $r1_tag) (i32.const 1)) (i32.eq (local.get $r1_err) (i32.const 0)))
            (i32.and (i32.eq (local.get $r2_tag) (i32.const 1)) (i32.eq (local.get $r2_err) (i32.const 1))))
        (then
          (call $fields-append (local.get $hdrs) (i32.const 1072) (i32.const 8) (i32.const 1088) (i32.const 2) (i32.const 2048))
        )
        (else
          (call $fields-append (local.get $hdrs) (i32.const 1072) (i32.const 8) (i32.const 1096) (i32.const 4) (i32.const 2048))
        )
      )

      (local.set $resp (call $resp-new (local.get $hdrs)))
      (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
    )
  )

  (core instance $impl-inst (instantiate $impl
    (with "env" (instance
      (export "memory" (memory $mem))
      (export "fields-new" (func $c-fields-new))
      (export "fields-append" (func $c-fields-append))
      (export "resp-new" (func $c-resp-new))
      (export "outparam-set" (func $c-outparam-set))
    ))
  ))

  (alias export $http-types "incoming-request" (type $inc-req))
  (alias export $http-types "response-outparam" (type $resp-out))
  (func $lifted-handle (param "request" (own $inc-req)) (param "response-out" (own $resp-out))
    (canon lift (core func $impl-inst "handle"))
  )
  (instance $ih
    (export "incoming-request" (type $inc-req))
    (export "response-outparam" (type $resp-out))
    (export "handle" (func $lifted-handle))
  )
  (export "wasi:http/incoming-handler@0.2.0" (instance $ih))
)"#
  );
  wat::parse_str(&wat).expect("parse header-validation WASI HTTP WAT")
}

/// Builds a WASI 0.2.0 HTTP component that sends an outbound GET request via
/// `wasi:http/outgoing-handler@0.2.0` to `http://{authority}{path}` and forwards
/// the upstream status & body back to `response-outparam` (or returns the WASI error code).
#[cfg(feature = "bridge-server")]
fn build_wasi_http_outbound_client_wasm(authority: &str, path: &str) -> Vec<u8> {
  let auth_len = authority.len();
  let path_len = path.len();
  let wat = format!(
    r#"(component
  {WASI_HTTP_TYPES_IMPORT_DECL}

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

  (core module $mem-mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 8192))
    (func (export "realloc") (param $old i32) (param $old_sz i32) (param $align i32) (param $new_sz i32) (result i32)
      (local $ptr i32)
      (local.set $ptr (global.get $bump))
      (global.set $bump (i32.add (local.get $ptr) (i32.and (i32.add (local.get $new_sz) (i32.const 15)) (i32.const -16))))
      (local.get $ptr)
    )
    (data (i32.const 1024) "{authority}")
    (data (i32.const 1280) "{path}")
  )
  (core instance $mem-inst (instantiate $mem-mod))
  (alias core export $mem-inst "memory" (core memory $mem))
  (alias core export $mem-inst "realloc" (core func $realloc))

  (alias export $http-types "[constructor]fields" (func $fields-new))
  (alias export $http-types "[constructor]outgoing-request" (func $out-req-new))
  (alias export $http-types "[method]outgoing-request.set-scheme" (func $out-req-set-scheme))
  (alias export $http-types "[method]outgoing-request.set-authority" (func $out-req-set-authority))
  (alias export $http-types "[method]outgoing-request.set-path-with-query" (func $out-req-set-path))
  (alias export $outgoing-handler "handle" (func $oh-handle))
  (alias export $http-types "[method]future-incoming-response.subscribe" (func $fut-sub))
  (alias export $io-poll "[method]pollable.block" (func $poll-block))
  (alias export $http-types "[method]future-incoming-response.get" (func $fut-get))
  (alias export $http-types "[method]incoming-response.status" (func $in-resp-status))
  (alias export $http-types "[method]incoming-response.consume" (func $in-resp-consume))
  (alias export $http-types "[method]incoming-body.stream" (func $in-body-stream))
  (alias export $io-streams "[method]input-stream.blocking-read" (func $in-stream-read))
  (alias export $http-types "[constructor]outgoing-response" (func $resp-new))
  (alias export $http-types "[method]outgoing-response.set-status-code" (func $resp-set-status))
  (alias export $http-types "[method]outgoing-response.body" (func $resp-body))
  (alias export $http-types "[method]outgoing-body.write" (func $body-write))
  (alias export $http-types "[static]outgoing-body.finish" (func $body-finish))
  (alias export $http-types "[static]response-outparam.set" (func $outparam-set))
  (alias export $io-streams "[method]output-stream.blocking-write-and-flush" (func $out-stream-write))
  (alias export $io-streams "output-stream" (type $os-ty))
  (alias export $io-poll "pollable" (type $poll-ty))

  (core func $c-fields-new (canon lower (func $fields-new)))
  (core func $c-out-req-new (canon lower (func $out-req-new)))
  (core func $c-out-req-set-scheme (canon lower (func $out-req-set-scheme) (memory $mem)))
  (core func $c-out-req-set-authority (canon lower (func $out-req-set-authority) (memory $mem)))
  (core func $c-out-req-set-path (canon lower (func $out-req-set-path) (memory $mem)))
  (core func $c-oh-handle (canon lower (func $oh-handle) (memory $mem) (realloc $realloc)))
  (core func $c-fut-sub (canon lower (func $fut-sub)))
  (core func $c-poll-block (canon lower (func $poll-block)))
  (core func $c-poll-drop (canon resource.drop $poll-ty))
  (core func $c-fut-get (canon lower (func $fut-get) (memory $mem) (realloc $realloc)))
  (core func $c-in-resp-status (canon lower (func $in-resp-status)))
  (core func $c-in-resp-consume (canon lower (func $in-resp-consume) (memory $mem)))
  (core func $c-in-body-stream (canon lower (func $in-body-stream) (memory $mem)))
  (core func $c-in-stream-read (canon lower (func $in-stream-read) (memory $mem) (realloc $realloc)))
  (core func $c-resp-new (canon lower (func $resp-new)))
  (core func $c-resp-set-status (canon lower (func $resp-set-status)))
  (core func $c-resp-body (canon lower (func $resp-body) (memory $mem)))
  (core func $c-body-write (canon lower (func $body-write) (memory $mem)))
  (core func $c-body-finish (canon lower (func $body-finish) (memory $mem) (realloc $realloc)))
  (core func $c-outparam-set (canon lower (func $outparam-set) (memory $mem)))
  (core func $c-out-stream-write (canon lower (func $out-stream-write) (memory $mem) (realloc $realloc)))
  (core func $c-out-stream-drop (canon resource.drop $os-ty))

  (core module $impl
    (import "env" "memory" (memory 2))
    (import "env" "fields-new" (func $fields-new (result i32)))
    (import "env" "out-req-new" (func $out-req-new (param i32) (result i32)))
    (import "env" "out-req-set-scheme" (func $out-req-set-scheme (param i32 i32 i32 i32 i32) (result i32)))
    (import "env" "out-req-set-authority" (func $out-req-set-authority (param i32 i32 i32 i32) (result i32)))
    (import "env" "out-req-set-path" (func $out-req-set-path (param i32 i32 i32 i32) (result i32)))
    (import "env" "oh-handle" (func $oh-handle (param i32 i32 i32 i32)))
    (import "env" "fut-sub" (func $fut-sub (param i32) (result i32)))
    (import "env" "poll-block" (func $poll-block (param i32)))
    (import "env" "poll-drop" (func $poll-drop (param i32)))
    (import "env" "fut-get" (func $fut-get (param i32 i32)))
    (import "env" "in-resp-status" (func $in-resp-status (param i32) (result i32)))
    (import "env" "in-resp-consume" (func $in-resp-consume (param i32 i32)))
    (import "env" "in-body-stream" (func $in-body-stream (param i32 i32)))
    (import "env" "in-stream-read" (func $in-stream-read (param i32 i64 i32)))
    (import "env" "resp-new" (func $resp-new (param i32) (result i32)))
    (import "env" "resp-set-status" (func $resp-set-status (param i32 i32) (result i32)))
    (import "env" "resp-body" (func $resp-body (param i32 i32)))
    (import "env" "body-write" (func $body-write (param i32 i32)))
    (import "env" "body-finish" (func $body-finish (param i32 i32 i32 i32)))
    (import "env" "outparam-set" (func $outparam-set (param i32 i32 i32 i32 i64 i32 i32 i32 i32)))
    (import "env" "out-stream-write" (func $out-stream-write (param i32 i32 i32 i32)))
    (import "env" "out-stream-drop" (func $out-stream-drop (param i32)))

    (func (export "handle") (param $req i32) (param $out i32)
      (local $hdrs i32)
      (local $oreq i32)
      (local $fut i32)
      (local $poll i32)
      (local $iresp i32)
      (local $status i32)
      (local $ibody i32)
      (local $istream i32)
      (local $chunk_ptr i32)
      (local $chunk_len i32)
      (local $resp i32)
      (local $obody i32)
      (local $ostream i32)

      (local.set $hdrs (call $fields-new))
      (local.set $oreq (call $out-req-new (local.get $hdrs)))
      ;; set-scheme(Some(HTTP = 0))
      (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
      (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len})))
      (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const {path_len})))

      ;; outgoing-handler::handle(oreq, none) -> retptr=2048
      (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048))
      (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0))
        (then
          ;; Forward error-code discriminant (at 2056) via response-outparam.set(out, Err(code))
          (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2056)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
          (return)
        )
      )
      (local.set $fut (i32.load (i32.const 2056)))

      ;; Block on future-incoming-response
      (local.set $poll (call $fut-sub (local.get $fut)))
      (call $poll-block (local.get $poll))
      (call $poll-drop (local.get $poll))

      ;; fut.get() -> retptr=2048
      ;; Canonical ABI alignment=8 (from error-code's option<u64>):
      ;; option tag @+0 (2048), outer result tag @+8 (2056), inner result tag @+16 (2064), payload @+24 (2072)
      (call $fut-get (local.get $fut) (i32.const 2048))
      (if (i32.ne (i32.load8_u (i32.const 2064)) (i32.const 0))
        (then
          (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2072)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
          (return)
        )
      )
      (local.set $iresp (i32.load (i32.const 2072)))
      (local.set $status (call $in-resp-status (local.get $iresp)))

      (call $in-resp-consume (local.get $iresp) (i32.const 2048))
      (local.set $ibody (i32.load (i32.const 2052)))
      (call $in-body-stream (local.get $ibody) (i32.const 2048))
      (local.set $istream (i32.load (i32.const 2052)))
      (call $in-stream-read (local.get $istream) (i64.const 4096) (i32.const 2048))
      (local.set $chunk_ptr (i32.load (i32.const 2052)))
      (local.set $chunk_len (i32.load (i32.const 2056)))

      ;; Forward upstream status and body into outgoing response
      (local.set $resp (call $resp-new (call $fields-new)))
      (drop (call $resp-set-status (local.get $resp) (local.get $status)))
      (call $resp-body (local.get $resp) (i32.const 2048))
      (local.set $obody (i32.load (i32.const 2052)))
      (call $body-write (local.get $obody) (i32.const 2048))
      (local.set $ostream (i32.load (i32.const 2052)))
      (call $out-stream-write (local.get $ostream) (local.get $chunk_ptr) (local.get $chunk_len) (i32.const 2048))
      (call $out-stream-drop (local.get $ostream))
      (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2048))
      (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
    )
  )

  (core instance $impl-inst (instantiate $impl
    (with "env" (instance
      (export "memory" (memory $mem))
      (export "fields-new" (func $c-fields-new))
      (export "out-req-new" (func $c-out-req-new))
      (export "out-req-set-scheme" (func $c-out-req-set-scheme))
      (export "out-req-set-authority" (func $c-out-req-set-authority))
      (export "out-req-set-path" (func $c-out-req-set-path))
      (export "oh-handle" (func $c-oh-handle))
      (export "fut-sub" (func $c-fut-sub))
      (export "poll-block" (func $c-poll-block))
      (export "poll-drop" (func $c-poll-drop))
      (export "fut-get" (func $c-fut-get))
      (export "in-resp-status" (func $c-in-resp-status))
      (export "in-resp-consume" (func $c-in-resp-consume))
      (export "in-body-stream" (func $c-in-body-stream))
      (export "in-stream-read" (func $c-in-stream-read))
      (export "resp-new" (func $c-resp-new))
      (export "resp-set-status" (func $c-resp-set-status))
      (export "resp-body" (func $c-resp-body))
      (export "body-write" (func $c-body-write))
      (export "body-finish" (func $c-body-finish))
      (export "outparam-set" (func $c-outparam-set))
      (export "out-stream-write" (func $c-out-stream-write))
      (export "out-stream-drop" (func $c-out-stream-drop))
    ))
  ))

  (alias export $http-types "incoming-request" (type $inc-req))
  (alias export $http-types "response-outparam" (type $resp-out))
  (func $lifted-handle (param "request" (own $inc-req)) (param "response-out" (own $resp-out))
    (canon lift (core func $impl-inst "handle"))
  )
  (instance $ih
    (export "incoming-request" (type $inc-req))
    (export "response-outparam" (type $resp-out))
    (export "handle" (func $lifted-handle))
  )
  (export "wasi:http/incoming-handler@0.2.0" (instance $ih))
)"#
  );
  wat::parse_str(&wat).expect("parse outbound-client WASI HTTP WAT")
}

/// Builds a component exporting an unknown world interface (neither cordis:plugin nor wasi:http).
fn build_unknown_world_component_wasm() -> Vec<u8> {
  wat::parse_str(
    r#"(component
  (core module $m (func (export "noop")))
  (core instance $i (instantiate $m))
  (func $f (canon lift (core func $i "noop")))
  (instance $unknown (export "noop" (func $f)))
  (export "acme:unknown/world@0.1.0" (instance $unknown))
)"#,
  )
  .expect("parse unknown world WAT")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_world_detection_and_strict_mldsa65_trust_verification() {
  let bytes = build_wasi_http_responder_wasm(200, "signed-ok");

  // 1. Strict ML-DSA-65 trust policy rejects unsigned WASI HTTP component.
  let strict_loader = WasmPluginLoader::with_defaults().expect("default strict loader");
  let err = strict_loader.compile(WasmSource::bytes("unsigned-http", bytes.clone()), CompileOptions::default()).await.err().expect("unsigned compile should fail");
  assert!(matches!(err, WasmHostError::UnsignedPluginRejected { .. }), "expected UnsignedPluginRejected, got {err:?}");

  // 2. Signed WASI HTTP component passes strict ML-DSA-65 trust verification and detects WasiHttpProxy world in O(1).
  let kp = MlDsa65Keypair::generate().expect("generate ML-DSA-65 keypair");
  let env = sign_wasm_artifact(kp.secret_key(), &bytes, Some("signed-http".to_owned()), None).expect("sign wasi-http component");
  let trusted_loader = WasmPluginLoader::with_defaults().expect("loader").with_trusted_key(kp.public_key().clone());
  let compiled = trusted_loader.compile(WasmSource::bytes("signed-http", bytes), CompileOptions::new().with_envelope(env)).await.expect("compile signed wasi-http component").expect("compiled plugin");
  assert_eq!(compiled.world(), WasmComponentWorld::WasiHttpProxy);

  let ctx = Context::new();
  let observer = WasmPluginObserver::new();
  let comp = trusted_loader.into_component(compiled, ComponentOptions::new().with_observer(observer.clone())).expect("into_component");
  let fiber = ctx.use_component(comp).expect("mount wasi-http component");
  fiber.await_active().await.expect("await active");
  let handle = observer.latest_handle().expect("plugin handle");
  assert_eq!(handle.world(), WasmComponentWorld::WasiHttpProxy);

  let resp = handle
    .handle_wasi_http_request(WasiHttpIncomingRequestData {
      method: "GET".to_owned(),
      scheme: Some("http".to_owned()),
      authority: Some("example.test".to_owned()),
      path_with_query: Some("/hello".to_owned()),
      headers: vec![("accept".to_owned(), b"text/plain".to_vec())],
      body: Vec::new(),
    })
    .await
    .expect("handle wasi-http request");
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"signed-ok");
  assert!(resp.headers.iter().any(|(k, v)| k == "x-wasi-http" && v == b"native-ntex"));

  fiber.dispose().await.expect("dispose");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_unknown_world_rejected_and_malformed_headers_and_dropped_outparam_do_not_panic() {
  let loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  // 1. Unknown world ABI rejection.
  let unknown = build_unknown_world_component_wasm();
  let abi_err = loader.compile(WasmSource::bytes("unknown-world", unknown), CompileOptions::default()).await.err().expect("unknown world should fail");
  assert!(abi_err.to_string().contains("ABI mismatch"), "expected ABI mismatch error, got: {abi_err}");

  // 2. Dropped response-outparam returns clean error without trapping or panicking the host.
  let ctx = Context::new();
  let obs_drop = WasmPluginObserver::new();
  let comp_drop = loader.load_bytes("dropped-outparam", build_wasi_http_dropped_outparam_wasm(), ComponentOptions::new().with_observer(obs_drop.clone())).await.expect("load dropped-outparam");
  let fiber_drop = ctx.use_component(comp_drop).expect("mount");
  fiber_drop.await_active().await.expect("active");
  let h_drop = obs_drop.latest_handle().expect("handle");
  let drop_err = h_drop
    .handle_wasi_http_request(WasiHttpIncomingRequestData {
      method: "GET".to_owned(),
      scheme: Some("http".to_owned()),
      authority: Some("localhost".to_owned()),
      path_with_query: Some("/".to_owned()),
      headers: Vec::new(),
      body: Vec::new(),
    })
    .await
    .unwrap_err();
  assert!(drop_err.to_string().contains("http-response-incomplete") || drop_err.to_string().contains("HttpResponseIncomplete"), "expected incomplete response error, got: {drop_err}");
  fiber_drop.dispose().await.expect("dispose");

  // 3. Malformed headers & forbidden headers return spec-compliant HeaderError variants without trapping.
  let obs_hdr = WasmPluginObserver::new();
  let comp_hdr = loader.load_bytes("hdr-validate", build_wasi_http_header_validation_wasm(), ComponentOptions::new().with_observer(obs_hdr.clone())).await.expect("load hdr-validate");
  let fiber_hdr = ctx.use_component(comp_hdr).expect("mount");
  fiber_hdr.await_active().await.expect("active");
  let h_hdr = obs_hdr.latest_handle().expect("handle");
  let hdr_resp = h_hdr
    .handle_wasi_http_request(WasiHttpIncomingRequestData {
      method: "GET".to_owned(),
      scheme: Some("http".to_owned()),
      authority: Some("localhost".to_owned()),
      path_with_query: Some("/".to_owned()),
      headers: Vec::new(),
      body: Vec::new(),
    })
    .await
    .expect("header validation component should succeed");
  assert_eq!(hdr_resp.status, 200);
  assert!(hdr_resp.headers.iter().any(|(k, v)| k == "x-checks" && v == b"ok"), "expected x-checks: ok, got {:?}", hdr_resp.headers);
  fiber_hdr.dispose().await.expect("dispose");

  // 4. Oversized outgoing response body fails cleanly with body-size limit error without trapping or panicking.
  let small_limits = WasmResourceLimits { max_payload_bytes: 8, ..Default::default() };
  let small_loader = WasmPluginLoader::new(small_limits).expect("small loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let obs_big = WasmPluginObserver::new();
  let comp_big = small_loader
    .load_bytes("oversized-body", build_wasi_http_responder_wasm(200, "this-body-exceeds-eight-bytes"), ComponentOptions::new().with_observer(obs_big.clone()))
    .await
    .expect("load oversized-body");
  let fiber_big = ctx.use_component(comp_big).expect("mount oversized-body");
  fiber_big.await_active().await.expect("active oversized-body");
  let big_err = obs_big
    .latest_handle()
    .expect("big handle")
    .handle_wasi_http_request(WasiHttpIncomingRequestData {
      method: "GET".to_owned(),
      scheme: Some("http".to_owned()),
      authority: Some("localhost".to_owned()),
      path_with_query: Some("/".to_owned()),
      headers: Vec::new(),
      body: Vec::new(),
    })
    .await
    .unwrap_err();
  assert!(big_err.to_string().contains("exceeded maximum allowed") || big_err.to_string().contains("HttpResponseBodySize"), "expected body-size error, got: {big_err}");
  fiber_big.dispose().await.expect("dispose oversized-body");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_fuel_budget_enforced_identically_to_cordis_plugin() {
  let limits = WasmResourceLimits { initial_fuel: Some(50_000), ..Default::default() };
  let loader = WasmPluginLoader::new(limits).expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let ctx = Context::new();
  let obs = WasmPluginObserver::new();
  let comp = loader.load_bytes("spin-http", build_wasi_http_spin_wasm(), ComponentOptions::new().with_observer(obs.clone())).await.expect("load spin");
  let fiber = ctx.use_component(comp).expect("mount");
  fiber.await_active().await.expect("active");
  let handle = obs.latest_handle().expect("handle");
  let err = handle
    .handle_wasi_http_request(WasiHttpIncomingRequestData {
      method: "GET".to_owned(),
      scheme: Some("http".to_owned()),
      authority: Some("localhost".to_owned()),
      path_with_query: Some("/spin".to_owned()),
      headers: Vec::new(),
      body: Vec::new(),
    })
    .await
    .unwrap_err();
  assert!(matches!(err.trap_kind(), Some(WasmTrapKind::OutOfFuel { .. })), "expected OutOfFuel trap, got: {err:?}");
  fiber.dispose().await.expect("dispose");
}

#[cfg(feature = "bridge-server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_serves_through_cordis_server_ntex_and_enforces_outbound_allowlist_and_loopback() {
  use cordis_package_wasm::bridges::WasmHttpBridge;
  use cordis_server::{BodyLimit, Headers, Request, Server, ServerConfig};

  let ctx = Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");
  let bridge = WasmHttpBridge::new(server.clone());

  // 1. Mount standard wasi:http/proxy@0.2.0 responder directly onto cordis-server (ntex).
  let loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let obs = WasmPluginObserver::new();
  let comp = loader.load_bytes("wasi-responder", build_wasi_http_responder_wasm(201, "hello-from-wasi-http-ntex"), ComponentOptions::new().with_observer(obs.clone())).await.expect("load responder");
  let fiber = ctx.use_component(comp).expect("mount");
  fiber.await_active().await.expect("active");
  let handle = obs.latest_handle().expect("handle");

  let _route = bridge.mount_wasi_http_route(&ctx, "GET", "/wasi/hello", handle, 1024 * 1024).expect("mount wasi-http route");
  let resp = server.inject(Request::new("GET", "/wasi/hello?x=1", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(resp.status, 201);
  assert_eq!(resp.headers.get_first("x-wasi-http"), Some("native-ntex"));
  assert_eq!(resp.headers.get_first("content-type"), Some("text/plain"));
  assert_eq!(resp.into_text().await.expect("body text"), "hello-from-wasi-http-ntex");

  // 2. Dropped outparam maps cleanly to 502 Bad Gateway through cordis-server without panicking.
  let obs_bad = WasmPluginObserver::new();
  let comp_bad = loader.load_bytes("wasi-bad", build_wasi_http_dropped_outparam_wasm(), ComponentOptions::new().with_observer(obs_bad.clone())).await.expect("load bad");
  let fiber_bad = ctx.use_component(comp_bad).expect("mount bad");
  fiber_bad.await_active().await.expect("active bad");
  let _bad_route = bridge.mount_wasi_http_route(&ctx, "GET", "/wasi/bad", obs_bad.latest_handle().expect("bad handle"), 1024 * 1024).expect("mount bad route");
  let bad_resp = server.inject(Request::new("GET", "/wasi/bad", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(bad_resp.status, 502);

  // 3. Outbound wasi:http/outgoing-handler@0.2.0:
  //    Start a real local TCP upstream listener to verify allowlist & loopback enforcement.
  let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
  let upstream_addr = upstream_listener.local_addr().expect("local addr");
  let upstream_authority = format!("127.0.0.1:{}", upstream_addr.port());
  let upstream_task = tokio::spawn(async move {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if let Ok((mut sock, _)) = upstream_listener.accept().await {
      let mut buf = [0u8; 1024];
      let _ = sock.read(&mut buf).await;
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nupstream-pong").await;
    }
  });

  let client_wasm = build_wasi_http_outbound_client_wasm(&upstream_authority, "/ping");

  // 3a. Blocked by OutboundHostMatcher allowlist (deny-all by default) BEFORE opening a socket.
  let obs_deny = WasmPluginObserver::new();
  let comp_deny = loader.load_bytes("outbound-deny", client_wasm.clone(), ComponentOptions::new().with_observer(obs_deny.clone())).await.expect("load deny");
  let fiber_deny = ctx.use_component(comp_deny).expect("mount deny");
  fiber_deny.await_active().await.expect("active deny");
  let deny_err = obs_deny
    .latest_handle()
    .expect("deny handle")
    .handle_wasi_http_request(WasiHttpIncomingRequestData {
      method: "GET".to_owned(),
      scheme: Some("http".to_owned()),
      authority: Some("localhost".to_owned()),
      path_with_query: Some("/".to_owned()),
      headers: Vec::new(),
      body: Vec::new(),
    })
    .await
    .unwrap_err();
  assert!(deny_err.to_string().contains("HttpRequestDenied"), "expected HttpRequestDenied for blocked host, got: {deny_err}");

  // 3b. Host is in allowlist, but allow_loopback_http is false -> still blocked with HttpRequestDenied before opening socket.
  let loader_no_loopback =
    WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_outbound_hosts([format!("http://{upstream_authority}")]).expect("allow host");
  let obs_nolb = WasmPluginObserver::new();
  let comp_nolb = loader_no_loopback.load_bytes("outbound-nolb", client_wasm.clone(), ComponentOptions::new().with_observer(obs_nolb.clone())).await.expect("load nolb");
  let fiber_nolb = ctx.use_component(comp_nolb).expect("mount nolb");
  fiber_nolb.await_active().await.expect("active nolb");
  let nolb_err = obs_nolb
    .latest_handle()
    .expect("nolb handle")
    .handle_wasi_http_request(WasiHttpIncomingRequestData {
      method: "GET".to_owned(),
      scheme: Some("http".to_owned()),
      authority: Some("localhost".to_owned()),
      path_with_query: Some("/".to_owned()),
      headers: Vec::new(),
      body: Vec::new(),
    })
    .await
    .unwrap_err();
  assert!(nolb_err.to_string().contains("HttpRequestDenied"), "expected HttpRequestDenied when loopback is blocked, got: {nolb_err}");

  // 3c. Allowed host + allow_loopback_http(true) -> succeeds via cordis-http and returns upstream response!
  let loader_allow = WasmPluginLoader::with_defaults()
    .expect("loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_outbound_hosts([format!("http://{upstream_authority}")])
    .expect("allow host")
    .with_allow_loopback_http(true);
  let obs_ok = WasmPluginObserver::new();
  let comp_ok = loader_allow.load_bytes("outbound-ok", client_wasm, ComponentOptions::new().with_observer(obs_ok.clone())).await.expect("load ok");
  let fiber_ok = ctx.use_component(comp_ok).expect("mount ok");
  fiber_ok.await_active().await.expect("active ok");
  let ok_resp = obs_ok
    .latest_handle()
    .expect("ok handle")
    .handle_wasi_http_request(WasiHttpIncomingRequestData {
      method: "GET".to_owned(),
      scheme: Some("http".to_owned()),
      authority: Some("localhost".to_owned()),
      path_with_query: Some("/".to_owned()),
      headers: Vec::new(),
      body: Vec::new(),
    })
    .await
    .expect("allowed outbound loopback request should succeed");
  assert_eq!(ok_resp.status, 200);
  assert_eq!(ok_resp.body, b"upstream-pong");

  let _ = upstream_task.await;
  fiber_ok.dispose().await.expect("dispose ok");
  fiber_nolb.dispose().await.expect("dispose nolb");
  fiber_deny.dispose().await.expect("dispose deny");
  fiber_bad.dispose().await.expect("dispose bad");
  fiber.dispose().await.expect("dispose responder");
}
