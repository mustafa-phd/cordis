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
    (export "[method]incoming-request.scheme" (func (param "self" (borrow $inc-req)) (result (option $scheme))))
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

/// Builds a WASI HTTP component that allocates `count` `fields` handles without dropping them
/// to verify bounded `ResourceTable` enforcement (traps instead of aliasing handle 0).
fn build_wasi_http_table_exhaust_wasm(count: u32) -> Vec<u8> {
  let wat = format!(
    r#"(component
  {WASI_HTTP_TYPES_IMPORT_DECL}

  (alias export $http-types "[constructor]fields" (func $fields-new))
  (core func $c-fields-new (canon lower (func $fields-new)))

  (core module $impl
    (import "env" "fields-new" (func $fields-new (result i32)))
    (func (export "handle") (param $req i32) (param $out i32)
      (local $i i32)
      (loop $alloc
        (drop (call $fields-new))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $alloc (i32.lt_u (local.get $i) (i32.const {count})))
      )
    )
  )
  (core instance $impl-inst (instantiate $impl (with "env" (instance (export "fields-new" (func $c-fields-new))))))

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
  wat::parse_str(&wat).expect("parse table-exhaust WASI HTTP WAT")
}

/// Builds a WASI HTTP component that writes to `outgoing-response.body()` and drops it WITHOUT
/// calling `outgoing-body.finish()` to verify silent drop truncation is rejected.
fn build_wasi_http_drop_body_without_finish_wasm() -> Vec<u8> {
  let wat = format!(
    r#"(component
  {WASI_HTTP_TYPES_IMPORT_DECL}

  (core module $mem-mod
    (memory (export "memory") 1)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32) i32.const 4096)
    (data (i32.const 1024) "partial")
  )
  (core instance $mem-inst (instantiate $mem-mod))
  (alias core export $mem-inst "memory" (core memory $mem))
  (alias core export $mem-inst "realloc" (core func $realloc))

  (alias export $http-types "[constructor]fields" (func $fields-new))
  (alias export $http-types "[constructor]outgoing-response" (func $resp-new))
  (alias export $http-types "[method]outgoing-response.body" (func $resp-body))
  (alias export $http-types "[method]outgoing-body.write" (func $body-write))
  (alias export $http-types "[static]response-outparam.set" (func $outparam-set))
  (alias export $io-streams "[method]output-stream.blocking-write-and-flush" (func $stream-write))
  (alias export $io-streams "output-stream" (type $os-ty))
  (alias export $http-types "outgoing-body" (type $ob-ty))

  (core func $c-fields-new (canon lower (func $fields-new)))
  (core func $c-resp-new (canon lower (func $resp-new)))
  (core func $c-resp-body (canon lower (func $resp-body) (memory $mem)))
  (core func $c-body-write (canon lower (func $body-write) (memory $mem)))
  (core func $c-outparam-set (canon lower (func $outparam-set) (memory $mem)))
  (core func $c-stream-write (canon lower (func $stream-write) (memory $mem) (realloc $realloc)))
  (core func $c-stream-drop (canon resource.drop $os-ty))
  (core func $c-body-drop (canon resource.drop $ob-ty))

  (core module $impl
    (import "env" "memory" (memory 1))
    (import "env" "fields-new" (func $fields-new (result i32)))
    (import "env" "resp-new" (func $resp-new (param i32) (result i32)))
    (import "env" "resp-body" (func $resp-body (param i32 i32)))
    (import "env" "body-write" (func $body-write (param i32 i32)))
    (import "env" "outparam-set" (func $outparam-set (param i32 i32 i32 i32 i64 i32 i32 i32 i32)))
    (import "env" "stream-write" (func $stream-write (param i32 i32 i32 i32)))
    (import "env" "stream-drop" (func $stream-drop (param i32)))
    (import "env" "body-drop" (func $body-drop (param i32)))

    (func (export "handle") (param $req i32) (param $out i32)
      (local $resp i32)
      (local $body i32)
      (local $stream i32)
      (local.set $resp (call $resp-new (call $fields-new)))
      (call $resp-body (local.get $resp) (i32.const 2048))
      (local.set $body (i32.load (i32.const 2052)))
      (call $body-write (local.get $body) (i32.const 2048))
      (local.set $stream (i32.load (i32.const 2052)))
      (call $stream-write (local.get $stream) (i32.const 1024) (i32.const 7) (i32.const 2048))
      (call $stream-drop (local.get $stream))
      ;; Deliberately drop outgoing-body without calling finish()
      (call $body-drop (local.get $body))
      (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
    )
  )
  (core instance $impl-inst (instantiate $impl
    (with "env" (instance
      (export "memory" (memory $mem))
      (export "fields-new" (func $c-fields-new))
      (export "resp-new" (func $c-resp-new))
      (export "resp-body" (func $c-resp-body))
      (export "body-write" (func $c-body-write))
      (export "outparam-set" (func $c-outparam-set))
      (export "stream-write" (func $c-stream-write))
      (export "stream-drop" (func $c-stream-drop))
      (export "body-drop" (func $c-body-drop))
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
  wat::parse_str(&wat).expect("parse drop-body-without-finish WAT")
}

/// Builds a WASI HTTP component that checks `fields.append("host", ...)` returns `HeaderError::Forbidden`
/// and echoes `incoming-request.scheme()` as `x-scheme` header (`http` or `https`).
#[cfg(feature = "bridge-server")]
fn build_wasi_http_host_and_scheme_check_wasm() -> Vec<u8> {
  let wat = format!(
    r#"(component
  {WASI_HTTP_TYPES_IMPORT_DECL}

  (core module $mem-mod
    (memory (export "memory") 1)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32) i32.const 4096)
    (data (i32.const 1024) "host")
    (data (i32.const 1040) "evil.internal")
    (data (i32.const 1064) "x-host-blocked")
    (data (i32.const 1088) "yes")
    (data (i32.const 1096) "no")
    (data (i32.const 1104) "x-scheme")
    (data (i32.const 1120) "http")
    (data (i32.const 1128) "https")
    (data (i32.const 1136) "other")
  )
  (core instance $mem-inst (instantiate $mem-mod))
  (alias core export $mem-inst "memory" (core memory $mem))
  (alias core export $mem-inst "realloc" (core func $realloc))

  (alias export $http-types "[constructor]fields" (func $fields-new))
  (alias export $http-types "[method]fields.append" (func $fields-append))
  (alias export $http-types "[constructor]outgoing-response" (func $resp-new))
  (alias export $http-types "[static]response-outparam.set" (func $outparam-set))
  (alias export $http-types "[method]incoming-request.scheme" (func $req-scheme))

  (core func $c-fields-new (canon lower (func $fields-new)))
  (core func $c-fields-append (canon lower (func $fields-append) (memory $mem) (realloc $realloc)))
  (core func $c-resp-new (canon lower (func $resp-new)))
  (core func $c-outparam-set (canon lower (func $outparam-set) (memory $mem)))
  (core func $c-req-scheme (canon lower (func $req-scheme) (memory $mem) (realloc $realloc)))

  (core module $impl
    (import "env" "memory" (memory 1))
    (import "env" "fields-new" (func $fields-new (result i32)))
    (import "env" "fields-append" (func $fields-append (param i32 i32 i32 i32 i32 i32)))
    (import "env" "resp-new" (func $resp-new (param i32) (result i32)))
    (import "env" "outparam-set" (func $outparam-set (param i32 i32 i32 i32 i64 i32 i32 i32 i32)))
    (import "env" "req-scheme" (func $req-scheme (param i32 i32)))

    (func (export "handle") (param $req i32) (param $out i32)
      (local $hdrs i32)
      (local $resp i32)
      (local $tag i32)
      (local $err i32)
      (local $has_scheme i32)
      (local $scheme_tag i32)

      (local.set $hdrs (call $fields-new))
      ;; Attempt to append forbidden "host" header -> Err(Forbidden = 1)
      (call $fields-append (local.get $hdrs) (i32.const 1024) (i32.const 4) (i32.const 1040) (i32.const 13) (i32.const 2048))
      (local.set $tag (i32.load8_u (i32.const 2048)))
      (local.set $err (i32.load8_u (i32.const 2052)))
      (if (i32.and (i32.eq (local.get $tag) (i32.const 1)) (i32.eq (local.get $err) (i32.const 1)))
        (then (call $fields-append (local.get $hdrs) (i32.const 1064) (i32.const 14) (i32.const 1088) (i32.const 3) (i32.const 2048)))
        (else (call $fields-append (local.get $hdrs) (i32.const 1064) (i32.const 14) (i32.const 1096) (i32.const 2) (i32.const 2048)))
      )

      ;; Inspect incoming-request.scheme()
      (call $req-scheme (local.get $req) (i32.const 2048))
      (local.set $has_scheme (i32.load8_u (i32.const 2048)))
      (local.set $scheme_tag (i32.load8_u (i32.const 2052)))
      (if (i32.and (i32.eq (local.get $has_scheme) (i32.const 1)) (i32.eq (local.get $scheme_tag) (i32.const 0)))
        (then (call $fields-append (local.get $hdrs) (i32.const 1104) (i32.const 8) (i32.const 1120) (i32.const 4) (i32.const 2048)))
        (else
          (if (i32.and (i32.eq (local.get $has_scheme) (i32.const 1)) (i32.eq (local.get $scheme_tag) (i32.const 1)))
            (then (call $fields-append (local.get $hdrs) (i32.const 1104) (i32.const 8) (i32.const 1128) (i32.const 5) (i32.const 2048)))
            (else (call $fields-append (local.get $hdrs) (i32.const 1104) (i32.const 8) (i32.const 1136) (i32.const 5) (i32.const 2048)))
          )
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
      (export "req-scheme" (func $c-req-scheme))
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
  wat::parse_str(&wat).expect("parse host-and-scheme-check WAT")
}

/// Builds a WASI HTTP component that performs a streaming POST (calls `outgoing-handler.handle`
/// BEFORE writing & finishing `outgoing-body`) to verify zero lost-wakeup hangs.
#[cfg(feature = "bridge-server")]
fn build_wasi_http_streaming_post_wasm(authority: &str, path: &str, post_body: &str) -> Vec<u8> {
  let auth_len = authority.len();
  let path_len = path.len();
  let post_len = post_body.len();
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
    (data (i32.const 1536) "{post_body}")
  )
  (core instance $mem-inst (instantiate $mem-mod))
  (alias core export $mem-inst "memory" (core memory $mem))
  (alias core export $mem-inst "realloc" (core func $realloc))

  (alias export $http-types "[constructor]fields" (func $fields-new))
  (alias export $http-types "[constructor]outgoing-request" (func $out-req-new))
  (alias export $http-types "[method]outgoing-request.set-method" (func $out-req-set-method))
  (alias export $http-types "[method]outgoing-request.body" (func $out-req-body))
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
  (core func $c-out-req-set-method (canon lower (func $out-req-set-method) (memory $mem)))
  (core func $c-out-req-body (canon lower (func $out-req-body) (memory $mem)))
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
    (import "env" "out-req-set-method" (func $out-req-set-method (param i32 i32 i32 i32) (result i32)))
    (import "env" "out-req-body" (func $out-req-body (param i32 i32)))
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
      (local $oreq i32)
      (local $req_body i32)
      (local $req_stream i32)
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

      (local.set $oreq (call $out-req-new (call $fields-new)))
      ;; method = POST (tag 2)
      (drop (call $out-req-set-method (local.get $oreq) (i32.const 2) (i32.const 0) (i32.const 0)))
      (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
      (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len})))
      (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const {path_len})))

      ;; Take outgoing-body BEFORE calling outgoing-handler.handle
      (call $out-req-body (local.get $oreq) (i32.const 2048))
      (local.set $req_body (i32.load (i32.const 2052)))

      ;; Start request FIRST, then write & finish body (exercises streaming wakeup path)
      (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048))
      (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0))
        (then
          (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2056)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
          (return)
        )
      )
      (local.set $fut (i32.load (i32.const 2056)))

      (call $body-write (local.get $req_body) (i32.const 2048))
      (local.set $req_stream (i32.load (i32.const 2052)))
      (call $out-stream-write (local.get $req_stream) (i32.const 1536) (i32.const {post_len}) (i32.const 2048))
      (call $out-stream-drop (local.get $req_stream))
      (call $body-finish (local.get $req_body) (i32.const 0) (i32.const 0) (i32.const 2048))

      ;; Await response
      (local.set $poll (call $fut-sub (local.get $fut)))
      (call $poll-block (local.get $poll))
      (call $poll-drop (local.get $poll))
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
      (export "out-req-set-method" (func $c-out-req-set-method))
      (export "out-req-body" (func $c-out-req-body))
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
  wat::parse_str(&wat).expect("parse streaming-post WASI HTTP WAT")
}

/// Builds a WASI HTTP component that races `future-incoming-response`'s pollable against
/// a `wasi:clocks/monotonic-clock.subscribe-duration(1)` pollable via `wasi:io/poll.poll`,
/// then blocks on the HTTP pollable again and reads the response (verifies cancel safety).
#[cfg(feature = "bridge-server")]
fn build_wasi_http_cancel_safe_poll_wasm(authority: &str, path: &str) -> Vec<u8> {
  let auth_len = authority.len();
  let path_len = path.len();
  let wat = format!(
    r#"(component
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

  (import "wasi:clocks/monotonic-clock@0.2.0" (instance $mono-clock
    (alias outer 1 $pollable (type $p-o))
    (export "pollable" (type $p (eq $p-o)))
    (export "subscribe-duration" (func (param "when" u64) (result (own $p))))
  ))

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
  (alias export $mono-clock "subscribe-duration" (func $clock-sub))
  (alias export $io-poll "poll" (func $poll-list))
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
  (core func $c-clock-sub (canon lower (func $clock-sub)))
  (core func $c-poll-list (canon lower (func $poll-list) (memory $mem) (realloc $realloc)))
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
    (import "env" "clock-sub" (func $clock-sub (param i64) (result i32)))
    (import "env" "poll-list" (func $poll-list (param i32 i32 i32)))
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
      (local $oreq i32)
      (local $fut i32)
      (local $hpoll i32)
      (local $tpoll i32)
      (local $iresp i32)
      (local $status i32)
      (local $ibody i32)
      (local $istream i32)
      (local $chunk_ptr i32)
      (local $chunk_len i32)
      (local $resp i32)
      (local $obody i32)
      (local $ostream i32)

      (local.set $oreq (call $out-req-new (call $fields-new)))
      (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
      (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len})))
      (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const {path_len})))
      (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048))
      (local.set $fut (i32.load (i32.const 2056)))

      ;; Race HTTP pollable against an immediate 1ns timer via poll([hpoll, tpoll]).
      ;; Timer wins first and cancels WasiHttpFutureIncomingResponse::ready().
      (local.set $hpoll (call $fut-sub (local.get $fut)))
      (local.set $tpoll (call $clock-sub (i64.const 1)))
      (i32.store (i32.const 3000) (local.get $hpoll))
      (i32.store (i32.const 3004) (local.get $tpoll))
      (call $poll-list (i32.const 3000) (i32.const 2) (i32.const 2048))
      (call $poll-drop (local.get $tpoll))

      ;; Deterministically signal upstream that poll([hpoll, tpoll]) already returned via the 1ns timer.
      (local.set $oreq (call $out-req-new (call $fields-new)))
      (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
      (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len})))
      (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const {path_len})))
      (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048))

      ;; Now block on hpoll again — if cancel-safe, it waits and delivers the response!
      (call $poll-block (local.get $hpoll))
      (call $poll-drop (local.get $hpoll))

      (call $fut-get (local.get $fut) (i32.const 2048))
      (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 1))
        (then
          ;; None -> lost response! Return 500
          (local.set $resp (call $resp-new (call $fields-new)))
          (drop (call $resp-set-status (local.get $resp) (i32.const 500)))
          (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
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
      (export "clock-sub" (func $c-clock-sub))
      (export "poll-list" (func $c-poll-list))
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
  wat::parse_str(&wat).expect("parse cancel-safe-poll WASI HTTP WAT")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_resource_table_cap_prevents_handle_zero_aliasing_and_drop_without_finish_fails() {
  let limits = WasmResourceLimits { max_wasi_resources: 8, ..Default::default() };
  let loader = WasmPluginLoader::new(limits).expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let ctx = Context::new();

  // 1. Allocating more WASI resources than max_wasi_resources traps cleanly instead of aliasing handle 0.
  let obs_tbl = WasmPluginObserver::new();
  let comp_tbl = loader.load_bytes("table-cap", build_wasi_http_table_exhaust_wasm(16), ComponentOptions::new().with_observer(obs_tbl.clone())).await.expect("load table-cap");
  let fiber_tbl = ctx.use_component(comp_tbl).expect("mount table-cap");
  fiber_tbl.await_active().await.expect("active table-cap");
  let tbl_err = obs_tbl
    .latest_handle()
    .expect("handle")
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
  assert!(matches!(tbl_err.trap_kind(), Some(WasmTrapKind::Other { .. })), "expected resource table trap, got: {tbl_err:?}");
  fiber_tbl.dispose().await.expect("dispose table-cap");

  // 2. Dropping outgoing-body without calling finish() fails as incomplete instead of silent truncation.
  let obs_drop = WasmPluginObserver::new();
  let comp_drop = loader.load_bytes("drop-body", build_wasi_http_drop_body_without_finish_wasm(), ComponentOptions::new().with_observer(obs_drop.clone())).await.expect("load drop-body");
  let fiber_drop = ctx.use_component(comp_drop).expect("mount drop-body");
  fiber_drop.await_active().await.expect("active drop-body");
  let drop_err = obs_drop
    .latest_handle()
    .expect("handle")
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
  assert!(drop_err.to_string().contains("dropped before finish") || drop_err.to_string().contains("http-response-incomplete"), "expected incomplete body error, got: {drop_err}");
  fiber_drop.dispose().await.expect("dispose drop-body");
}

#[cfg(feature = "bridge-server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_blocks_host_override_spoofed_forwarded_proto_host_creds_and_redirects() {
  use cordis_http::{Http, HttpConfig};
  use cordis_package_wasm::bridges::WasmHttpBridge;
  use cordis_server::{BodyLimit, Headers, Request, Server, ServerConfig};
  use std::sync::{Arc, Mutex};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  let ctx = Context::new();
  // Register a host std:http service with sensitive credentials on ctx.
  let _host_http = Http::register(&ctx, HttpConfig::default().bearer_auth("TOP_SECRET_HOST_TOKEN").header("cookie", "session=host_only_secret")).expect("register host http");

  // 1. Verify Host header override is Forbidden and spoofed X-Forwarded-Proto is ignored by default.
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");
  let loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let obs_sec = WasmPluginObserver::new();
  let comp_sec = loader.load_bytes("sec-checks", build_wasi_http_host_and_scheme_check_wasm(), ComponentOptions::new().with_observer(obs_sec.clone())).await.expect("load sec-checks");
  let fiber_sec = ctx.use_component(comp_sec).expect("mount sec-checks");
  fiber_sec.await_active().await.expect("active sec-checks");
  let h_sec = obs_sec.latest_handle().expect("sec handle");

  let untrusted_bridge = WasmHttpBridge::new(server.clone());
  let _r1 = untrusted_bridge.mount_wasi_http_route(&ctx, "GET", "/untrusted", h_sec.clone(), 64 * 1024).expect("mount untrusted");
  let trusted_bridge = WasmHttpBridge::new(server.clone()).with_trust_forwarded_proto(true);
  let _r2 = trusted_bridge.mount_wasi_http_route(&ctx, "GET", "/trusted", h_sec, 64 * 1024).expect("mount trusted");

  let mut spoof_hdrs = Headers::new();
  spoof_hdrs.set("x-forwarded-proto", "https");
  let r_untrusted = server.inject(Request::new("GET", "/untrusted", spoof_hdrs.clone(), None, BodyLimit::default())).await;
  assert_eq!(r_untrusted.status, 200);
  assert_eq!(r_untrusted.headers.get_first("x-host-blocked"), Some("yes"));
  assert_eq!(r_untrusted.headers.get_first("x-scheme"), Some("http"), "spoofed X-Forwarded-Proto must be ignored by default");

  let r_trusted = server.inject(Request::new("GET", "/trusted", spoof_hdrs, None, BodyLimit::default())).await;
  assert_eq!(r_trusted.status, 200);
  assert_eq!(r_trusted.headers.get_first("x-scheme"), Some("https"), "trusted proxy boundary should honor valid https X-Forwarded-Proto");

  let mut bogus_hdrs = Headers::new();
  bogus_hdrs.set("x-forwarded-proto", "javascript");
  let r_bogus = server.inject(Request::new("GET", "/trusted", bogus_hdrs, None, BodyLimit::default())).await;
  assert_eq!(r_bogus.headers.get_first("x-scheme"), Some("http"), "invalid X-Forwarded-Proto must fall back to http");

  // 2. Verify host std:http credentials are NEVER inherited on WASI outbound HTTP requests,
  //    AND redirects to non-allowlisted / private-IP targets are blocked.
  let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
  let addr = upstream.local_addr().expect("addr");
  let auth = format!("127.0.0.1:{}", addr.port());
  let captured_req = Arc::new(Mutex::new(String::new()));
  let captured_clone = Arc::clone(&captured_req);
  let upstream_task = tokio::spawn(async move {
    for _ in 0..2 {
      if let Ok((mut sock, _)) = upstream.accept().await {
        let mut buf = [0u8; 2048];
        let n = sock.read(&mut buf).await.unwrap_or(0);
        let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
        if raw.starts_with("GET /redirect ") {
          let _ = sock.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        } else {
          *captured_clone.lock().expect("lock") = raw;
          let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
        }
      }
    }
  });

  let out_loader = WasmPluginLoader::with_defaults()
    .expect("out loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_outbound_hosts([format!("http://{auth}")])
    .expect("allow host")
    .with_allow_loopback_http(true)
    .with_block_private_ips(true);

  let obs_cred = WasmPluginObserver::new();
  let comp_cred = out_loader.load_bytes("cred-iso", build_wasi_http_outbound_client_wasm(&auth, "/check-creds"), ComponentOptions::new().with_observer(obs_cred.clone())).await.expect("load cred-iso");
  let fiber_cred = ctx.use_component(comp_cred).expect("mount cred-iso");
  fiber_cred.await_active().await.expect("active cred-iso");
  let cred_resp = obs_cred
    .latest_handle()
    .expect("cred handle")
    .handle_wasi_http_request(WasiHttpIncomingRequestData {
      method: "GET".to_owned(),
      scheme: Some("http".to_owned()),
      authority: Some("localhost".to_owned()),
      path_with_query: Some("/".to_owned()),
      headers: Vec::new(),
      body: Vec::new(),
    })
    .await
    .expect("outbound cred check");
  assert_eq!(cred_resp.status, 200);
  let seen_raw = captured_req.lock().expect("lock").to_ascii_lowercase();
  assert!(!seen_raw.contains("top_secret_host_token"), "WASI outbound HTTP leaked host Authorization token: {seen_raw}");
  assert!(!seen_raw.contains("host_only_secret"), "WASI outbound HTTP leaked host Cookie: {seen_raw}");

  let obs_redir = WasmPluginObserver::new();
  let comp_redir = out_loader.load_bytes("redir-ssrf", build_wasi_http_outbound_client_wasm(&auth, "/redirect"), ComponentOptions::new().with_observer(obs_redir.clone())).await.expect("load redir");
  let fiber_redir = ctx.use_component(comp_redir).expect("mount redir");
  fiber_redir.await_active().await.expect("active redir");
  let redir_err = obs_redir
    .latest_handle()
    .expect("redir handle")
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
  assert!(redir_err.to_string().contains("HttpRequestDenied") || redir_err.to_string().contains("LoopDetected"), "expected redirect SSRF denial, got: {redir_err}");

  let _ = upstream_task.await;
  fiber_redir.dispose().await.expect("dispose redir");
  fiber_cred.dispose().await.expect("dispose cred");
  fiber_sec.dispose().await.expect("dispose sec");
}

#[cfg(feature = "bridge-server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_response_size_cap_streaming_wakeup_cancel_safe_poll_and_concurrent_dispatch() {
  use std::sync::Arc;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::sync::{Barrier, Notify};

  let ctx = Context::new();

  // 1. Outbound response body size cap (rejects oversized upstream response without 64 MiB buffering).
  let big_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind big");
  let big_auth = format!("127.0.0.1:{}", big_listener.local_addr().expect("addr").port());
  let big_task = tokio::spawn(async move {
    if let Ok((mut sock, _)) = big_listener.accept().await {
      let mut buf = [0u8; 512];
      let _ = sock.read(&mut buf).await;
      let payload = vec![b'A'; 4096];
      let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len());
      let _ = sock.write_all(hdr.as_bytes()).await;
      let _ = sock.write_all(&payload).await;
    }
  });
  let cap_limits = WasmResourceLimits { max_payload_bytes: 64, ..Default::default() };
  let cap_loader = WasmPluginLoader::new(cap_limits)
    .expect("cap loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_outbound_hosts([format!("http://{big_auth}")])
    .expect("allow big")
    .with_allow_loopback_http(true);
  let obs_cap = WasmPluginObserver::new();
  let comp_cap = cap_loader.load_bytes("resp-cap", build_wasi_http_outbound_client_wasm(&big_auth, "/big"), ComponentOptions::new().with_observer(obs_cap.clone())).await.expect("load resp-cap");
  let fiber_cap = ctx.use_component(comp_cap).expect("mount resp-cap");
  fiber_cap.await_active().await.expect("active resp-cap");
  let cap_err = obs_cap
    .latest_handle()
    .expect("cap handle")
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
  assert!(cap_err.to_string().contains("HttpResponseBodySize"), "expected HttpResponseBodySize error, got: {cap_err}");
  let _ = big_task.await;
  fiber_cap.dispose().await.expect("dispose cap");

  // 2. Streaming POST outgoing-body wakeup without 10s stall.
  let post_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind post");
  let post_auth = format!("127.0.0.1:{}", post_listener.local_addr().expect("addr").port());
  let post_task = tokio::spawn(async move {
    if let Ok((mut sock, _)) = post_listener.accept().await {
      let mut buf = Vec::new();
      let mut tmp = [0u8; 512];
      while let Ok(n) = sock.read(&mut tmp).await {
        if n == 0 {
          break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if String::from_utf8_lossy(&buf).contains("streamed-post-ok") {
          break;
        }
      }
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\npost-ok").await;
    }
  });
  let post_loader = WasmPluginLoader::with_defaults()
    .expect("post loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_outbound_hosts([format!("http://{post_auth}")])
    .expect("allow post")
    .with_allow_loopback_http(true);
  let obs_post = WasmPluginObserver::new();
  let comp_post = post_loader
    .load_bytes("stream-post", build_wasi_http_streaming_post_wasm(&post_auth, "/upload", "streamed-post-ok"), ComponentOptions::new().with_observer(obs_post.clone()))
    .await
    .expect("load stream-post");
  let fiber_post = ctx.use_component(comp_post).expect("mount stream-post");
  fiber_post.await_active().await.expect("active stream-post");
  let post_resp = tokio::time::timeout(
    std::time::Duration::from_secs(3),
    obs_post.latest_handle().expect("post handle").handle_wasi_http_request(WasiHttpIncomingRequestData {
      method: "GET".to_owned(),
      scheme: Some("http".to_owned()),
      authority: Some("localhost".to_owned()),
      path_with_query: Some("/".to_owned()),
      headers: Vec::new(),
      body: Vec::new(),
    }),
  )
  .await
  .expect("streaming POST must complete without 10s wakeup stall")
  .expect("streaming POST response");
  assert_eq!(post_resp.status, 200);
  assert_eq!(post_resp.body, b"post-ok");
  let _ = post_task.await;
  fiber_post.dispose().await.expect("dispose post");

  // 3. Cancel-safe future-incoming-response pollable (raced against monotonic clock timer).
  let cs_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind cs");
  let cs_auth = format!("127.0.0.1:{}", cs_listener.local_addr().expect("addr").port());
  let cs_release = Arc::new(Notify::new());
  let cs_rel_s = Arc::clone(&cs_release);
  let cs_task = tokio::spawn(async move {
    let first = if let Ok((mut sock, _)) = tokio::time::timeout(std::time::Duration::from_secs(3), cs_listener.accept()).await.expect("accept slow") {
      let mut buf = [0u8; 512];
      let _ = sock.read(&mut buf).await;
      let rel = Arc::clone(&cs_rel_s);
      Some(tokio::spawn(async move {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), rel.notified()).await;
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\ncancel-safe").await;
      }))
    } else {
      None
    };
    if let Ok((mut ack, _)) = tokio::time::timeout(std::time::Duration::from_secs(3), cs_listener.accept()).await.expect("accept post-poll ack") {
      let mut buf = [0u8; 512];
      let _ = ack.read(&mut buf).await;
      cs_rel_s.notify_one();
      let _ = ack.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    }
    if let Some(t) = first {
      let _ = t.await;
    }
  });
  let cs_limits = WasmResourceLimits { wasi_allow_monotonic_clock: true, ..Default::default() };
  let cs_wasi = cordis_package_wasm::WasmWasiPolicy::bounded_logger().with_monotonic_clock(true);
  let cs_loader = WasmPluginLoader::new(cs_limits)
    .expect("cs loader")
    .with_wasi_policy(cs_wasi)
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_outbound_hosts([format!("http://{cs_auth}")])
    .expect("allow cs")
    .with_allow_loopback_http(true);
  let obs_cs = WasmPluginObserver::new();
  let comp_cs = cs_loader.load_bytes("cancel-safe", build_wasi_http_cancel_safe_poll_wasm(&cs_auth, "/slow"), ComponentOptions::new().with_observer(obs_cs.clone())).await.expect("load cs");
  let fiber_cs = ctx.use_component(comp_cs).expect("mount cs");
  fiber_cs.await_active().await.expect("active cs");
  let cs_handle = obs_cs.latest_handle().expect("cs handle");
  let cs_req = tokio::spawn(async move {
    cs_handle
      .handle_wasi_http_request(WasiHttpIncomingRequestData {
        method: "GET".to_owned(),
        scheme: Some("http".to_owned()),
        authority: Some("localhost".to_owned()),
        path_with_query: Some("/".to_owned()),
        headers: Vec::new(),
        body: Vec::new(),
      })
      .await
  });
  let cs_resp = tokio::time::timeout(std::time::Duration::from_secs(3), cs_req).await.expect("cancel-safe poll must not hang").expect("join").expect("cancel-safe response");
  assert_eq!(cs_resp.status, 200);
  assert_eq!(cs_resp.body, b"cancel-safe");
  let _ = cs_task.await;
  fiber_cs.dispose().await.expect("dispose cs");

  // 4. Concurrent WASI HTTP proxy dispatch (2 requests overlap at upstream Barrier — would deadlock if serialized).
  let conc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind conc");
  let conc_auth = format!("127.0.0.1:{}", conc_listener.local_addr().expect("addr").port());
  let barrier = Arc::new(Barrier::new(2));
  let conc_task = tokio::spawn(async move {
    let mut conns = Vec::new();
    for _ in 0..2 {
      let (mut sock, _) = conc_listener.accept().await.expect("accept");
      let b = Arc::clone(&barrier);
      conns.push(tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let _ = sock.read(&mut buf).await;
        // Both WASI HTTP requests MUST be in-flight concurrently to pass this barrier!
        b.wait().await;
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nparallel").await;
      }));
    }
    for c in conns {
      let _ = c.await;
    }
  });
  let conc_loader = WasmPluginLoader::with_defaults()
    .expect("conc loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_outbound_hosts([format!("http://{conc_auth}")])
    .expect("allow conc")
    .with_allow_loopback_http(true);
  let obs_conc = WasmPluginObserver::new();
  let comp_conc = conc_loader.load_bytes("conc-proxy", build_wasi_http_outbound_client_wasm(&conc_auth, "/par"), ComponentOptions::new().with_observer(obs_conc.clone())).await.expect("load conc");
  let fiber_conc = ctx.use_component(comp_conc).expect("mount conc");
  fiber_conc.await_active().await.expect("active conc");
  let h_conc = obs_conc.latest_handle().expect("conc handle");
  let mk_req = || WasiHttpIncomingRequestData {
    method: "GET".to_owned(),
    scheme: Some("http".to_owned()),
    authority: Some("localhost".to_owned()),
    path_with_query: Some("/".to_owned()),
    headers: Vec::new(),
    body: Vec::new(),
  };
  let (r1, r2) = tokio::time::timeout(std::time::Duration::from_secs(3), async { tokio::join!(h_conc.handle_wasi_http_request(mk_req()), h_conc.handle_wasi_http_request(mk_req())) })
    .await
    .expect("concurrent WASI HTTP requests must not serialize or deadlock");
  assert_eq!(r1.expect("r1").body, b"parallel");
  assert_eq!(r2.expect("r2").body, b"parallel");
  let _ = conc_task.await;
  fiber_conc.dispose().await.expect("dispose conc");
}

#[tokio::test]
async fn wasi_http_proxy_reuse_preserves_cached_wasi_stdout_and_preopened_dir() {
  use std::sync::{Arc, Mutex};

  let wat = format!(
    r#"(component
  {WASI_HTTP_TYPES_IMPORT_DECL}

  (import "wasi:cli/stdout@0.2.0" (instance $cli-stdout
    (alias outer 1 $output-stream (type $os-outer))
    (export "output-stream" (type $os (eq $os-outer)))
    (export "get-stdout" (func (result (own $os))))
  ))

  (import "wasi:filesystem/types@0.2.0" (instance $ft
    (export "descriptor" (type $descriptor (sub resource)))
    (type $filesize' u64)
    (export "filesize" (type $filesize (eq $filesize')))
    (type $path-flags' (flags "symlink-follow"))
    (export "path-flags" (type $path-flags (eq $path-flags')))
    (type $open-flags' (flags "create" "directory" "exclusive" "truncate"))
    (export "open-flags" (type $open-flags (eq $open-flags')))
    (type $descriptor-flags' (flags "read" "write" "file-integrity-sync" "data-integrity-sync" "requested-write-sync" "mutate-directory"))
    (export "descriptor-flags" (type $descriptor-flags (eq $descriptor-flags')))
    (type $error-code' (enum
      "access" "would-block" "already" "bad-descriptor" "busy" "deadlock" "quota" "exist"
      "file-too-large" "illegal-byte-sequence" "in-progress" "interrupted" "invalid" "io"
      "is-directory" "loop" "too-many-links" "message-size" "name-too-long" "no-device"
      "no-entry" "no-lock" "insufficient-memory" "insufficient-space" "not-directory"
      "not-empty" "not-recoverable" "unsupported" "no-tty" "no-such-device" "overflow"
      "not-permitted" "pipe" "read-only" "invalid-seek" "text-file-busy" "cross-device"))
    (export "error-code" (type $error-code (eq $error-code')))
    (type $bdesc (borrow $descriptor))
    (type $odesc (own $descriptor))
    (export "[method]descriptor.open-at" (func
      (param "self" $bdesc) (param "path-flags" $path-flags) (param "path" string)
      (param "open-flags" $open-flags) (param "flags" $descriptor-flags)
      (result (result $odesc (error $error-code)))))
    (export "[method]descriptor.read" (func
      (param "self" $bdesc) (param "length" $filesize) (param "offset" $filesize)
      (result (result (tuple (list u8) bool) (error $error-code)))))
  ))
  (alias export $ft "descriptor" (type $d))
  (type $od (own $d))
  (type $pe (tuple $od string))
  (import "wasi:filesystem/preopens@0.2.0" (instance $fp
    (export "get-directories" (func (result (list $pe))))))

  (core module $mem-mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 8192))
    (func (export "realloc") (param $old i32) (param $old_sz i32) (param $align i32) (param $new_sz i32) (result i32)
      (local $p i32) (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $p (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $p) (local.get $new_sz)))
      (local.get $p))
    (data (i32.const 1024) "req-ok\n")
    (data (i32.const 1040) "hello.txt")
  )
  (core instance $mem-inst (instantiate $mem-mod))
  (alias core export $mem-inst "memory" (core memory $mem))
  (alias core export $mem-inst "realloc" (core func $realloc))

  (alias export $cli-stdout "get-stdout" (func $get-stdout))
  (alias export $fp "get-directories" (func $get-dirs))
  (alias export $ft "[method]descriptor.open-at" (func $open-at))
  (alias export $ft "[method]descriptor.read" (func $read-desc))
  (alias export $http-types "[constructor]fields" (func $fields-new))
  (alias export $http-types "[constructor]outgoing-response" (func $resp-new))
  (alias export $http-types "[method]outgoing-response.set-status-code" (func $resp-set-status))
  (alias export $http-types "[method]outgoing-response.body" (func $resp-body))
  (alias export $http-types "[method]outgoing-body.write" (func $body-write))
  (alias export $http-types "[static]outgoing-body.finish" (func $body-finish))
  (alias export $http-types "[static]response-outparam.set" (func $outparam-set))
  (alias export $io-streams "[method]output-stream.blocking-write-and-flush" (func $stream-write))
  (alias export $io-streams "output-stream" (type $os-ty))

  (core func $c-get-stdout (canon lower (func $get-stdout)))
  (core func $c-get-dirs (canon lower (func $get-dirs) (memory $mem) (realloc $realloc)))
  (core func $c-open-at (canon lower (func $open-at) (memory $mem) (realloc $realloc)))
  (core func $c-read (canon lower (func $read-desc) (memory $mem) (realloc $realloc)))
  (core func $c-desc-drop (canon resource.drop $d))
  (core func $c-fields-new (canon lower (func $fields-new)))
  (core func $c-resp-new (canon lower (func $resp-new)))
  (core func $c-resp-set-status (canon lower (func $resp-set-status)))
  (core func $c-resp-body (canon lower (func $resp-body) (memory $mem)))
  (core func $c-body-write (canon lower (func $body-write) (memory $mem)))
  (core func $c-body-finish (canon lower (func $body-finish) (memory $mem) (realloc $realloc)))
  (core func $c-outparam-set (canon lower (func $outparam-set) (memory $mem)))
  (core func $c-stream-write (canon lower (func $stream-write) (memory $mem) (realloc $realloc)))
  (core func $c-stream-drop (canon resource.drop $os-ty))

  (core module $impl
    (import "env" "memory" (memory 2))
    (import "env" "get-stdout" (func $get-stdout (result i32)))
    (import "env" "get-dirs" (func $get-dirs (param i32)))
    (import "env" "open-at" (func $open-at (param i32 i32 i32 i32 i32 i32 i32)))
    (import "env" "read" (func $read (param i32 i64 i64 i32)))
    (import "env" "desc-drop" (func $desc-drop (param i32)))
    (import "env" "fields-new" (func $fields-new (result i32)))
    (import "env" "resp-new" (func $resp-new (param i32) (result i32)))
    (import "env" "resp-set-status" (func $resp-set-status (param i32 i32) (result i32)))
    (import "env" "resp-body" (func $resp-body (param i32 i32)))
    (import "env" "body-write" (func $body-write (param i32 i32)))
    (import "env" "body-finish" (func $body-finish (param i32 i32 i32 i32)))
    (import "env" "outparam-set" (func $outparam-set (param i32 i32 i32 i32 i64 i32 i32 i32 i32)))
    (import "env" "stream-write" (func $stream-write (param i32 i32 i32 i32)))
    (import "env" "stream-drop" (func $stream-drop (param i32)))

    (global $cached-stdout (mut i32) (i32.const -1))
    (global $cached-dir (mut i32) (i32.const -1))

    (func (export "handle") (param $req i32) (param $out i32)
      (local $fd i32)
      (local $hdrs i32)
      (local $resp i32)
      (local $body i32)
      (local $stream i32)
      (local $status i32)
      (local $ptr i32)
      (local $len i32)

      ;; Cache stdout and preopened directory handle on the very first request.
      (if (i32.eq (global.get $cached-stdout) (i32.const -1))
        (then
          (global.set $cached-stdout (call $get-stdout))
        )
      )
      (if (i32.eq (global.get $cached-dir) (i32.const -1))
        (then
          (call $get-dirs (i32.const 512))
          (if (i32.gt_u (i32.load (i32.const 516)) (i32.const 0))
            (then
              (global.set $cached-dir (i32.load (i32.load (i32.const 512))))
            )
          )
        )
      )

      (local.set $status (i32.const 200))

      ;; Write to cached stdout handle (must survive WASI HTTP post-call reset).
      (call $stream-write (global.get $cached-stdout) (i32.const 1024) (i32.const 7) (i32.const 2048))
      (if (i32.load8_u (i32.const 2048))
        (then (local.set $status (i32.const 501)))
      )

      ;; Open and read hello.txt from cached preopened directory handle.
      (call $open-at (global.get $cached-dir) (i32.const 1) (i32.const 1040) (i32.const 9) (i32.const 0) (i32.const 1) (i32.const 2080))
      (if (i32.load8_u (i32.const 2080))
        (then (local.set $status (i32.const 502)))
        (else
          (local.set $fd (i32.load (i32.const 2084)))
          (call $read (local.get $fd) (i64.const 64) (i64.const 0) (i32.const 2112))
          (call $desc-drop (local.get $fd))
          (if (i32.load8_u (i32.const 2112))
            (then (local.set $status (i32.const 503)))
            (else
              (local.set $ptr (i32.load (i32.const 2116)))
              (local.set $len (i32.load (i32.const 2120)))
            )
          )
        )
      )

      (local.set $hdrs (call $fields-new))
      (local.set $resp (call $resp-new (local.get $hdrs)))
      (drop (call $resp-set-status (local.get $resp) (local.get $status)))
      (call $resp-body (local.get $resp) (i32.const 2200))
      (local.set $body (i32.load (i32.const 2204)))
      (call $body-write (local.get $body) (i32.const 2200))
      (local.set $stream (i32.load (i32.const 2204)))
      (if (i32.gt_u (local.get $len) (i32.const 0))
        (then
          (call $stream-write (local.get $stream) (local.get $ptr) (local.get $len) (i32.const 2200))
        )
      )
      (call $stream-drop (local.get $stream))
      (call $body-finish (local.get $body) (i32.const 0) (i32.const 0) (i32.const 2200))
      (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
    )
  )

  (core instance $impl-inst (instantiate $impl
    (with "env" (instance
      (export "memory" (memory $mem))
      (export "get-stdout" (func $c-get-stdout))
      (export "get-dirs" (func $c-get-dirs))
      (export "open-at" (func $c-open-at))
      (export "read" (func $c-read))
      (export "desc-drop" (func $c-desc-drop))
      (export "fields-new" (func $c-fields-new))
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
  (instance $ih (export "handle" (func $lifted-handle)))
  (export "wasi:http/incoming-handler@0.2.0" (instance $ih))
)"#
  );
  let wasm = wat::parse_str(&wat).expect("parse cached wasi handles proxy wat");

  let tmp = crate::common::TempDir::new("wasi-http-reuse-handles");
  std::fs::write(tmp.path().join("hello.txt"), b"from-preopen").expect("write hello.txt");

  let stdout_lines = Arc::new(Mutex::new(Vec::<String>::new()));
  let lines_clone = Arc::clone(&stdout_lines);
  let log_sink: cordis_package_wasm::WasmLogSink = Arc::new(move |_plugin, _level, msg| {
    lines_clone.lock().unwrap().push(msg.to_owned());
  });

  let limits = WasmResourceLimits { max_concurrent_instances: Some(1), wasi_allow_stdout: true, ..Default::default() };
  let wasi = cordis_package_wasm::WasmWasiPolicy::bounded_logger().with_read_only_dir(tmp.path().to_string_lossy().into_owned(), "/data");
  let loader = WasmPluginLoader::new(limits).expect("loader").with_wasi_policy(wasi).with_log_sink(log_sink).with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  let ctx = Context::new();
  let obs = WasmPluginObserver::new();
  let comp = loader.load_bytes("cached-wasi-handles", wasm, ComponentOptions::new().with_observer(obs.clone())).await.expect("load proxy");
  let fiber = ctx.use_component(comp).expect("mount proxy");
  fiber.await_active().await.expect("active proxy");
  let handle = obs.latest_handle().expect("handle");

  for i in 0..3 {
    let resp = handle
      .handle_wasi_http_request(WasiHttpIncomingRequestData {
        method: "GET".to_owned(),
        scheme: Some("http".to_owned()),
        authority: Some("localhost".to_owned()),
        path_with_query: Some(format!("/req-{i}")),
        headers: Vec::new(),
        body: Vec::new(),
      })
      .await
      .expect("sequential reused WasiHttpProxy call must preserve cached WASI stdout and preopen dir handles");
    assert_eq!(resp.status, 200, "call {i} must succeed using cached stdout + preopen dir");
    assert_eq!(resp.body, b"from-preopen", "call {i} must read preopened file through cached descriptor");
  }

  let recorded = stdout_lines.lock().unwrap().clone();
  assert_eq!(recorded, vec!["req-ok", "req-ok", "req-ok"], "cached stdout handle must emit output on every reused call");
  fiber.dispose().await.expect("dispose proxy");
}

#[tokio::test]
async fn cordis_plugin_checkin_cleans_up_leaked_wasi_http_outbound_permit() {
  use std::sync::Arc;
  use tokio::io::AsyncReadExt;
  use tokio::sync::Notify;

  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind listener");
  let authority = format!("127.0.0.1:{}", listener.local_addr().expect("addr").port());
  let auth_len = authority.len();
  let path = "/stall";
  let path_len = path.len();

  let release = Arc::new(Notify::new());
  let rel_server = Arc::clone(&release);
  let server_task = tokio::spawn(async move {
    let mut held_sockets = Vec::new();
    for _ in 0..2 {
      tokio::select! {
        accepted = listener.accept() => {
          if let Ok((mut sock, _)) = accepted {
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            held_sockets.push(sock);
          }
        }
        _ = rel_server.notified() => break,
      }
    }
    rel_server.notified().await;
    drop(held_sockets);
  });

  // A cordis:plugin/guest@1.0.0 component that starts a WASI HTTP outbound request
  // and intentionally leaks the future-incoming-response handle on return.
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
      (local.get $ptr))
    (data (i32.const 1024) "{authority}")
    (data (i32.const 1280) "{path}")
    (data (i32.const 1400) "started")
    (data (i32.const 1416) "handle-failed")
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

  (core func $c-fields-new (canon lower (func $fields-new)))
  (core func $c-out-req-new (canon lower (func $out-req-new)))
  (core func $c-out-req-set-scheme (canon lower (func $out-req-set-scheme) (memory $mem)))
  (core func $c-out-req-set-authority (canon lower (func $out-req-set-authority) (memory $mem)))
  (core func $c-out-req-set-path (canon lower (func $out-req-set-path) (memory $mem)))
  (core func $c-oh-handle (canon lower (func $oh-handle) (memory $mem) (realloc $realloc)))

  (core module $impl
    (import "env" "memory" (memory 2))
    (import "env" "fields-new" (func $fields-new (result i32)))
    (import "env" "out-req-new" (func $out-req-new (param i32) (result i32)))
    (import "env" "out-req-set-scheme" (func $out-req-set-scheme (param i32 i32 i32 i32 i32) (result i32)))
    (import "env" "out-req-set-authority" (func $out-req-set-authority (param i32 i32 i32 i32) (result i32)))
    (import "env" "out-req-set-path" (func $out-req-set-path (param i32 i32 i32 i32) (result i32)))
    (import "env" "oh-handle" (func $oh-handle (param i32 i32 i32 i32)))

    (func (export "apply") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256))
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (local $hdrs i32)
      (local $req i32)
      (local.set $hdrs (call $fields-new))
      (local.set $req (call $out-req-new (local.get $hdrs)))
      (drop (call $out-req-set-scheme (local.get $req) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
      (drop (call $out-req-set-authority (local.get $req) (i32.const 1) (i32.const 1024) (i32.const {auth_len})))
      (drop (call $out-req-set-path (local.get $req) (i32.const 1) (i32.const 1280) (i32.const {path_len})))
      (call $oh-handle (local.get $req) (i32.const 0) (i32.const 0) (i32.const 2048))
      ;; Intentionally leak the future-incoming-response handle on Ok!
      (if (i32.eqz (i32.load8_u (i32.const 2048)))
        (then
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 1400))
          (i32.store (i32.const 264) (i32.const 7))
        )
        (else
          (i32.store (i32.const 256) (i32.const 1))
          (i32.store (i32.const 260) (i32.const 1416))
          (i32.store (i32.const 264) (i32.const 13))
        )
      )
      (i32.const 256))
    (func (export "dispose"))
  )

  (core instance $i (instantiate $impl
    (with "env" (instance
      (export "memory" (memory $mem))
      (export "fields-new" (func $c-fields-new))
      (export "out-req-new" (func $c-out-req-new))
      (export "out-req-set-scheme" (func $c-out-req-set-scheme))
      (export "out-req-set-authority" (func $c-out-req-set-authority))
      (export "out-req-set-path" (func $c-out-req-set-path))
      (export "oh-handle" (func $c-oh-handle))
    ))
  ))

  (func $a (param "config" (list u8)) (result (result (error string))) (canon lift (core func $i "apply") (memory $mem) (realloc $realloc)))
  (func $e (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
  (func $c (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $i "on-call") (memory $mem) (realloc $realloc)))
  (func $dp (canon lift (core func $i "dispose")))
  (instance $g (export "apply" (func $a)) (export "on-event" (func $e)) (export "on-call" (func $c)) (export "dispose" (func $dp)))
  (export "cordis:plugin/guest@1.0.0" (instance $g))
)"#
  );
  let wasm = wat::parse_str(&wat).expect("parse cordis plugin outbound leak wat");

  let limits = WasmResourceLimits { max_concurrent_instances: Some(1), max_open_http_streams: 1, ..Default::default() };
  let loader = WasmPluginLoader::new(limits)
    .expect("loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_outbound_hosts([format!("http://{authority}")])
    .expect("allow host")
    .with_allow_loopback_http(true);

  let ctx = Context::new();
  let obs = WasmPluginObserver::new();
  let comp = loader.load_bytes("cordis-outbound-leak", wasm, ComponentOptions::new().with_observer(obs.clone())).await.expect("load plugin");
  let fiber = ctx.use_component(comp).expect("mount plugin");
  fiber.await_active().await.expect("active plugin");
  let handle = obs.latest_handle().expect("handle");

  // Call #1 starts an outbound request and leaks its future-incoming-response (holding the sole permit).
  let r1 = handle.call_service_bytes("s", "leak", b"").await.expect("first outbound call must succeed");
  assert_eq!(r1, b"started");

  // On check-in, reset_wasi_http_state MUST run for CordisPlugin, aborting the leaked task and releasing
  // the concurrency permit so call #2 succeeds instead of failing with ConnectionLimitReached.
  let r2 = handle.call_service_bytes("s", "leak", b"").await.expect("second outbound call must succeed after check-in permit cleanup");
  assert_eq!(r2, b"started");

  release.notify_waiters();
  fiber.dispose().await.expect("dispose plugin");
  server_task.abort();
  let _ = server_task.await;
}

#[tokio::test]
async fn wasi_http_streaming_request_body_overflow_aborts_upstream() {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;
  use tokio::sync::Notify;

  // Upstream TCP server: reads the incoming HTTP request; only marks `complete_request_received`
  // if a full request (including terminating chunk `0\r\n\r\n` or full Content-Length) arrives.
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
  let addr = listener.local_addr().expect("addr");
  let complete_request_received = Arc::new(AtomicBool::new(false));
  let conn_closed = Arc::new(Notify::new());
  let complete_c = Arc::clone(&complete_request_received);
  let closed_c = Arc::clone(&conn_closed);
  let server_task = tokio::spawn(async move {
    if let Ok((mut sock, _)) = listener.accept().await {
      let mut buf = Vec::new();
      let mut tmp = [0u8; 512];
      loop {
        match sock.read(&mut tmp).await {
          Ok(0) | Err(_) => break,
          Ok(n) => {
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(5).any(|w| w == b"0\r\n\r\n") {
              complete_c.store(true, Ordering::SeqCst);
              let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\nConnection: close\r\n\r\nTRUNCATED_ACCEPTED").await;
              break;
            }
          }
        }
      }
      closed_c.notify_waiters();
    }
  });

  let authority = format!("127.0.0.1:{}", addr.port());
  let auth_len = authority.len();
  // Two 16-byte chunks = 32 bytes > max_payload_bytes (24).
  let chunk1 = "0123456789abcdef";
  let chunk2 = "ghijklmnopqrstuv";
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
      (local.get $ptr))
    (data (i32.const 1024) "{authority}")
    (data (i32.const 1280) "/upload")
    (data (i32.const 1536) "{chunk1}")
    (data (i32.const 1600) "{chunk2}")
    (data (i32.const 1700) "aborted-ok")
    (data (i32.const 1720) "unexpected-ok")
  )
  (core instance $mem-inst (instantiate $mem-mod))
  (alias core export $mem-inst "memory" (core memory $mem))
  (alias core export $mem-inst "realloc" (core func $realloc))

  (alias export $http-types "[constructor]fields" (func $fields-new))
  (alias export $http-types "[constructor]outgoing-request" (func $out-req-new))
  (alias export $http-types "[method]outgoing-request.set-method" (func $out-req-set-method))
  (alias export $http-types "[method]outgoing-request.body" (func $out-req-body))
  (alias export $http-types "[method]outgoing-request.set-scheme" (func $out-req-set-scheme))
  (alias export $http-types "[method]outgoing-request.set-authority" (func $out-req-set-authority))
  (alias export $http-types "[method]outgoing-request.set-path-with-query" (func $out-req-set-path))
  (alias export $outgoing-handler "handle" (func $oh-handle))
  (alias export $http-types "[method]future-incoming-response.subscribe" (func $fut-sub))
  (alias export $io-poll "[method]pollable.block" (func $poll-block))
  (alias export $http-types "[method]future-incoming-response.get" (func $fut-get))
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
  (core func $c-out-req-set-method (canon lower (func $out-req-set-method) (memory $mem)))
  (core func $c-out-req-body (canon lower (func $out-req-body) (memory $mem)))
  (core func $c-out-req-set-scheme (canon lower (func $out-req-set-scheme) (memory $mem)))
  (core func $c-out-req-set-authority (canon lower (func $out-req-set-authority) (memory $mem)))
  (core func $c-out-req-set-path (canon lower (func $out-req-set-path) (memory $mem)))
  (core func $c-oh-handle (canon lower (func $oh-handle) (memory $mem) (realloc $realloc)))
  (core func $c-fut-sub (canon lower (func $fut-sub)))
  (core func $c-poll-block (canon lower (func $poll-block)))
  (core func $c-poll-drop (canon resource.drop $poll-ty))
  (core func $c-fut-get (canon lower (func $fut-get) (memory $mem) (realloc $realloc)))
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
    (import "env" "out-req-set-method" (func $out-req-set-method (param i32 i32 i32 i32) (result i32)))
    (import "env" "out-req-body" (func $out-req-body (param i32 i32)))
    (import "env" "out-req-set-scheme" (func $out-req-set-scheme (param i32 i32 i32 i32 i32) (result i32)))
    (import "env" "out-req-set-authority" (func $out-req-set-authority (param i32 i32 i32 i32) (result i32)))
    (import "env" "out-req-set-path" (func $out-req-set-path (param i32 i32 i32 i32) (result i32)))
    (import "env" "oh-handle" (func $oh-handle (param i32 i32 i32 i32)))
    (import "env" "fut-sub" (func $fut-sub (param i32) (result i32)))
    (import "env" "poll-block" (func $poll-block (param i32)))
    (import "env" "poll-drop" (func $poll-drop (param i32)))
    (import "env" "fut-get" (func $fut-get (param i32 i32)))
    (import "env" "resp-new" (func $resp-new (param i32) (result i32)))
    (import "env" "resp-set-status" (func $resp-set-status (param i32 i32) (result i32)))
    (import "env" "resp-body" (func $resp-body (param i32 i32)))
    (import "env" "body-write" (func $body-write (param i32 i32)))
    (import "env" "body-finish" (func $body-finish (param i32 i32 i32 i32)))
    (import "env" "outparam-set" (func $outparam-set (param i32 i32 i32 i32 i64 i32 i32 i32 i32)))
    (import "env" "out-stream-write" (func $out-stream-write (param i32 i32 i32 i32)))
    (import "env" "out-stream-drop" (func $out-stream-drop (param i32)))

    (func (export "handle") (param $req i32) (param $out i32)
      (local $oreq i32)
      (local $req_body i32)
      (local $req_stream i32)
      (local $fut i32)
      (local $poll i32)
      (local $finish_is_err i32)
      (local $fut_is_err i32)
      (local $resp i32)
      (local $obody i32)
      (local $ostream i32)

      (local.set $oreq (call $out-req-new (call $fields-new)))
      ;; method = POST (tag 2)
      (drop (call $out-req-set-method (local.get $oreq) (i32.const 2) (i32.const 0) (i32.const 0)))
      (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
      (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len})))
      (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 7)))

      (call $out-req-body (local.get $oreq) (i32.const 2048))
      (local.set $req_body (i32.load (i32.const 2052)))

      ;; Start streaming request BEFORE writing body
      (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048))
      (local.set $fut (i32.load (i32.const 2056)))

      (call $body-write (local.get $req_body) (i32.const 2048))
      (local.set $req_stream (i32.load (i32.const 2052)))
      ;; Chunk 1 (16 bytes <= 24) succeeds; Chunk 2 (16 bytes -> 32 > 24) overflows
      (call $out-stream-write (local.get $req_stream) (i32.const 1536) (i32.const 16) (i32.const 2048))
      (call $out-stream-write (local.get $req_stream) (i32.const 1600) (i32.const 16) (i32.const 2048))
      (call $out-stream-drop (local.get $req_stream))

      ;; Call finish even after overflow; must return Err (discriminant != 0)
      (call $body-finish (local.get $req_body) (i32.const 0) (i32.const 0) (i32.const 2048))
      (local.set $finish_is_err (i32.load8_u (i32.const 2048)))

      ;; Await future-incoming-response; inner result must be Err (discriminant != 0)
      (local.set $poll (call $fut-sub (local.get $fut)))
      (call $poll-block (local.get $poll))
      (call $poll-drop (local.get $poll))
      (call $fut-get (local.get $fut) (i32.const 2048))
      (local.set $fut_is_err (i32.load8_u (i32.const 2064)))

      (local.set $resp (call $resp-new (call $fields-new)))
      (if (i32.and (i32.ne (local.get $finish_is_err) (i32.const 0)) (i32.ne (local.get $fut_is_err) (i32.const 0)))
        (then
          (drop (call $resp-set-status (local.get $resp) (i32.const 200)))
          (call $resp-body (local.get $resp) (i32.const 2048))
          (local.set $obody (i32.load (i32.const 2052)))
          (call $body-write (local.get $obody) (i32.const 2048))
          (local.set $ostream (i32.load (i32.const 2052)))
          (call $out-stream-write (local.get $ostream) (i32.const 1700) (i32.const 10) (i32.const 2048))
          (call $out-stream-drop (local.get $ostream))
          (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2048))
        )
        (else
          (drop (call $resp-set-status (local.get $resp) (i32.const 500)))
          (call $resp-body (local.get $resp) (i32.const 2048))
          (local.set $obody (i32.load (i32.const 2052)))
          (call $body-write (local.get $obody) (i32.const 2048))
          (local.set $ostream (i32.load (i32.const 2052)))
          (call $out-stream-write (local.get $ostream) (i32.const 1720) (i32.const 13) (i32.const 2048))
          (call $out-stream-drop (local.get $ostream))
          (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2048))
        )
      )
      (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
    )
  )
  (core instance $impl-inst (instantiate $impl
    (with "env" (instance
      (export "memory" (memory $mem))
      (export "fields-new" (func $c-fields-new))
      (export "out-req-new" (func $c-out-req-new))
      (export "out-req-set-method" (func $c-out-req-set-method))
      (export "out-req-body" (func $c-out-req-body))
      (export "out-req-set-scheme" (func $c-out-req-set-scheme))
      (export "out-req-set-authority" (func $c-out-req-set-authority))
      (export "out-req-set-path" (func $c-out-req-set-path))
      (export "oh-handle" (func $c-oh-handle))
      (export "fut-sub" (func $c-fut-sub))
      (export "poll-block" (func $c-poll-block))
      (export "poll-drop" (func $c-poll-drop))
      (export "fut-get" (func $c-fut-get))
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
  let wasm = wat::parse_str(&wat).expect("parse streaming overflow wat");

  let limits = WasmResourceLimits { max_payload_bytes: 24, ..Default::default() };
  let loader = WasmPluginLoader::new(limits)
    .expect("loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_outbound_hosts([format!("http://{authority}")])
    .expect("allow host")
    .with_allow_loopback_http(true);

  let ctx = Context::new();
  let obs = WasmPluginObserver::new();
  let comp = loader.load_bytes("wasi-http-stream-overflow", wasm, ComponentOptions::new().with_observer(obs.clone())).await.expect("load component");
  let fiber = ctx.use_component(comp).expect("mount");
  fiber.await_active().await.expect("active");
  let handle = obs.latest_handle().expect("handle");

  let resp = handle
    .handle_wasi_http_request(WasiHttpIncomingRequestData {
      method: "GET".into(),
      scheme: Some("http".into()),
      authority: Some("localhost".into()),
      path_with_query: Some("/trigger".into()),
      headers: Vec::new(),
      body: Vec::new(),
    })
    .await
    .expect("invoke guest");
  assert_eq!((resp.status, resp.body.as_slice()), (200, b"aborted-ok".as_slice()));

  let _ = tokio::time::timeout(std::time::Duration::from_secs(2), conn_closed.notified()).await;
  assert!(!complete_request_received.load(Ordering::SeqCst), "overflowing streaming request body must abort instead of transmitting a truncated complete request");

  fiber.dispose().await.expect("dispose");
  server_task.abort();
  let _ = server_task.await;
}

#[tokio::test]
async fn wasi_http_asterisk_path_rejected_for_host_and_host_port() {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};
  use tokio::net::TcpListener;

  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
  let addr = listener.local_addr().expect("addr");
  let server_hit = Arc::new(AtomicBool::new(false));
  let hit_c = Arc::clone(&server_hit);
  let server_task = tokio::spawn(async move {
    if listener.accept().await.is_ok() {
      hit_c.store(true, Ordering::SeqCst);
    }
  });

  // Build a proxy component that sends OPTIONS with path_with_query = "*" to the given authority
  // and returns the ErrorCode variant tag via response-outparam.set(err(code)).
  let run_asterisk_case = |authority: String, allowed_host: String| async move {
    let auth_len = authority.len();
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
      (local.get $ptr))
    (data (i32.const 1024) "{authority}")
    (data (i32.const 1280) "*")
  )
  (core instance $mem-inst (instantiate $mem-mod))
  (alias core export $mem-inst "memory" (core memory $mem))
  (alias core export $mem-inst "realloc" (core func $realloc))

  (alias export $http-types "[constructor]fields" (func $fields-new))
  (alias export $http-types "[constructor]outgoing-request" (func $out-req-new))
  (alias export $http-types "[method]outgoing-request.set-method" (func $out-req-set-method))
  (alias export $http-types "[method]outgoing-request.set-scheme" (func $out-req-set-scheme))
  (alias export $http-types "[method]outgoing-request.set-authority" (func $out-req-set-authority))
  (alias export $http-types "[method]outgoing-request.set-path-with-query" (func $out-req-set-path))
  (alias export $outgoing-handler "handle" (func $oh-handle))
  (alias export $http-types "[static]response-outparam.set" (func $outparam-set))

  (core func $c-fields-new (canon lower (func $fields-new)))
  (core func $c-out-req-new (canon lower (func $out-req-new)))
  (core func $c-out-req-set-method (canon lower (func $out-req-set-method) (memory $mem)))
  (core func $c-out-req-set-scheme (canon lower (func $out-req-set-scheme) (memory $mem)))
  (core func $c-out-req-set-authority (canon lower (func $out-req-set-authority) (memory $mem)))
  (core func $c-out-req-set-path (canon lower (func $out-req-set-path) (memory $mem)))
  (core func $c-oh-handle (canon lower (func $oh-handle) (memory $mem) (realloc $realloc)))
  (core func $c-outparam-set (canon lower (func $outparam-set) (memory $mem)))

  (core module $impl
    (import "env" "memory" (memory 2))
    (import "env" "fields-new" (func $fields-new (result i32)))
    (import "env" "out-req-new" (func $out-req-new (param i32) (result i32)))
    (import "env" "out-req-set-method" (func $out-req-set-method (param i32 i32 i32 i32) (result i32)))
    (import "env" "out-req-set-scheme" (func $out-req-set-scheme (param i32 i32 i32 i32 i32) (result i32)))
    (import "env" "out-req-set-authority" (func $out-req-set-authority (param i32 i32 i32 i32) (result i32)))
    (import "env" "out-req-set-path" (func $out-req-set-path (param i32 i32 i32 i32) (result i32)))
    (import "env" "oh-handle" (func $oh-handle (param i32 i32 i32 i32)))
    (import "env" "outparam-set" (func $outparam-set (param i32 i32 i32 i32 i64 i32 i32 i32 i32)))

    (func (export "handle") (param $req i32) (param $out i32)
      (local $oreq i32)
      (local.set $oreq (call $out-req-new (call $fields-new)))
      ;; method = OPTIONS (tag 6)
      (drop (call $out-req-set-method (local.get $oreq) (i32.const 6) (i32.const 0) (i32.const 0)))
      (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
      (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len})))
      (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 1)))
      (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048))
      (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0))
        (then
          ;; Forward the exact ErrorCode tag from oh-handle
          (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2056)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
          (return)
        )
      )
      ;; Unexpected Ok -> report InternalError (tag 38)
      (call $outparam-set (local.get $out) (i32.const 1) (i32.const 38) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
    )
  )
  (core instance $impl-inst (instantiate $impl
    (with "env" (instance
      (export "memory" (memory $mem))
      (export "fields-new" (func $c-fields-new))
      (export "out-req-new" (func $c-out-req-new))
      (export "out-req-set-method" (func $c-out-req-set-method))
      (export "out-req-set-scheme" (func $c-out-req-set-scheme))
      (export "out-req-set-authority" (func $c-out-req-set-authority))
      (export "out-req-set-path" (func $c-out-req-set-path))
      (export "oh-handle" (func $c-oh-handle))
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
    let wasm = wat::parse_str(&wat).expect("parse asterisk path wat");
    let loader = WasmPluginLoader::with_defaults()
      .expect("loader")
      .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
      .with_allowed_outbound_hosts([allowed_host])
      .expect("allow host")
      .with_allow_loopback_http(true);
    let ctx = Context::new();
    let obs = WasmPluginObserver::new();
    let comp = loader.load_bytes("wasi-http-asterisk", wasm, ComponentOptions::new().with_observer(obs.clone())).await.expect("load");
    let fiber = ctx.use_component(comp).expect("mount");
    fiber.await_active().await.expect("active");
    let handle = obs.latest_handle().expect("handle");
    let err = handle
      .handle_wasi_http_request(WasiHttpIncomingRequestData {
        method: "GET".into(),
        scheme: Some("http".into()),
        authority: Some("localhost".into()),
        path_with_query: Some("/".into()),
        headers: Vec::new(),
        body: Vec::new(),
      })
      .await
      .unwrap_err()
      .to_string();
    fiber.dispose().await.expect("dispose");
    err
  };

  // Both host-only and host:port with path_with_query = "*" must fail cleanly with HttpRequestUriInvalid.
  let err_host = run_asterisk_case("example.com".into(), "http://example.com".into()).await;
  assert!(err_host.contains("HttpRequestUriInvalid"), "expected HttpRequestUriInvalid for host with '*', got: {err_host}");

  let host_port = format!("127.0.0.1:{}", addr.port());
  let err_host_port = run_asterisk_case(host_port.clone(), format!("http://{host_port}")).await;
  assert!(err_host_port.contains("HttpRequestUriInvalid"), "expected HttpRequestUriInvalid for host:port with '*', got: {err_host_port}");
  assert!(!server_hit.load(Ordering::SeqCst), "asterisk-form request must be rejected before contacting upstream");

  server_task.abort();
  let _ = server_task.await;
}

#[tokio::test]
async fn wasi_http_sequential_outbound_requests_exceeding_stream_limit_succeed() {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  const TOTAL_REQUESTS: u32 = 6;
  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
  let authority = format!("127.0.0.1:{}", listener.local_addr().expect("addr").port());
  let auth_len = authority.len();
  let served = Arc::new(AtomicUsize::new(0));
  let served_srv = Arc::clone(&served);

  let server_task = tokio::spawn(async move {
    for _ in 0..TOTAL_REQUESTS {
      let Ok((mut sock, _)) = listener.accept().await else { break };
      let mut buf = [0u8; 512];
      let _ = sock.read(&mut buf).await;
      served_srv.fetch_add(1, Ordering::SeqCst);
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    }
  });

  // Single WasiHttpProxy invocation that performs TOTAL_REQUESTS sequential outbound requests,
  // reading each response stream to EOF before starting the next request.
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
    (data (i32.const 1280) "/seq")
    (data (i32.const 1400) "done")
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
  (alias export $io-streams "input-stream" (type $is-ty))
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
  (core func $c-in-resp-consume (canon lower (func $in-resp-consume) (memory $mem)))
  (core func $c-in-body-stream (canon lower (func $in-body-stream) (memory $mem)))
  (core func $c-in-stream-read (canon lower (func $in-stream-read) (memory $mem) (realloc $realloc)))
  (core func $c-in-stream-drop (canon resource.drop $is-ty))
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
    (import "env" "in-resp-consume" (func $in-resp-consume (param i32 i32)))
    (import "env" "in-body-stream" (func $in-body-stream (param i32 i32)))
    (import "env" "in-stream-read" (func $in-stream-read (param i32 i64 i32)))
    (import "env" "in-stream-drop" (func $in-stream-drop (param i32)))
    (import "env" "resp-new" (func $resp-new (param i32) (result i32)))
    (import "env" "resp-set-status" (func $resp-set-status (param i32 i32) (result i32)))
    (import "env" "resp-body" (func $resp-body (param i32 i32)))
    (import "env" "body-write" (func $body-write (param i32 i32)))
    (import "env" "body-finish" (func $body-finish (param i32 i32 i32 i32)))
    (import "env" "outparam-set" (func $outparam-set (param i32 i32 i32 i32 i64 i32 i32 i32 i32)))
    (import "env" "out-stream-write" (func $out-stream-write (param i32 i32 i32 i32)))
    (import "env" "out-stream-drop" (func $out-stream-drop (param i32)))

    (func (export "handle") (param $req i32) (param $out i32)
      (local $i i32)
      (local $oreq i32)
      (local $fut i32)
      (local $poll i32)
      (local $iresp i32)
      (local $ibody i32)
      (local $istream i32)
      (local $resp i32)
      (local $obody i32)
      (local $ostream i32)

      (loop $req_loop
        (local.set $oreq (call $out-req-new (call $fields-new)))
        (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
        (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len})))
        (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 4)))
        (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048))
        (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0))
          (then
            (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2056)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
            (return)
          )
        )
        (local.set $fut (i32.load (i32.const 2056)))
        (local.set $poll (call $fut-sub (local.get $fut)))
        (call $poll-block (local.get $poll))
        (call $poll-drop (local.get $poll))
        (call $fut-get (local.get $fut) (i32.const 2304))
        (local.set $iresp (i32.load (i32.const 2328)))
        (call $in-resp-consume (local.get $iresp) (i32.const 2560))
        (local.set $ibody (i32.load (i32.const 2564)))
        (call $in-body-stream (local.get $ibody) (i32.const 2600))
        (local.set $istream (i32.load (i32.const 2604)))
        ;; Drain stream to EOF without dropping incoming-response/body first, verifying EOF releases permit.
        (block $eof
          (loop $drain
            (call $in-stream-read (local.get $istream) (i64.const 64) (i32.const 2700))
            (br_if $eof (i32.ne (i32.load8_u (i32.const 2700)) (i32.const 0)))
            (br $drain)
          )
        )
        (call $in-stream-drop (local.get $istream))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $req_loop (i32.lt_u (local.get $i) (i32.const {TOTAL_REQUESTS})))
      )

      (local.set $resp (call $resp-new (call $fields-new)))
      (drop (call $resp-set-status (local.get $resp) (i32.const 200)))
      (call $resp-body (local.get $resp) (i32.const 3000))
      (local.set $obody (i32.load (i32.const 3004)))
      (call $body-write (local.get $obody) (i32.const 3040))
      (local.set $ostream (i32.load (i32.const 3044)))
      (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
      (call $out-stream-write (local.get $ostream) (i32.const 1400) (i32.const 4) (i32.const 3100))
      (call $out-stream-drop (local.get $ostream))
      (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 3200))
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
      (export "in-resp-consume" (func $c-in-resp-consume))
      (export "in-body-stream" (func $c-in-body-stream))
      (export "in-stream-read" (func $c-in-stream-read))
      (export "in-stream-drop" (func $c-in-stream-drop))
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
  let wasm = wat::parse_str(&wat).expect("parse sequential outbound wat");

  let limits = WasmResourceLimits { max_open_http_streams: 2, ..Default::default() };
  let loader = WasmPluginLoader::new(limits)
    .expect("loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_outbound_hosts([format!("http://{authority}")])
    .expect("allow host")
    .with_allow_loopback_http(true);

  let ctx = Context::new();
  let obs = WasmPluginObserver::new();
  let comp = loader.load_bytes("wasi-http-seq-permits", wasm, ComponentOptions::new().with_observer(obs.clone())).await.expect("load");
  let fiber = ctx.use_component(comp).expect("mount");
  fiber.await_active().await.expect("active");
  let handle = obs.latest_handle().expect("handle");

  let resp = handle
    .handle_wasi_http_request(WasiHttpIncomingRequestData {
      method: "GET".into(),
      scheme: Some("http".into()),
      authority: Some("localhost".into()),
      path_with_query: Some("/".into()),
      headers: Vec::new(),
      body: Vec::new(),
    })
    .await
    .expect("6 sequential outbound requests must succeed with max_open_http_streams=2");
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"done");
  assert_eq!(served.load(Ordering::SeqCst), TOTAL_REQUESTS as usize);

  fiber.dispose().await.expect("dispose");
  let _ = server_task.await;
}

#[tokio::test]
async fn wasi_http_dropping_untaken_future_incoming_response_frees_permit_immediately() {
  use std::sync::Arc;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::sync::Notify;

  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
  let authority = format!("127.0.0.1:{}", listener.local_addr().expect("addr").port());
  let auth_len = authority.len();
  let release = Arc::new(Notify::new());
  let rel_srv = Arc::clone(&release);

  let server_task = tokio::spawn(async move {
    let mut held = Vec::new();
    loop {
      tokio::select! {
        accepted = listener.accept() => {
          let Ok((mut sock, _)) = accepted else { break };
          let mut buf = [0u8; 512];
          let n = sock.read(&mut buf).await.unwrap_or(0);
          if buf[..n].starts_with(b"GET /fast") {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfast").await;
          } else {
            held.push(sock);
          }
        }
        _ = rel_srv.notified() => break,
      }
    }
    drop(held);
  });

  // Single WasiHttpProxy invocation with max_open_http_streams=1:
  // 1) Starts GET /stall and immediately drops the untaken future-incoming-response.
  // 2) Immediately starts GET /fast and returns its body.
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
    (data (i32.const 1280) "/stall")
    (data (i32.const 1300) "/fast")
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
  (core func $c-fut-drop (canon resource.drop $fut-resp-ty))
  (core func $c-fut-sub (canon lower (func $fut-sub)))
  (core func $c-poll-block (canon lower (func $poll-block)))
  (core func $c-poll-drop (canon resource.drop $poll-ty))
  (core func $c-fut-get (canon lower (func $fut-get) (memory $mem) (realloc $realloc)))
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
    (import "env" "fut-drop" (func $fut-drop (param i32)))
    (import "env" "fut-sub" (func $fut-sub (param i32) (result i32)))
    (import "env" "poll-block" (func $poll-block (param i32)))
    (import "env" "poll-drop" (func $poll-drop (param i32)))
    (import "env" "fut-get" (func $fut-get (param i32 i32)))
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
      (local $oreq i32)
      (local $fut i32)
      (local $poll i32)
      (local $iresp i32)
      (local $ibody i32)
      (local $istream i32)
      (local $chunk_ptr i32)
      (local $chunk_len i32)
      (local $resp i32)
      (local $obody i32)
      (local $ostream i32)

      ;; 1. Start GET /stall and immediately drop the untaken future-incoming-response.
      (local.set $oreq (call $out-req-new (call $fields-new)))
      (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
      (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len})))
      (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 6)))
      (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048))
      (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0))
        (then
          (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2056)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
          (return)
        )
      )
      (call $fut-drop (i32.load (i32.const 2056)))

      ;; 2. Immediately start GET /fast using the same sole permit.
      (local.set $oreq (call $out-req-new (call $fields-new)))
      (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
      (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len})))
      (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1300) (i32.const 5)))
      (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048))
      (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0))
        (then
          (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2056)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
          (return)
        )
      )
      (local.set $fut (i32.load (i32.const 2056)))
      (local.set $poll (call $fut-sub (local.get $fut)))
      (call $poll-block (local.get $poll))
      (call $poll-drop (local.get $poll))
      (call $fut-get (local.get $fut) (i32.const 2304))
      (local.set $iresp (i32.load (i32.const 2328)))
      (call $in-resp-consume (local.get $iresp) (i32.const 2560))
      (local.set $ibody (i32.load (i32.const 2564)))
      (call $in-body-stream (local.get $ibody) (i32.const 2600))
      (local.set $istream (i32.load (i32.const 2604)))
      (call $in-stream-read (local.get $istream) (i64.const 64) (i32.const 2700))
      (local.set $chunk_ptr (i32.load (i32.const 2704)))
      (local.set $chunk_len (i32.load (i32.const 2708)))

      (local.set $resp (call $resp-new (call $fields-new)))
      (drop (call $resp-set-status (local.get $resp) (i32.const 200)))
      (call $resp-body (local.get $resp) (i32.const 3000))
      (local.set $obody (i32.load (i32.const 3004)))
      (call $body-write (local.get $obody) (i32.const 3040))
      (local.set $ostream (i32.load (i32.const 3044)))
      (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
      (call $out-stream-write (local.get $ostream) (local.get $chunk_ptr) (local.get $chunk_len) (i32.const 3100))
      (call $out-stream-drop (local.get $ostream))
      (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 3200))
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
      (export "fut-drop" (func $c-fut-drop))
      (export "fut-sub" (func $c-fut-sub))
      (export "poll-block" (func $c-poll-block))
      (export "poll-drop" (func $c-poll-drop))
      (export "fut-get" (func $c-fut-get))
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
  let wasm = wat::parse_str(&wat).expect("parse drop untaken future wat");

  let limits = WasmResourceLimits { max_open_http_streams: 1, ..Default::default() };
  let loader = WasmPluginLoader::new(limits)
    .expect("loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_outbound_hosts([format!("http://{authority}")])
    .expect("allow host")
    .with_allow_loopback_http(true);

  let ctx = Context::new();
  let obs = WasmPluginObserver::new();
  let comp = loader.load_bytes("wasi-http-drop-untaken", wasm, ComponentOptions::new().with_observer(obs.clone())).await.expect("load");
  let fiber = ctx.use_component(comp).expect("mount");
  fiber.await_active().await.expect("active");
  let handle = obs.latest_handle().expect("handle");

  let resp = handle
    .handle_wasi_http_request(WasiHttpIncomingRequestData {
      method: "GET".into(),
      scheme: Some("http".into()),
      authority: Some("localhost".into()),
      path_with_query: Some("/".into()),
      headers: Vec::new(),
      body: Vec::new(),
    })
    .await
    .expect("dropping untaken future-incoming-response must free permit immediately");
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"fast");

  release.notify_waiters();
  fiber.dispose().await.expect("dispose");
  server_task.abort();
  let _ = server_task.await;
}

#[tokio::test]
async fn cordis_plugin_apply_outbound_request_resets_wasi_http_permits() {
  use std::sync::Arc;
  use tokio::io::AsyncReadExt;
  use tokio::sync::Notify;

  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
  let authority = format!("127.0.0.1:{}", listener.local_addr().expect("addr").port());
  let auth_len = authority.len();
  let release = Arc::new(Notify::new());
  let rel_srv = Arc::clone(&release);

  let server_task = tokio::spawn(async move {
    let mut held = Vec::new();
    for _ in 0..2 {
      tokio::select! {
        accepted = listener.accept() => {
          if let Ok((mut sock, _)) = accepted {
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            held.push(sock);
          }
        }
        _ = rel_srv.notified() => break,
      }
    }
    rel_srv.notified().await;
    drop(held);
  });

  // A cordis:plugin/guest@1.0.0 component that starts an outbound HTTP request during apply()
  // and leaks the future handle, then starts another outbound HTTP request during on-call().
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
      (local.get $ptr))
    (data (i32.const 1024) "{authority}")
    (data (i32.const 1280) "/init")
    (data (i32.const 1400) "started")
    (data (i32.const 1416) "handle-failed")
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

  (core func $c-fields-new (canon lower (func $fields-new)))
  (core func $c-out-req-new (canon lower (func $out-req-new)))
  (core func $c-out-req-set-scheme (canon lower (func $out-req-set-scheme) (memory $mem)))
  (core func $c-out-req-set-authority (canon lower (func $out-req-set-authority) (memory $mem)))
  (core func $c-out-req-set-path (canon lower (func $out-req-set-path) (memory $mem)))
  (core func $c-oh-handle (canon lower (func $oh-handle) (memory $mem) (realloc $realloc)))

  (core module $impl
    (import "env" "memory" (memory 2))
    (import "env" "fields-new" (func $fields-new (result i32)))
    (import "env" "out-req-new" (func $out-req-new (param i32) (result i32)))
    (import "env" "out-req-set-scheme" (func $out-req-set-scheme (param i32 i32 i32 i32 i32) (result i32)))
    (import "env" "out-req-set-authority" (func $out-req-set-authority (param i32 i32 i32 i32) (result i32)))
    (import "env" "out-req-set-path" (func $out-req-set-path (param i32 i32 i32 i32) (result i32)))
    (import "env" "oh-handle" (func $oh-handle (param i32 i32 i32 i32)))

    (func $start-outbound (result i32)
      (local $req i32)
      (local.set $req (call $out-req-new (call $fields-new)))
      (drop (call $out-req-set-scheme (local.get $req) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
      (drop (call $out-req-set-authority (local.get $req) (i32.const 1) (i32.const 1024) (i32.const {auth_len})))
      (drop (call $out-req-set-path (local.get $req) (i32.const 1) (i32.const 1280) (i32.const 5)))
      (call $oh-handle (local.get $req) (i32.const 0) (i32.const 0) (i32.const 2048))
      (i32.load8_u (i32.const 2048))
    )

    (func (export "apply") (param i32 i32) (result i32)
      (drop (call $start-outbound))
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256))
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (if (i32.eqz (call $start-outbound))
        (then
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 1400))
          (i32.store (i32.const 264) (i32.const 7))
        )
        (else
          (i32.store (i32.const 256) (i32.const 1))
          (i32.store (i32.const 260) (i32.const 1416))
          (i32.store (i32.const 264) (i32.const 13))
        )
      )
      (i32.const 256))
    (func (export "dispose"))
  )

  (core instance $i (instantiate $impl
    (with "env" (instance
      (export "memory" (memory $mem))
      (export "fields-new" (func $c-fields-new))
      (export "out-req-new" (func $c-out-req-new))
      (export "out-req-set-scheme" (func $c-out-req-set-scheme))
      (export "out-req-set-authority" (func $c-out-req-set-authority))
      (export "out-req-set-path" (func $c-out-req-set-path))
      (export "oh-handle" (func $c-oh-handle))
    ))
  ))

  (func $a (param "config" (list u8)) (result (result (error string))) (canon lift (core func $i "apply") (memory $mem) (realloc $realloc)))
  (func $e (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
  (func $c (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $i "on-call") (memory $mem) (realloc $realloc)))
  (func $dp (canon lift (core func $i "dispose")))
  (instance $g (export "apply" (func $a)) (export "on-event" (func $e)) (export "on-call" (func $c)) (export "dispose" (func $dp)))
  (export "cordis:plugin/guest@1.0.0" (instance $g))
)"#
  );
  let wasm = wat::parse_str(&wat).expect("parse apply outbound leak wat");

  let limits = WasmResourceLimits { max_concurrent_instances: Some(1), max_open_http_streams: 1, ..Default::default() };
  let loader = WasmPluginLoader::new(limits)
    .expect("loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_outbound_hosts([format!("http://{authority}")])
    .expect("allow host")
    .with_allow_loopback_http(true);

  let ctx = Context::new();
  let obs = WasmPluginObserver::new();
  let comp = loader.load_bytes("cordis-apply-outbound-leak", wasm, ComponentOptions::new().with_observer(obs.clone())).await.expect("load plugin");
  let fiber = ctx.use_component(comp).expect("mount plugin");
  fiber.await_active().await.expect("active plugin");
  let handle = obs.latest_handle().expect("handle");

  let res = handle.call_service_bytes("s", "after-apply", b"").await.expect("outbound request after apply must not be starved by leaked init permit");
  assert_eq!(res, b"started");

  release.notify_waiters();
  fiber.dispose().await.expect("dispose plugin");
  server_task.abort();
  let _ = server_task.await;
}

#[tokio::test]
async fn wasi_http_proxy_max_concurrent_instances_validation_serialization_and_parallel_default() {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::sync::{Barrier, Notify};

  // 1. Some(0) must fail validate() and WasmPluginLoader::new().
  let zero_limits = WasmResourceLimits { max_concurrent_instances: Some(0), ..Default::default() };
  let val_err = zero_limits.validate().expect_err("Some(0) max_concurrent_instances must fail validate()");
  assert!(val_err.to_string().contains("max_concurrent_instances"), "unexpected error: {val_err}");
  assert!(WasmPluginLoader::new(zero_limits).is_err(), "WasmPluginLoader::new must reject Some(0)");

  let mk_req = || WasiHttpIncomingRequestData {
    method: "GET".to_owned(),
    scheme: Some("http".to_owned()),
    authority: Some("localhost".to_owned()),
    path_with_query: Some("/".to_owned()),
    headers: Vec::new(),
    body: Vec::new(),
  };

  // 2. Some(1) must serialize concurrent WasiHttpProxy requests instead of clamping up to 8.
  let ser_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind ser");
  let ser_auth = format!("127.0.0.1:{}", ser_listener.local_addr().expect("addr").port());
  let in_flight = Arc::new(AtomicUsize::new(0));
  let max_in_flight = Arc::new(AtomicUsize::new(0));
  let arrived = Arc::new(AtomicUsize::new(0));
  let first_arrived = Arc::new(Notify::new());
  let release_first = Arc::new(Notify::new());

  let (if_srv, mif_srv, arr_srv, fa_srv, rf_srv) = (Arc::clone(&in_flight), Arc::clone(&max_in_flight), Arc::clone(&arrived), Arc::clone(&first_arrived), Arc::clone(&release_first));
  let ser_task = tokio::spawn(async move {
    let mut conns = Vec::new();
    for idx in 0..2 {
      let (mut sock, _) = ser_listener.accept().await.expect("accept ser");
      let (if_c, mif_c, arr_c, fa_c, rf_c) = (Arc::clone(&if_srv), Arc::clone(&mif_srv), Arc::clone(&arr_srv), Arc::clone(&fa_srv), Arc::clone(&rf_srv));
      conns.push(tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let _ = sock.read(&mut buf).await;
        let cur = if_c.fetch_add(1, Ordering::SeqCst) + 1;
        mif_c.fetch_max(cur, Ordering::SeqCst);
        arr_c.fetch_add(1, Ordering::SeqCst);
        if idx == 0 {
          fa_c.notify_one();
          rf_c.notified().await;
        }
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nserial").await;
        if_c.fetch_sub(1, Ordering::SeqCst);
      }));
    }
    for c in conns {
      let _ = c.await;
    }
  });

  let ctx = Context::new();
  let ser_loader = WasmPluginLoader::new(WasmResourceLimits { max_concurrent_instances: Some(1), ..Default::default() })
    .expect("ser loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_outbound_hosts([format!("http://{ser_auth}")])
    .expect("allow ser")
    .with_allow_loopback_http(true);
  let obs_ser = WasmPluginObserver::new();
  let comp_ser = ser_loader.load_bytes("ser-proxy", build_wasi_http_outbound_client_wasm(&ser_auth, "/ser"), ComponentOptions::new().with_observer(obs_ser.clone())).await.expect("load ser");
  let fiber_ser = ctx.use_component(comp_ser).expect("mount ser");
  fiber_ser.await_active().await.expect("active ser");
  let h_ser = obs_ser.latest_handle().expect("ser handle");

  let h1 = h_ser.clone();
  let h2 = h_ser.clone();
  let t1 = tokio::spawn(async move { h1.handle_wasi_http_request(mk_req()).await });
  let t2 = tokio::spawn(async move { h2.handle_wasi_http_request(mk_req()).await });

  first_arrived.notified().await;
  for _ in 0..32 {
    tokio::task::yield_now().await;
  }
  assert_eq!(arrived.load(Ordering::SeqCst), 1, "second request must wait while max_concurrent_instances=Some(1)");
  assert_eq!(in_flight.load(Ordering::SeqCst), 1, "only one request may be in-flight with max_concurrent_instances=Some(1)");
  release_first.notify_one();

  let r1 = t1.await.expect("join t1").expect("r1");
  let r2 = t2.await.expect("join t2").expect("r2");
  assert_eq!(r1.body, b"serial");
  assert_eq!(r2.body, b"serial");
  assert_eq!(max_in_flight.load(Ordering::SeqCst), 1, "max_concurrent_instances=Some(1) must serialize proxy requests");
  let _ = ser_task.await;
  fiber_ser.dispose().await.expect("dispose ser");

  // 3. None preserves parallel WasiHttpProxy dispatch (2 requests overlap at Barrier).
  let par_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind par");
  let par_auth = format!("127.0.0.1:{}", par_listener.local_addr().expect("addr").port());
  let barrier = Arc::new(Barrier::new(2));
  let par_task = tokio::spawn(async move {
    let mut conns = Vec::new();
    for _ in 0..2 {
      let (mut sock, _) = par_listener.accept().await.expect("accept par");
      let b = Arc::clone(&barrier);
      conns.push(tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let _ = sock.read(&mut buf).await;
        b.wait().await;
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nparallel").await;
      }));
    }
    for c in conns {
      let _ = c.await;
    }
  });

  let par_loader = WasmPluginLoader::new(WasmResourceLimits { max_concurrent_instances: None, ..Default::default() })
    .expect("par loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_outbound_hosts([format!("http://{par_auth}")])
    .expect("allow par")
    .with_allow_loopback_http(true);
  let obs_par = WasmPluginObserver::new();
  let comp_par = par_loader.load_bytes("par-proxy", build_wasi_http_outbound_client_wasm(&par_auth, "/par"), ComponentOptions::new().with_observer(obs_par.clone())).await.expect("load par");
  let fiber_par = ctx.use_component(comp_par).expect("mount par");
  fiber_par.await_active().await.expect("active par");
  let h_par = obs_par.latest_handle().expect("par handle");

  let (p1, p2) = tokio::time::timeout(std::time::Duration::from_secs(3), async { tokio::join!(h_par.handle_wasi_http_request(mk_req()), h_par.handle_wasi_http_request(mk_req())) })
    .await
    .expect("max_concurrent_instances=None must preserve parallel proxy dispatch");
  assert_eq!(p1.expect("p1").body, b"parallel");
  assert_eq!(p2.expect("p2").body, b"parallel");
  let _ = par_task.await;
  fiber_par.dispose().await.expect("dispose par");
}
