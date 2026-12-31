#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Shared WASI WAT component import/export preambles deduplicated across
//! `wasi_sockets.rs`, `wasi_cli_command.rs`, `wasi_http_proxy.rs`, `wasi_cloud.rs`, and `security_and_faults.rs`.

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

/// Imports standalone `wasi:otel/tracing@0.2.0-rc.2` as `$tr` with all record/enum/variant types
/// and `outer-span-context`, `on-start`, and `on-end`.
pub(crate) const WAT_OTEL_TRACING_IMPORT: &str = r#"
  (import "wasi:otel/tracing@0.2.0-rc.2" (instance $tr
    (type $dt-def (record (field "seconds" u64) (field "nanoseconds" u32)))
    (export "datetime" (type $dt (eq $dt-def)))
    (type $kv-def (record (field "key" string) (field "value" string)))
    (export "key-value" (type $kv (eq $kv-def)))
    (type $scope-def (record (field "name" string) (field "version" (option string)) (field "schema-url" (option string)) (field "attributes" (list $kv))))
    (export "instrumentation-scope" (type $scope (eq $scope-def)))
    (type $flags-def (flags "sampled"))
    (export "trace-flags" (type $flags (eq $flags-def)))
    (type $ctx-def (record (field "trace-id" string) (field "span-id" string) (field "trace-flags" $flags) (field "is-remote" bool) (field "trace-state" (list (tuple string string)))))
    (export "span-context" (type $ctx (eq $ctx-def)))
    (type $kind-def (enum "client" "server" "producer" "consumer" "internal"))
    (export "span-kind" (type $kind (eq $kind-def)))
    (type $ev-def (record (field "name" string) (field "time" $dt) (field "attributes" (list $kv))))
    (export "event" (type $ev (eq $ev-def)))
    (type $link-def (record (field "span-context" $ctx) (field "attributes" (list $kv))))
    (export "link" (type $link (eq $link-def)))
    (type $status-def (variant (case "unset") (case "ok") (case "error" string)))
    (export "status" (type $status (eq $status-def)))
    (type $sd-def (record
      (field "name" string) (field "span-context" $ctx) (field "parent-span-id" string) (field "span-kind" $kind)
      (field "start-time" $dt) (field "end-time" $dt) (field "attributes" (list $kv)) (field "events" (list $ev))
      (field "links" (list $link)) (field "status" $status) (field "instrumentation-scope" $scope)
      (field "dropped-attributes" u32) (field "dropped-events" u32) (field "dropped-links" u32)
    ))
    (export "span-data" (type $sd (eq $sd-def)))
    (export "outer-span-context" (func (result $ctx)))
    (export "on-start" (func (param "context" $ctx)))
    (export "on-end" (func (param "span-data" $sd)))
  ))
"#;

/// Imports `wasi:otel/tracing@0.2.0-rc.2` as `$otel_tracing` reusing outer `$dt`, `$kv`, and `$is` types.
pub(crate) const WAT_OTEL_TRACING_SHARED_TYPES_IMPORT: &str = r#"
  (import "wasi:otel/tracing@0.2.0-rc.2" (instance $otel_tracing
    (alias outer 1 $dt (type $tdt))
    (alias outer 1 $kv (type $tkv))
    (alias outer 1 $is (type $tis))
    (type $tf_def (flags "sampled"))
    (export "trace-flags" (type $tf (eq $tf_def)))
    (type $sc_def (record (field "trace-id" string) (field "span-id" string) (field "trace-flags" $tf) (field "is-remote" bool) (field "trace-state" (list (tuple string string)))))
    (export "span-context" (type $sc (eq $sc_def)))
    (type $sk_def (enum "client" "server" "producer" "consumer" "internal"))
    (export "span-kind" (type $sk (eq $sk_def)))
    (type $ev_def (record (field "name" string) (field "time" $tdt) (field "attributes" (list $tkv))))
    (export "event" (type $ev (eq $ev_def)))
    (type $lk_def (record (field "span-context" $sc) (field "attributes" (list $tkv))))
    (export "link" (type $lk (eq $lk_def)))
    (type $st_def (variant (case "unset") (case "ok") (case "error" string)))
    (export "status" (type $st (eq $st_def)))
    (type $sd_def (record
      (field "name" string) (field "span-context" $sc) (field "parent-span-id" string) (field "span-kind" $sk)
      (field "start-time" $tdt) (field "end-time" $tdt) (field "attributes" (list $tkv)) (field "events" (list $ev))
      (field "links" (list $lk)) (field "status" $st) (field "instrumentation-scope" $tis)
      (field "dropped-attributes" u32) (field "dropped-events" u32) (field "dropped-links" u32)))
    (export "span-data" (type $sd (eq $sd_def)))
    (export "on-end" (func (param "span-data" $sd)))
  ))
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
pub(crate) const WAT_HTTP_INCOMING_HANDLER_EXPORT: &str = r#"
  (alias export $http-types "incoming-request" (type $inc-req))
  (alias export $http-types "response-outparam" (type $resp-out))
  (func $lifted-handle (param "request" (own $inc-req)) (param "response-out" (own $resp-out)) (canon lift (core func $impl_inst "handle")))
  (instance $ih (export "incoming-request" (type $inc-req)) (export "response-outparam" (type $resp-out)) (export "handle" (func $lifted-handle)))
  (export "wasi:http/incoming-handler@0.2.0" (instance $ih))
"#;
