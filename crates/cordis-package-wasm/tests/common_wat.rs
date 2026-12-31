#![allow(dead_code)]

//! Shared WASI WAT component import/export preambles deduplicated across
//! `wasi_sockets.rs`, `wasi_cli_command.rs`, `wasi_http_proxy.rs`, and `security_and_faults.rs`.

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
