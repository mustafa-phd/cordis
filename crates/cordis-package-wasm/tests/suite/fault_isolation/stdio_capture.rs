use std::sync::{Arc, Mutex};

use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_package_wasm::{
  WasmLifecycleStage, WasmLogLevel, WasmLogSink, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceLimits, WasmTrapKind, WasmTrustPolicy, WasmWasiPolicy,
  WasmWasiStdioMode,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct LogRecord {
  plugin: String,
  level: WasmLogLevel,
  message: String,
}

#[derive(Clone, Default)]
struct TestLogSink {
  records: Arc<Mutex<Vec<LogRecord>>>,
}

impl TestLogSink {
  fn new() -> Self {
    Self::default()
  }

  fn sink(&self) -> WasmLogSink {
    let records = Arc::clone(&self.records);
    Arc::new(move |plugin, level, message| {
      records.lock().unwrap().push(LogRecord { plugin: plugin.to_owned(), level, message: message.to_owned() });
    })
  }

  fn snapshot(&self) -> Vec<LogRecord> {
    self.records.lock().unwrap().clone()
  }
}

fn escape_wat_bytes(bytes: &[u8]) -> String {
  let mut out = String::with_capacity(bytes.len() * 3);
  for &b in bytes {
    out.push_str(&format!("\\{b:02x}"));
  }
  out
}

/// Builds a `cordis:plugin@1.0.0` component that writes to WASI stdout/stderr via
/// `wasi:cli/stdout@0.2.0`, `wasi:cli/stderr@0.2.0`, and `wasi:io/streams@0.2.0`,
/// and optionally traps in `apply`, `on-event`, `on-call`, or `dispose`.
#[allow(clippy::too_many_arguments)]
fn build_wasi_stdio_plugin(
  init_stdout: &[u8], init_stderr: &[u8], trap_in_init: bool, event_stdout: &[u8], event_stderr: &[u8], trap_in_event: bool, call_stderr: &[u8], trap_in_call: bool, dispose_stderr: &[u8],
  trap_in_dispose: bool,
) -> Vec<u8> {
  let mut data_segments = String::new();
  let mut offset = 1024usize;
  let mut place = |bytes: &[u8]| -> (usize, usize) {
    let ptr = offset;
    let len = bytes.len();
    if !bytes.is_empty() {
      let escaped = escape_wat_bytes(bytes);
      data_segments.push_str(&format!("    (data (i32.const {ptr}) \"{escaped}\")\n"));
      offset += len + 16;
    }
    (ptr, len)
  };

  let (init_out_ptr, init_out_len) = place(init_stdout);
  let (init_err_ptr, init_err_len) = place(init_stderr);
  let (ev_out_ptr, ev_out_len) = place(event_stdout);
  let (ev_err_ptr, ev_err_len) = place(event_stderr);
  let (call_err_ptr, call_err_len) = place(call_stderr);
  let (disp_err_ptr, disp_err_len) = place(dispose_stderr);

  let write_call = |func: &str, ptr: usize, len: usize| -> String { if len == 0 { String::new() } else { format!("      (call ${func} (i32.const {ptr}) (i32.const {len}))\n") } };

  let init_trap = if trap_in_init { "      (unreachable)\n" } else { "" };
  let event_trap = if trap_in_event { "      (unreachable)\n" } else { "" };
  let call_trap = if trap_in_call { "      (unreachable)\n" } else { "" };
  let dispose_trap = if trap_in_dispose { "      (unreachable)\n" } else { "" };

  let init_body = format!("{}{}{}", write_call("write_stdout", init_out_ptr, init_out_len), write_call("write_stderr", init_err_ptr, init_err_len), init_trap);
  let event_body = format!("{}{}{}", write_call("write_stdout", ev_out_ptr, ev_out_len), write_call("write_stderr", ev_err_ptr, ev_err_len), event_trap);
  let call_body = format!("{}{}", write_call("write_stderr", call_err_ptr, call_err_len), call_trap);
  let dispose_body = format!("{}{}", write_call("write_stderr", disp_err_ptr, disp_err_len), dispose_trap);
  let lifts = crate::common::GUEST_LIFTS_AND_EXPORT_WAT;

  let wat = format!(
    r#"
(component
  (import "wasi:io/error@0.2.0" (instance $io_err
    (export "error" (type $error (sub resource)))
  ))
  (alias export $io_err "error" (type $error_t))
  (import "wasi:io/streams@0.2.0" (instance $streams
    (export "error" (type $err_alias (eq $error_t)))
    (type $stream_error (variant (case "last-operation-failed" (own $err_alias)) (case "closed")))
    (export "stream-error" (type $stream_error_t (eq $stream_error)))
    (export "output-stream" (type $output_stream (sub resource)))
    (export "[method]output-stream.blocking-write-and-flush"
      (func (param "self" (borrow $output_stream)) (param "contents" (list u8)) (result (result (error $stream_error_t)))))
  ))
  (alias export $streams "output-stream" (type $out_stream_t))
  (import "wasi:cli/stdout@0.2.0" (instance $cli_stdout
    (export "output-stream" (type $stdout_stream (eq $out_stream_t)))
    (export "get-stdout" (func (result (own $stdout_stream))))
  ))
  (import "wasi:cli/stderr@0.2.0" (instance $cli_stderr
    (export "output-stream" (type $stderr_stream (eq $out_stream_t)))
    (export "get-stderr" (func (result (own $stderr_stream))))
  ))

  (core module $mem_mod
    (memory (export "memory") 4)
    (global $bump (mut i32) (i32.const 65536))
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

  (alias export $cli_stdout "get-stdout" (func $get_stdout))
  (alias export $cli_stderr "get-stderr" (func $get_stderr))
  (alias export $streams "[method]output-stream.blocking-write-and-flush" (func $blocking_write))

  (core func $core_get_stdout (canon lower (func $get_stdout)))
  (core func $core_get_stderr (canon lower (func $get_stderr)))
  (core func $core_blocking_write (canon lower (func $blocking_write) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 4))
    (import "env" "get_stdout" (func $get_stdout (result i32)))
    (import "env" "get_stderr" (func $get_stderr (result i32)))
    (import "env" "blocking_write" (func $blocking_write (param i32 i32 i32 i32)))

{data_segments}
    (func $write_stdout (param $ptr i32) (param $len i32)
      (local $h i32)
      (local.set $h (call $get_stdout))
      (call $blocking_write (local.get $h) (local.get $ptr) (local.get $len) (i32.const 128))
    )

    (func $write_stderr (param $ptr i32) (param $len i32)
      (local $h i32)
      (local.set $h (call $get_stderr))
      (call $blocking_write (local.get $h) (local.get $ptr) (local.get $len) (i32.const 128))
    )

    (func (export "apply") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
{init_body}
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
{event_body}
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-call") (param i32 i32 i32 i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
{call_body}
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get $payload_ptr))
      (i32.store (i32.const 264) (local.get $payload_len))
      (i32.const 256)
    )

    (func (export "dispose")
{dispose_body}
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "get_stdout" (func $core_get_stdout))
      (export "get_stderr" (func $core_get_stderr))
      (export "blocking_write" (func $core_blocking_write))
    ))
  ))

  {lifts}
)
"#
  );
  wat::parse_str(&wat).expect("valid cordis:plugin@1.0.0 WASI stdio WAT component")
}

#[tokio::test]
async fn forwards_wasi_stdout_and_stderr_to_log_sink_without_reemitting_on_pooled_reuse() {
  let sink = TestLogSink::new();
  let loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(sink.sink());

  let wasm = build_wasi_stdio_plugin(b"init-out-1\ninit-out-2\n", b"init-err-1\n", false, b"event-out\n", b"event-err\n", false, b"", false, b"dispose-err\n", false);
  let compiled = loader.compile_bytes_async("stdio-plugin", wasm).await.expect("compile");
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(compiled, Inject::empty(), Some(observer.clone()));

  let ctx = Context::new();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).expect("mount");
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle");

  let after_init = sink.snapshot();
  assert_eq!(after_init.len(), 3, "expected 2 stdout + 1 stderr init lines, got: {after_init:?}");
  assert_eq!(after_init[0].level, WasmLogLevel::Info);
  assert_eq!(after_init[0].message, "init-out-1");
  assert_eq!(after_init[1].message, "init-out-2");
  assert_eq!(after_init[2].level, WasmLogLevel::Error);
  assert_eq!(after_init[2].message, "init-err-1");

  // First event call emits only its own stdout + stderr lines (does not re-emit init lines).
  handle.call_event_bytes("ping", b"1").await.expect("call 1");
  let after_call_1 = sink.snapshot();
  assert_eq!(after_call_1.len(), 5, "expected +2 lines from first event");
  assert_eq!(after_call_1[3].level, WasmLogLevel::Info);
  assert_eq!(after_call_1[3].message, "event-out");
  assert_eq!(after_call_1[4].level, WasmLogLevel::Error);
  assert_eq!(after_call_1[4].message, "event-err");

  // Second event call on the same pooled instance emits +2 lines (never replays call 1).
  handle.call_event_bytes("ping", b"2").await.expect("call 2");
  let after_call_2 = sink.snapshot();
  assert_eq!(after_call_2.len(), 7, "expected +2 lines from second event");

  // Disposal flushes dispose stderr line.
  fiber.dispose().await.expect("dispose");
  let after_dispose = sink.snapshot();
  assert_eq!(after_dispose.len(), 8);
  assert_eq!(after_dispose[7].level, WasmLogLevel::Error);
  assert_eq!(after_dispose[7].message, "dispose-err");
}

#[tokio::test]
async fn attaches_stderr_excerpt_on_traps_across_apply_event_call_and_dispose() {
  let loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  // 1. Trap in `apply` attaches stderr excerpt to the fiber error message.
  let init_trap_wasm = build_wasi_stdio_plugin(b"", b"panicked at init: boom-init\n", true, b"", b"", false, b"", false, b"", false);
  let ctx = Context::new();
  let comp = loader.into_component(loader.compile_bytes_async("init-trapper", init_trap_wasm).await.unwrap(), Inject::empty());
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  let init_err = match fiber.settle().await {
    FiberSnapshot::Failed { reason } => reason,
    other => panic!("expected Failed snapshot, got {other:?}"),
  };
  assert!(init_err.contains("panicked at init: boom-init"), "expected init stderr excerpt in fiber error, got: {init_err}");

  // 2. Trap in `on-event` attaches stderr excerpt to WasmHostError::stderr_excerpt() and Display.
  let event_trap_wasm = build_wasi_stdio_plugin(b"", b"", false, b"", b"panicked at on-event: boom-event\n", true, b"", false, b"", false);
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(loader.compile_bytes_async("event-trapper", event_trap_wasm).await.unwrap(), Inject::empty(), Some(observer.clone()));
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle");
  let ev_err = handle.call_event_bytes("boom", &[]).await.expect_err("event must trap");
  assert_eq!(ev_err.stage(), Some(WasmLifecycleStage::Event));
  assert_eq!(ev_err.trap_kind(), Some(&WasmTrapKind::Unreachable));
  assert_eq!(ev_err.stderr_excerpt(), Some("panicked at on-event: boom-event"));
  assert!(ev_err.to_string().contains("panicked at on-event: boom-event"));
  fiber.dispose().await.unwrap();

  // 3. Trap in `on-call` attaches stderr excerpt.
  let call_trap_wasm = build_wasi_stdio_plugin(b"", b"", false, b"", b"", false, b"panicked at on-call: boom-call\n", true, b"", false);
  let call_observer = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(loader.compile_bytes_async("call-trapper", call_trap_wasm).await.unwrap(), Inject::empty(), Some(call_observer.clone()));
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let call_handle = call_observer.latest_handle().expect("call handle");
  let call_err = call_handle.call_service("svc", "boom", Vec::new()).await.expect_err("call must trap");
  assert_eq!(call_err.stderr_excerpt(), Some("panicked at on-call: boom-call"));
  assert!(call_err.to_string().contains("panicked at on-call: boom-call"));
  fiber.dispose().await.unwrap();

  // 4. Trap in `dispose` attaches stderr excerpt to the reported ErrorEvent.
  let reported_errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let reported_clone = Arc::clone(&reported_errors);
  let _err_unsub = ctx
    .components()
    .events()
    .on::<cordis_core::ErrorEvent, _>(
      move |report| {
        reported_clone.lock().unwrap_or_else(|p| p.into_inner()).push(report.error.to_string());
        Ok(())
      },
      cordis_core::EventOptions::default(),
    )
    .unwrap();

  let dispose_trap_wasm = build_wasi_stdio_plugin(b"", b"", false, b"", b"", false, b"", false, b"panicked at dispose: boom-dispose\n", true);
  let comp = loader.into_component(loader.compile_bytes_async("dispose-trapper", dispose_trap_wasm).await.unwrap(), Inject::empty());
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  fiber.dispose().await.unwrap();
  let dispose_errors = reported_errors.lock().unwrap_or_else(|p| p.into_inner()).clone();
  assert!(dispose_errors.iter().any(|msg| msg.contains("panicked at dispose: boom-dispose")), "expected dispose stderr excerpt in ErrorEvent, got: {dispose_errors:?}");
}

#[tokio::test]
async fn caps_stdio_buffers_and_truncates_utf8_safely_under_log_floods() {
  let limits = WasmResourceLimits { max_stdio_bytes: 32, ..WasmResourceLimits::default() };
  let sink = TestLogSink::new();
  let loader = WasmPluginLoader::new(limits).expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(sink.sink());

  let flood = format!("err:{}", "🔥".repeat(25));
  let wasm = build_wasi_stdio_plugin(b"", b"", false, b"", flood.as_bytes(), true, b"", false, b"", false);
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(loader.compile_bytes_async("flood-trapper", wasm).await.unwrap(), Inject::empty(), Some(observer.clone()));
  let ctx = Context::new();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle");

  let err = handle.call_event_bytes("flood", &[]).await.expect_err("flood plugin must trap");
  let excerpt = err.stderr_excerpt().expect("stderr excerpt present");
  assert!(excerpt.len() <= 32, "stderr excerpt ({} bytes) must not exceed max_stdio_bytes (32)", excerpt.len());
  assert!(excerpt.starts_with("err:🔥"), "expected UTF-8 prefix preserved, got: {excerpt:?}");
  assert!(!sink.snapshot().is_empty(), "expected capped stderr line forwarded to log sink");
  fiber.dispose().await.unwrap();
}

/// Builds a `cordis:plugin@1.0.0` component whose `on-event` checks the first byte of `topic`:
/// - If `'t'` (`"trap"`): writes `trap_stderr` to WASI stderr, verifies `blocking-write-and-flush`
///   returned `Ok(())`, and executes `unreachable`.
/// - Otherwise: writes `stdout_chunk` to stdout and `stderr_chunk` to stderr, asserting that both
///   `blocking-write-and-flush` calls return `Ok(())` (trapping if `StreamError::Closed` occurs).
fn build_checked_stdio_pooled_plugin(stdout_chunk: &[u8], stderr_chunk: &[u8], trap_stderr: &[u8]) -> Vec<u8> {
  let mut data_segments = String::new();
  let mut offset = 1024usize;
  let mut place = |bytes: &[u8]| -> (usize, usize) {
    let ptr = offset;
    let len = bytes.len();
    if !bytes.is_empty() {
      let escaped = escape_wat_bytes(bytes);
      data_segments.push_str(&format!("    (data (i32.const {ptr}) \"{escaped}\")\n"));
      offset += len + 16;
    }
    (ptr, len)
  };

  let (out_ptr, out_len) = place(stdout_chunk);
  let (err_ptr, err_len) = place(stderr_chunk);
  let (trap_ptr, trap_len) = place(trap_stderr);
  let mem_pages = ((offset + 65536) / 65536) + 2;
  let bump_start = offset.div_ceil(4096) * 4096;
  let lifts = crate::common::GUEST_LIFTS_AND_EXPORT_WAT;

  let wat = format!(
    r#"
(component
  (import "wasi:io/error@0.2.0" (instance $io_err
    (export "error" (type $error (sub resource)))
  ))
  (alias export $io_err "error" (type $error_t))
  (import "wasi:io/streams@0.2.0" (instance $streams
    (export "error" (type $err_alias (eq $error_t)))
    (type $stream_error (variant (case "last-operation-failed" (own $err_alias)) (case "closed")))
    (export "stream-error" (type $stream_error_t (eq $stream_error)))
    (export "output-stream" (type $output_stream (sub resource)))
    (export "[method]output-stream.blocking-write-and-flush"
      (func (param "self" (borrow $output_stream)) (param "contents" (list u8)) (result (result (error $stream_error_t)))))
  ))
  (alias export $streams "output-stream" (type $out_stream_t))
  (import "wasi:cli/stdout@0.2.0" (instance $cli_stdout
    (export "output-stream" (type $stdout_stream (eq $out_stream_t)))
    (export "get-stdout" (func (result (own $stdout_stream))))
  ))
  (import "wasi:cli/stderr@0.2.0" (instance $cli_stderr
    (export "output-stream" (type $stderr_stream (eq $out_stream_t)))
    (export "get-stderr" (func (result (own $stderr_stream))))
  ))

  (core module $mem_mod
    (memory (export "memory") {mem_pages})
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

  (alias export $cli_stdout "get-stdout" (func $get_stdout))
  (alias export $cli_stderr "get-stderr" (func $get_stderr))
  (alias export $streams "[method]output-stream.blocking-write-and-flush" (func $blocking_write))

  (core func $core_get_stdout (canon lower (func $get_stdout)))
  (core func $core_get_stderr (canon lower (func $get_stderr)))
  (core func $core_blocking_write (canon lower (func $blocking_write) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory {mem_pages}))
    (import "env" "get_stdout" (func $get_stdout (result i32)))
    (import "env" "get_stderr" (func $get_stderr (result i32)))
    (import "env" "blocking_write" (func $blocking_write (param i32 i32 i32 i32)))

{data_segments}
    (func $write_stdout_checked (param $ptr i32) (param $len i32)
      (local $h i32)
      (local.set $h (call $get_stdout))
      (call $blocking_write (local.get $h) (local.get $ptr) (local.get $len) (i32.const 128))
      (if (i32.load8_u (i32.const 128))
        (then (unreachable))
      )
    )

    (func $write_stderr_checked (param $ptr i32) (param $len i32)
      (local $h i32)
      (local.set $h (call $get_stderr))
      (call $blocking_write (local.get $h) (local.get $ptr) (local.get $len) (i32.const 128))
      (if (i32.load8_u (i32.const 128))
        (then (unreachable))
      )
    )

    (func (export "apply") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (if (i32.and (i32.gt_u (local.get $ev_len) (i32.const 0))
                   (i32.eq (i32.load8_u (local.get $ev_ptr)) (i32.const 116)))
        (then
          (call $write_stderr_checked (i32.const {trap_ptr}) (i32.const {trap_len}))
          (unreachable)
        )
        (else
          (call $write_stdout_checked (i32.const {out_ptr}) (i32.const {out_len}))
          (call $write_stderr_checked (i32.const {err_ptr}) (i32.const {err_len}))
        )
      )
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

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "get_stdout" (func $core_get_stdout))
      (export "get_stderr" (func $core_get_stderr))
      (export "blocking_write" (func $core_blocking_write))
    ))
  ))

  {lifts}
)
"#
  );

  wat::parse_str(&wat).expect("valid checked stdio pooled WAT component")
}

#[tokio::test]
async fn pooled_plugin_exceeding_max_stdio_bytes_across_calls_never_closes_and_surfaces_later_trap_stderr() {
  let limits = WasmResourceLimits { max_stdio_bytes: 16 * 1024, max_concurrent_instances: 1, ..WasmResourceLimits::default() };
  let sink = TestLogSink::new();
  let loader = WasmPluginLoader::new(limits).expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(sink.sink());

  let stdout_line = format!("{}\n", "A".repeat(4095));
  let stderr_line = format!("{}\n", "E".repeat(127));
  let wasm = build_checked_stdio_pooled_plugin(stdout_line.as_bytes(), stderr_line.as_bytes(), b"panicked after 40KiB cumulative stdio\n");

  let observer = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(loader.compile_bytes_async("pooled-stdio-plugin", wasm).await.unwrap(), Inject::empty(), Some(observer.clone()));
  let ctx = Context::new();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle");

  for call_idx in 1..=10usize {
    handle.call_event_bytes("log", &[call_idx as u8]).await.unwrap_or_else(|err| panic!("call {call_idx} must not fail with broken pipe: {err}"));
    let records = sink.snapshot();
    assert_eq!(records.len(), call_idx * 2, "call {call_idx} must emit exactly 1 stdout + 1 stderr line without re-emitting prior output");
    assert_eq!(records[call_idx * 2 - 2].level, WasmLogLevel::Info);
    assert_eq!(records[call_idx * 2 - 1].level, WasmLogLevel::Error);
  }

  let trap_err = handle.call_event_bytes("trap", &[]).await.expect_err("trap event must trap");
  assert_eq!(trap_err.trap_kind(), Some(&WasmTrapKind::Unreachable));
  assert_eq!(trap_err.stderr_excerpt(), Some("panicked after 40KiB cumulative stdio"));
  let final_records = sink.snapshot();
  assert_eq!(final_records.len(), 21);
  assert_eq!(final_records[20].message, "panicked after 40KiB cumulative stdio");

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn zero_max_stdio_bytes_discards_writes_without_closing_or_trapping() {
  let limits = WasmResourceLimits { max_stdio_bytes: 0, max_concurrent_instances: 1, ..WasmResourceLimits::default() };
  let sink = TestLogSink::new();
  let loader = WasmPluginLoader::new(limits).expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(sink.sink());

  let wasm = build_checked_stdio_pooled_plugin(b"discarded stdout line\n", b"discarded stderr line\n", b"discarded trap stderr\n");
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(loader.compile_bytes_async("zero-stdio-plugin", wasm).await.unwrap(), Inject::empty(), Some(observer.clone()));
  let ctx = Context::new();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle");

  for _ in 0..3 {
    handle.call_event_bytes("log", &[]).await.expect("max_stdio_bytes == 0 must discard writes without closing stream");
  }
  assert!(sink.snapshot().is_empty());

  let trap_err = handle.call_event_bytes("trap", &[]).await.expect_err("trap event must trap");
  assert_eq!(trap_err.stderr_excerpt(), None);
  assert!(sink.snapshot().is_empty());

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn manifest_wasi_policy_enforces_stdio_mode_per_line_truncation_and_partial_trailing_line() {
  let sink = TestLogSink::new();
  let loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(sink.sink());

  let long_line = "A".repeat(120);
  let init_stdout = format!("{long_line}\nsecond-line\ntrailing-partial");
  let wasm = build_wasi_stdio_plugin(init_stdout.as_bytes(), b"stderr-partial-no-newline", false, b"", b"", false, b"", false, b"", false);

  let manifest = WasmPluginManifest::new("line-trunc-plugin").with_wasi(WasmWasiPolicy::bounded_logger().with_max_stdio_line_bytes(16).with_max_stdio_buffer_bytes(128));
  let compiled = loader.compile_bytes_with_manifest_async(&manifest, wasm.clone()).await.expect("compile");
  let comp = loader.into_component_with_manifest(compiled, &manifest, None).expect("component");

  let ctx = Context::new();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).expect("mount");
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let records = sink.snapshot();
  assert_eq!(records.len(), 4, "expected 3 stdout lines (including partial trailing) + 1 stderr line");
  assert_eq!(records[0].level, WasmLogLevel::Info);
  assert_eq!(records[0].message, "A".repeat(16));
  assert_eq!(records[0].plugin, "line-trunc-plugin");
  assert_eq!(records[1].message, "second-line");
  assert_eq!(records[2].message, "trailing-partial");
  assert_eq!(records[3].level, WasmLogLevel::Error);
  assert_eq!(records[3].message, "stderr-partial-n");
  fiber.dispose().await.unwrap();

  // 2. StdioMode::Drop suppresses all stdout/stderr records cleanly without blocking.
  let drop_sink = TestLogSink::new();
  let drop_loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(drop_sink.sink());
  let drop_manifest = WasmPluginManifest::new("drop-stdio-plugin").with_wasi(WasmWasiPolicy::new().with_stdio_mode(WasmWasiStdioMode::Drop));
  let compiled_drop = drop_loader.compile_bytes_with_manifest_async(&drop_manifest, wasm).await.expect("compile");
  let comp_drop = drop_loader.into_component_with_manifest(compiled_drop, &drop_manifest, None).expect("component");
  let fiber_drop = ctx.components().use_component_with(comp_drop, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).expect("mount");
  assert_eq!(fiber_drop.settle().await, FiberSnapshot::Active);
  assert!(drop_sink.snapshot().is_empty(), "Drop stdio mode must not forward stdout or stderr to log sink");
  fiber_drop.dispose().await.unwrap();
}

/// Builds a `cordis:plugin@1.0.0` component that queries `wasi:cli/environment@0.2.0`
/// (`get-environment`, `get-arguments`), `wasi:clocks/wall-clock@0.2.0` (`now`), and
/// `wasi:clocks/monotonic-clock@0.2.0` (`now`), returning a 24-byte little-endian struct
/// from `guest.on-call`:
/// - `[0..4]`: env count (`u32`)
/// - `[4..8]`: arg count (`u32`)
/// - `[8..16]`: wall-clock seconds (`u64`)
/// - `[16..24]`: monotonic-clock nanoseconds (`u64`)
fn build_wasi_env_args_clocks_probe_plugin() -> Vec<u8> {
  let lifts = crate::common::GUEST_LIFTS_AND_EXPORT_WAT;
  let wat = format!(
    r#"
(component
  (import "wasi:cli/environment@0.2.0" (instance $cli_env
    (export "get-environment" (func (result (list (tuple string string)))))
    (export "get-arguments" (func (result (list string))))
  ))
  (import "wasi:clocks/wall-clock@0.2.0" (instance $wall_clock
    (type $datetime (record (field "seconds" u64) (field "nanoseconds" u32)))
    (export "datetime" (type $datetime_t (eq $datetime)))
    (export "now" (func (result $datetime_t)))
  ))
  (import "wasi:clocks/monotonic-clock@0.2.0" (instance $mono_clock
    (export "now" (func (result u64)))
  ))

  (core module $mem_mod
    (memory (export "memory") 4)
    (global $bump (mut i32) (i32.const 65536))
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

  (alias export $cli_env "get-environment" (func $get_env))
  (alias export $cli_env "get-arguments" (func $get_args))
  (alias export $wall_clock "now" (func $wall_now))
  (alias export $mono_clock "now" (func $mono_now))

  (core func $core_get_env (canon lower (func $get_env) (memory $memory) (realloc $realloc)))
  (core func $core_get_args (canon lower (func $get_args) (memory $memory) (realloc $realloc)))
  (core func $core_wall_now (canon lower (func $wall_now) (memory $memory)))
  (core func $core_mono_now (canon lower (func $mono_now)))

  (core module $impl_mod
    (import "env" "memory" (memory 4))
    (import "env" "get_env" (func $get_env (param i32)))
    (import "env" "get_args" (func $get_args (param i32)))
    (import "env" "wall_now" (func $wall_now (param i32)))
    (import "env" "mono_now" (func $mono_now (result i64)))

    (func (export "apply") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (call $get_env (i32.const 1024))
      (call $get_args (i32.const 1040))
      (call $wall_now (i32.const 1056))

      (i32.store (i32.const 2048) (i32.load (i32.const 1028)))
      (i32.store (i32.const 2052) (i32.load (i32.const 1044)))
      (i64.store (i32.const 2056) (i64.load (i32.const 1056)))
      (i64.store (i32.const 2064) (call $mono_now))

      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 2048))
      (i32.store (i32.const 264) (i32.const 24))
      (i32.const 256)
    )

    (func (export "dispose"))
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "get_env" (func $core_get_env))
      (export "get_args" (func $core_get_args))
      (export "wall_now" (func $core_wall_now))
      (export "mono_now" (func $core_mono_now))
    ))
  ))

  {lifts}
)
"#
  );
  wat::parse_str(&wat).expect("valid WASI env/args/clocks probe WAT component")
}

fn decode_probe_output(bytes: &[u8]) -> (u32, u32, u64, u64) {
  assert_eq!(bytes.len(), 24, "expected 24-byte probe output");
  let env_count = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
  let arg_count = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
  let wall_secs = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
  let mono_ns = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
  (env_count, arg_count, wall_secs, mono_ns)
}

#[tokio::test]
async fn manifest_wasi_policy_enforces_env_args_isolation_and_clock_policy() {
  let wasm = build_wasi_env_args_clocks_probe_plugin();
  let ctx = Context::new();

  // 1. Default loader (no host env/args inherited, clocks denied by default).
  let default_loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let default_manifest = WasmPluginManifest::new("isolated-plugin");
  let obs1 = WasmPluginObserver::new();
  let comp1 =
    default_loader.into_component_with_manifest(default_loader.compile_bytes_with_manifest_async(&default_manifest, wasm.clone()).await.unwrap(), &default_manifest, Some(obs1.clone())).unwrap();
  let f1 = ctx.components().use_component_with(comp1, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f1.settle().await, FiberSnapshot::Active);
  let out1 = obs1.latest_handle().unwrap().call_service("probe", "run", Vec::new()).await.unwrap();
  let (env_count, arg_count, wall_secs, mono_ns) = decode_probe_output(&out1);
  assert_eq!(env_count, 0, "must never inherit host process env");
  assert_eq!(arg_count, 0, "must never inherit host process args");
  assert_eq!(wall_secs, 0, "wall clock must be zeroed when denied");
  assert_eq!(mono_ns, 0, "monotonic clock must be zeroed when denied");
  f1.dispose().await.unwrap();

  // 2. Host ceiling permits clocks + explicit env & args allowlist; manifest supplies matching entries.
  let clock_loader = WasmPluginLoader::with_defaults()
    .expect("loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_wasi_policy(WasmWasiPolicy::bounded_logger().with_env("APP_MODE", "allowed").with_args(["--mode", "fast"]).with_wall_clock(true).with_monotonic_clock(true));
  let explicit_manifest = WasmPluginManifest::new("explicit-wasi-plugin")
    .with_wasi(WasmWasiPolicy::bounded_logger().with_env("APP_MODE", "staging").with_args(["--mode", "fast"]).with_wall_clock(true).with_monotonic_clock(true));
  let obs2 = WasmPluginObserver::new();
  let comp2 =
    clock_loader.into_component_with_manifest(clock_loader.compile_bytes_with_manifest_async(&explicit_manifest, wasm.clone()).await.unwrap(), &explicit_manifest, Some(obs2.clone())).unwrap();
  let f2 = ctx.components().use_component_with(comp2, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f2.settle().await, FiberSnapshot::Active);
  let out2 = obs2.latest_handle().unwrap().call_service("probe", "run", Vec::new()).await.unwrap();
  let (env_count, arg_count, wall_secs, mono_ns) = decode_probe_output(&out2);
  assert_eq!(env_count, 1, "must expose exact manifest env entries only");
  assert_eq!(arg_count, 2, "must expose exact manifest args only");
  assert!(wall_secs > 0, "wall clock must report host time when allowed");
  assert!(mono_ns > 0, "monotonic clock must report host time when allowed");
  f2.dispose().await.unwrap();

  // 3. Manifest requesting clocks on a loader whose ceiling denies clocks still receives 0.
  let obs3 = WasmPluginObserver::new();
  let comp3 = default_loader.into_component_with_manifest(default_loader.compile_bytes_with_manifest_async(&explicit_manifest, wasm).await.unwrap(), &explicit_manifest, Some(obs3.clone())).unwrap();
  let f3 = ctx.components().use_component_with(comp3, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f3.settle().await, FiberSnapshot::Active);
  let out3 = obs3.latest_handle().unwrap().call_service("probe", "run", Vec::new()).await.unwrap();
  let (env_count, arg_count, wall_secs, mono_ns) = decode_probe_output(&out3);
  assert_eq!(env_count, 0, "default host ceiling denies undeclared env");
  assert_eq!(arg_count, 0, "default host ceiling denies undeclared args");
  assert_eq!(wall_secs, 0, "manifest cannot enable wall clock above host ceiling");
  assert_eq!(mono_ns, 0, "manifest cannot enable monotonic clock above host ceiling");
  f3.dispose().await.unwrap();
}

#[tokio::test]
async fn selective_wasi_linker_rejects_filesystem_and_sockets_imports() {
  let loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  let fs_wat = r#"
(component
  (import "wasi:filesystem/types@0.2.0" (instance $fs_types
    (export "descriptor" (type $descriptor (sub resource)))
  ))
  (alias export $fs_types "descriptor" (type $desc_t))
  (import "wasi:filesystem/preopens@0.2.0" (instance $preopens
    (export "descriptor" (type $desc_alias (eq $desc_t)))
    (export "get-directories" (func (result (list (tuple (own $desc_alias) string)))))
  ))
)
"#;
  let fs_wasm = wat::parse_str(fs_wat).expect("valid fs-import component WAT");
  assert!(loader.compile_bytes_async("raw-wasi-fs", fs_wasm).await.is_err(), "wasi:filesystem/* must not be linked");

  let net_wat = r#"
(component
  (import "wasi:sockets/network@0.2.0" (instance $net_types
    (export "network" (type $network (sub resource)))
  ))
  (alias export $net_types "network" (type $net_t))
  (import "wasi:sockets/instance-network@0.2.0" (instance $inst_net
    (export "network" (type $net_alias (eq $net_t)))
    (export "instance-network" (func (result (own $net_alias))))
  ))
)
"#;
  let net_wasm = wat::parse_str(net_wat).expect("valid sockets-import component WAT");
  assert!(loader.compile_bytes_async("raw-wasi-sockets", net_wasm).await.is_err(), "wasi:sockets/* must not be linked");
}
