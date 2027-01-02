//! Consolidated security hardening, capability confinement, WASI sandbox, and fault-isolation tests.
use crate::common::{
  self, GUEST_LIFTS_AND_EXPORT_WAT, PluginSpec, TempDir, build_plugin, cfg_val, compile_bytes, compile_file, compile_plugin, default_loader, escape_wat_bytes, mem_mod_wat, mount_active, mount_settle,
  opts_envelope, opts_manifest, permissive_loader, sign_bytes, trusted_loader, with_inline_sig, write_sidecar_sig,
};
use crate::common_wat::{WAT_CLI_STDERR, WAT_CLI_STDOUT, WAT_IO_ERROR, WAT_STREAMS_OUT_BWF};
use cordis_core::{Context, ErrorEvent, EventKey, EventOptions, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_integrity::{IntegrityError, ML_DSA_65_SEED_LEN, MlDsa65Keypair, MlDsa65Signature, TrustStore, blake3_hash};
use cordis_package_sdk::services::ssr::{DEFAULT_MAX_JSON_DEPTH, TemplateValue};
#[cfg(feature = "bridge-ssr")]
use cordis_package_sdk::services::ssr::{HeadElement as SsrHeadElement, RegisterHeadHookRequest};
#[cfg(feature = "bridge-ssr")]
use cordis_package_wasm::WasmPluginHandleSlot;
#[cfg(feature = "bridges")]
use cordis_package_wasm::WasmRpcCallerContext;
#[cfg(any(feature = "bridge-template", feature = "bridge-ssr"))]
use cordis_package_wasm::bridges::ssr::{SsrBridge, ssr_rpc_service};
#[cfg(unix)]
use cordis_package_wasm::load_wasm_sidecar_manifest;
#[cfg(feature = "bridge-template")]
use cordis_package_wasm::wire::services::ssr::{RenderTemplateRequest, RenderTemplateResponse};
use cordis_package_wasm::{
  CompileOptions, ComponentOptions, DEFAULT_EPOCH_DEADLINE, DEFAULT_EPOCH_TICK_INTERVAL, OutboundHostMatcher, WasmCapabilityCeilingPolicy, WasmCapabilitySet, WasmConfigFieldType, WasmConfigSchema,
  WasmEvent, WasmEventEnvelope, WasmHostError, WasmLifecycleStage, WasmLogLevel, WasmLogSink, WasmManifestLimits, WasmPluginConfig, WasmPluginHealth, WasmPluginLoader, WasmPluginManifest,
  WasmPluginObserver, WasmResourceLimits, WasmResourceProfile, WasmRpcService, WasmTrapKind, WasmTrustPolicy, WasmWasiPolicy, WasmWasiStdioMode, WireConfigValue, decode_postcard, encode_postcard,
  encode_wasm_envelope, read_regular_file_bounded_io, sign_wasm_artifact, validate_fs_root, verify_wasm_envelope_with_digest_at, wasm_signature_sidecar_path,
};
#[cfg(feature = "bridge-template")]
use cordis_template::TemplateService;
#[cfg(feature = "bridges")]
use std::collections::HashSet;
use std::collections::{BTreeMap, HashMap};
use std::error::Error as StdError;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, Notify};
use url::Url;
const MAX_WASI_ENV_ENTRY_BYTES: usize = 4096;
const MAX_WASI_TOTAL_ENV_BYTES: usize = 65536;
const MAX_WASI_ARG_BYTES: usize = 4096;
const MAX_WASI_TOTAL_ARGS_BYTES: usize = 65536;
fn assert_failed_contains(snap: FiberSnapshot, expected: &[&str]) {
  match snap {
    FiberSnapshot::Failed { reason } => {
      for pat in expected {
        assert!(reason.contains(pat), "expected failure containing {pat:?}, got: {reason}");
      }
    }
    other => panic!("expected Failed snapshot, got {other:?}"),
  }
}
fn build_provide_plugin_wasm(service: &str) -> Vec<u8> {
  let defs = format!(r#"(data (i32.const 1024) "{}")"#, escape_wat_bytes(service.as_bytes()));
  let apply = format!("(call $host_provide (i32.const 1024) (i32.const {}) (i32.const 256)) (i32.const 256)", service.len());
  compile_plugin("provide plugin", PluginSpec { pages: 2, bump_start: (2048 + service.len() + 64).max(4096), host_provide: true, defs: &defs, apply: &apply, ..Default::default() })
}
fn build_log_plugin_wasm(message: &str) -> Vec<u8> {
  let defs = format!(r#"(data (i32.const 1024) "{}")"#, escape_wat_bytes(message.as_bytes()));
  let apply = format!("(call $host_log (i32.const 2) (i32.const 1024) (i32.const {})) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)", message.len());
  compile_plugin("log plugin", PluginSpec { pages: 2, bump_start: (2048 + message.len() + 64).max(4096), host_log: true, defs: &defs, apply: &apply, ..Default::default() })
}
fn build_subscribe_in_dispose_plugin_wasm(init_topic: &str, dispose_topic: &str) -> Vec<u8> {
  let defs = format!(r#"(data (i32.const 64) "{}") (data (i32.const 128) "{}")"#, escape_wat_bytes(init_topic.as_bytes()), escape_wat_bytes(dispose_topic.as_bytes()));
  let apply = format!(
    "(call $host_sub (i32.const 64) (i32.const {}) (i32.const 256)) (if (i32.ne (i32.load8_u (i32.const 256)) (i32.const 0)) (then (unreachable))) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)",
    init_topic.len()
  );
  let dispose = format!("(call $host_sub (i32.const 128) (i32.const {}) (i32.const 256)) (if (i32.eq (i32.load8_u (i32.const 256)) (i32.const 0)) (then (unreachable)))", dispose_topic.len());
  compile_plugin("subscribe-in-dispose", PluginSpec { host_sub: true, defs: &defs, apply: &apply, dispose: &dispose, ..Default::default() })
}
fn build_oversized_return_plugin_wasm(return_err: bool, byte_len: usize) -> Vec<u8> {
  let pages = ((4096 + byte_len) / 65536) + 2;
  let (tag, fill_byte) = if return_err { (1, b'e') } else { (0, b'a') };
  let on_call = format!(
    "(memory.fill (i32.const 4096) (i32.const {fill_byte}) (i32.const {byte_len})) (i32.store (i32.const 256) (i32.const {tag})) (i32.store (i32.const 260) (i32.const 4096)) (i32.store (i32.const 264) (i32.const {byte_len})) (i32.const 256)"
  );
  compile_plugin("oversized return plugin", PluginSpec { pages, on_call: &on_call, ..Default::default() })
}
async fn yield_to_run_queue() {
  let mut yielded = false;
  std::future::poll_fn(|cx| {
    if yielded {
      std::task::Poll::Ready(())
    } else {
      yielded = true;
      cx.waker().wake_by_ref();
      std::task::Poll::Pending
    }
  })
  .await;
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct LogRecord {
  plugin: String,
  level: WasmLogLevel,
  message: String,
}
#[derive(Clone, Default)]
struct TestLogSink(Arc<Mutex<Vec<LogRecord>>>);
impl TestLogSink {
  fn sink(&self) -> WasmLogSink {
    let records = Arc::clone(&self.0);
    Arc::new(move |plugin, level, message| {
      records.lock().unwrap().push(LogRecord { plugin: plugin.to_owned(), level, message: message.to_owned() });
    })
  }
  fn snapshot(&self) -> Vec<LogRecord> {
    self.0.lock().unwrap().clone()
  }
}
fn build_wasi_stdio_component((mem_pages, bump_start): (usize, usize), data_segments: &str, extra_funcs: &str, apply: &str, on_event: &str, on_call: &str, dispose: &str) -> Vec<u8> {
  let mem_mod = mem_mod_wat(mem_pages, bump_start, "");
  let wat = format!(
    r#"(component {WAT_IO_ERROR} {WAT_STREAMS_OUT_BWF} {WAT_CLI_STDOUT} {WAT_CLI_STDERR} {mem_mod} (alias export $stdout "get-stdout" (func $get_stdout)) (alias export $stderr "get-stderr" (func $get_stderr)) (alias export $streams "[method]output-stream.blocking-write-and-flush" (func $blocking_write)) (core func $core_get_stdout (canon lower (func $get_stdout))) (core func $core_get_stderr (canon lower (func $get_stderr))) (core func $core_blocking_write (canon lower (func $blocking_write) (memory $memory) (realloc $realloc))) (core module $impl_mod (import "env" "memory" (memory {mem_pages})) (import "env" "get_stdout" (func $get_stdout (result i32))) (import "env" "get_stderr" (func $get_stderr (result i32))) (import "env" "blocking_write" (func $blocking_write (param i32 i32 i32 i32))) {data_segments} {extra_funcs} (func (export "apply") (param $cfg_ptr i32) (param $cfg_len i32) (result i32) {apply} (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32) {on_event} (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) (func (export "on-call") (param i32 i32 i32 i32) (param $payload_ptr i32) (param $payload_len i32) (result i32) {on_call}) (func (export "dispose") {dispose})) (core instance $impl_inst (instantiate $impl_mod (with "env" (instance (export "memory" (memory $memory)) (export "get_stdout" (func $core_get_stdout)) (export "get_stderr" (func $core_get_stderr)) (export "blocking_write" (func $core_blocking_write)))))) {GUEST_LIFTS_AND_EXPORT_WAT})"#
  );
  wat::parse_str(&wat).expect("valid WASI stdio WAT component")
}
#[allow(clippy::too_many_arguments)]
fn build_wasi_stdio_plugin(
  init_out: &[u8], init_err: &[u8], trap_init: bool, ev_out: &[u8], ev_err: &[u8], trap_ev: bool, call_err: &[u8], trap_call: bool, disp_err: &[u8], trap_disp: bool,
) -> Vec<u8> {
  let (mut segs, mut off) = (String::new(), 1024usize);
  let mut place = |b: &[u8]| -> (usize, usize) {
    let p = off;
    if !b.is_empty() {
      segs.push_str(&format!("    (data (i32.const {p}) \"{}\")\n", escape_wat_bytes(b)));
      off += b.len() + 16;
    }
    (p, b.len())
  };
  let wc = |f: &str, (p, l): (usize, usize)| if l == 0 { String::new() } else { format!("(call ${f} (i32.const {p}) (i32.const {l})) ") };
  let (io, ie, eo, ee, ce, de) = (place(init_out), place(init_err), place(ev_out), place(ev_err), place(call_err), place(disp_err));
  let funcs = r#"(func $write_stdout (param $p i32) (param $l i32) (call $blocking_write (call $get_stdout) (local.get $p) (local.get $l) (i32.const 128))) (func $write_stderr (param $p i32) (param $l i32) (call $blocking_write (call $get_stderr) (local.get $p) (local.get $l) (i32.const 128)))"#;
  let apply = format!("{}{}{}", wc("write_stdout", io), wc("write_stderr", ie), if trap_init { "(unreachable)" } else { "" });
  let on_event = format!("{}{}{}", wc("write_stdout", eo), wc("write_stderr", ee), if trap_ev { "(unreachable)" } else { "" });
  let on_call = format!(
    "{}{} (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (local.get $payload_ptr)) (i32.store (i32.const 264) (local.get $payload_len)) (i32.const 256)",
    wc("write_stderr", ce),
    if trap_call { "(unreachable)" } else { "" }
  );
  let dispose = format!("{}{}", wc("write_stderr", de), if trap_disp { "(unreachable)" } else { "" });
  build_wasi_stdio_component((4, 65536), &segs, funcs, &apply, &on_event, &on_call, &dispose)
}
fn build_checked_stdio_pooled_plugin(out_chunk: &[u8], err_chunk: &[u8], trap_err: &[u8]) -> Vec<u8> {
  let (mut segs, mut off) = (String::new(), 1024usize);
  let mut place = |b: &[u8]| -> (usize, usize) {
    let p = off;
    if !b.is_empty() {
      segs.push_str(&format!("    (data (i32.const {p}) \"{}\")\n", escape_wat_bytes(b)));
      off += b.len() + 16;
    }
    (p, b.len())
  };
  let ((op, ol), (ep, el), (tp, tl)) = (place(out_chunk), place(err_chunk), place(trap_err));
  let funcs = r#"(func $wo (param $p i32) (param $l i32) (call $blocking_write (call $get_stdout) (local.get $p) (local.get $l) (i32.const 128)) (if (i32.load8_u (i32.const 128)) (then (unreachable)))) (func $we (param $p i32) (param $l i32) (call $blocking_write (call $get_stderr) (local.get $p) (local.get $l) (i32.const 128)) (if (i32.load8_u (i32.const 128)) (then (unreachable))))"#;
  let on_event = format!(
    "(if (i32.and (i32.gt_u (local.get $ev_len) (i32.const 0)) (i32.eq (i32.load8_u (local.get $ev_ptr)) (i32.const 116))) (then (call $we (i32.const {tp}) (i32.const {tl})) (unreachable)) (else (call $wo (i32.const {op}) (i32.const {ol})) (call $we (i32.const {ep}) (i32.const {el}))))"
  );
  let on_call = "(i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256)";
  build_wasi_stdio_component((((off + 65536) / 65536) + 2, off.div_ceil(4096) * 4096), &segs, funcs, "", &on_event, on_call, "")
}
fn build_wasi_env_args_clocks_probe_plugin() -> Vec<u8> {
  let mem_mod = mem_mod_wat(4, 65536, "");
  let wat = format!(
    r#"(component (import "wasi:cli/environment@0.2.0" (instance $cli_env (export "get-environment" (func (result (list (tuple string string))))) (export "get-arguments" (func (result (list string)))))) (import "wasi:clocks/wall-clock@0.2.0" (instance $wall_clock (type $dt (record (field "seconds" u64) (field "nanoseconds" u32))) (export "datetime" (type $dt_t (eq $dt))) (export "now" (func (result $dt_t))))) (import "wasi:clocks/monotonic-clock@0.2.0" (instance $mono_clock (export "now" (func (result u64))))) {mem_mod} (alias export $cli_env "get-environment" (func $get_env)) (alias export $cli_env "get-arguments" (func $get_args)) (alias export $wall_clock "now" (func $wall_now)) (alias export $mono_clock "now" (func $mono_now)) (core func $c_env (canon lower (func $get_env) (memory $memory) (realloc $realloc))) (core func $c_args (canon lower (func $get_args) (memory $memory) (realloc $realloc))) (core func $c_wall (canon lower (func $wall_now) (memory $memory))) (core func $c_mono (canon lower (func $mono_now))) (core module $impl_mod (import "env" "memory" (memory 4)) (import "env" "get_env" (func $get_env (param i32))) (import "env" "get_args" (func $get_args (param i32))) (import "env" "wall_now" (func $wall_now (param i32))) (import "env" "mono_now" (func $mono_now (result i64))) (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (call $get_env (i32.const 1024)) (call $get_args (i32.const 1040)) (call $wall_now (i32.const 1056)) (i32.store (i32.const 2048) (i32.load (i32.const 1028))) (i32.store (i32.const 2052) (i32.load (i32.const 1044))) (i64.store (i32.const 2056) (i64.load (i32.const 1056))) (i64.store (i32.const 2064) (call $mono_now)) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 2048)) (i32.store (i32.const 264) (i32.const 24)) (i32.const 256)) (func (export "dispose"))) (core instance $impl_inst (instantiate $impl_mod (with "env" (instance (export "memory" (memory $memory)) (export "get_env" (func $c_env)) (export "get_args" (func $c_args)) (export "wall_now" (func $c_wall)) (export "mono_now" (func $c_mono)))))) {GUEST_LIFTS_AND_EXPORT_WAT})"#
  );
  wat::parse_str(&wat).unwrap()
}
fn decode_probe_output(b: &[u8]) -> (u32, u32, u64, u64) {
  assert_eq!(b.len(), 24);
  (
    u32::from_le_bytes(b[0..4].try_into().unwrap()),
    u32::from_le_bytes(b[4..8].try_into().unwrap()),
    u64::from_le_bytes(b[8..16].try_into().unwrap()),
    u64::from_le_bytes(b[16..24].try_into().unwrap()),
  )
}
#[tokio::test]
async fn isolates_traps_fuel_memory_stack_and_epoch_timeouts_while_sibling_runs() {
  let (ctx, error_events) = (Context::new(), Arc::new(AtomicUsize::new(0)));
  let ee = Arc::clone(&error_events);
  let _sub = ctx
    .on_error(move |_| {
      ee.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let loader = permissive_loader(WasmResourceLimits { init_fuel: Some(50_000), initial_fuel: Some(50_000), max_memory_bytes: 512 * 1024, ..Default::default() });
  let ok_bytes = encode_postcard(&"healthy-sibling").unwrap();
  let (sibling_fiber, sibling_handle, _) = mount_active(&ctx, &loader, "healthy-sibling", common::build_static_plugin_wasm(&ok_bytes, &ok_bytes), Inject::empty(), None, None).await;
  let (f_trap, s_trap) = mount_settle(&ctx, &loader, "trapping-plugin", common::build_trapping_plugin_wasm(), Inject::empty(), None, WasmPluginConfig::empty()).await;
  assert_eq!(f_trap.state(), FiberState::Failed);
  assert_failed_contains(s_trap, &["trapping-plugin", "apply", "unreachable"]);
  let (f_loop, s_loop) = mount_settle(&ctx, &loader, "infinite-loop-plugin", common::build_infinite_loop_plugin_wasm(), Inject::empty(), None, WasmPluginConfig::empty()).await;
  assert_eq!(f_loop.state(), FiberState::Failed);
  assert_failed_contains(s_loop, &["infinite-loop-plugin", "apply", "out of fuel", "50000"]);
  let (f_mem, s_mem) = mount_settle(&ctx, &loader, "memory-bomb-plugin", common::build_memory_bomb_plugin_wasm(64), Inject::empty(), None, WasmPluginConfig::empty()).await;
  assert_eq!(f_mem.state(), FiberState::Failed);
  assert_failed_contains(s_mem, &["memory-bomb-plugin", "memory limit exceeded", "524288"]);
  assert!(error_events.load(Ordering::SeqCst) >= 3);
  let stack_loader = permissive_loader(WasmResourceLimits { max_wasm_stack_bytes: 64 * 1024, initial_fuel: None, ..Default::default() });
  let (f_stack, s_stack) = mount_settle(&ctx, &stack_loader, "stack-overflow", common::build_stack_overflow_plugin_wasm(), Inject::empty(), None, WasmPluginConfig::empty()).await;
  assert_eq!(f_stack.state(), FiberState::Failed);
  assert!(matches!(s_stack, FiberSnapshot::Failed { reason } if reason.contains("stack") || reason.contains("wasmtime")));
  let epoch_loader = permissive_loader(WasmResourceLimits { init_fuel: None, initial_fuel: None, epoch_deadline: Some(3), epoch_tick_interval: Some(Duration::from_millis(10)), ..Default::default() });
  let loop_comp = epoch_loader
    .into_component(compile_bytes(&epoch_loader, "epoch-timeout-loop", common::build_infinite_loop_plugin_wasm(), CompileOptions::default()).await.unwrap(), ComponentOptions::default())
    .unwrap();
  let ep_fiber = ctx.use_component_with(loop_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  let ep_snap = tokio::time::timeout(Duration::from_secs(5), ep_fiber.settle()).await.expect("epoch ticker timeout");
  assert_failed_contains(ep_snap, &["epoch-timeout-loop", "apply", "epoch interrupted", "3 ticks"]);
  let def = WasmResourceLimits::default();
  assert_eq!((def.epoch_tick_interval, def.epoch_deadline), (Some(DEFAULT_EPOCH_TICK_INTERVAL), Some(DEFAULT_EPOCH_DEADLINE)));
  let def_epoch_loader = permissive_loader(WasmResourceLimits { init_fuel: None, initial_fuel: None, epoch_deadline: Some(4), ..Default::default() });
  let def_comp = def_epoch_loader
    .into_component(compile_bytes(&def_epoch_loader, "default-epoch-loop", common::build_infinite_loop_plugin_wasm(), CompileOptions::default()).await.unwrap(), ComponentOptions::default())
    .unwrap();
  let def_fiber = ctx.use_component_with(def_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_failed_contains(tokio::time::timeout(Duration::from_secs(3), def_fiber.settle()).await.unwrap(), &["epoch"]);
  assert_eq!(sibling_fiber.state(), FiberState::Active);
  assert_eq!(sibling_handle.call_service_typed::<_, String>("ping", "ping", &"still-alive").await.unwrap(), "healthy-sibling");
  sibling_fiber.dispose().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn isolates_epoch_abort_between_concurrent_plugins_and_runs_dispose() {
  let ctx = Context::new();
  let (sibling_entered, sibling_release, spinner_ready, dispose_ran) = (Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(AtomicBool::new(false)));
  let (se, sr) = (Arc::clone(&sibling_entered), Arc::clone(&sibling_release));
  ctx
    .provide_named(
      "gate",
      Arc::new(WasmRpcService::new("gate", move |_, _| {
        let (se, sr) = (Arc::clone(&se), Arc::clone(&sr));
        Box::pin(async move {
          se.notify_one();
          tokio::time::timeout(Duration::from_secs(5), sr.notified()).await.expect("release sibling gate");
          Ok(Vec::new())
        })
      })),
    )
    .unwrap();
  let sp = Arc::clone(&spinner_ready);
  ctx
    .provide_named(
      "ready",
      Arc::new(WasmRpcService::new_sync("ready", move |_, _| {
        sp.notify_one();
        Ok(Vec::new())
      })),
    )
    .unwrap();
  let dr = Arc::clone(&dispose_ran);
  ctx
    .provide_named(
      "dispose_tracker",
      Arc::new(WasmRpcService::new_sync("dispose_tracker", move |_, _| {
        dr.store(true, Ordering::SeqCst);
        Ok(Vec::new())
      })),
    )
    .unwrap();
  let loader =
    permissive_loader(WasmResourceLimits { initial_fuel: None, epoch_deadline: Some(1), epoch_tick_interval: None, ..Default::default() }).with_allowed_inject(["ready", "gate", "dispose_tracker"]);
  let (spin_fiber, spin_handle, _) =
    mount_active(&ctx, &loader, "spinner", common::build_spin_and_dispose_tracker_plugin_wasm("ready", "dispose_tracker"), Inject::from(["ready", "dispose_tracker"]), None, None).await;
  let (sib_fiber, sib_handle, _) = mount_active(
    &ctx,
    &loader,
    "healthy-sibling",
    common::build_gated_loop_plugin_wasm("gate", "dispose_tracker", 10_000, &encode_postcard(&"sibling-survived").unwrap()),
    Inject::from(["gate", "dispose_tracker"]),
    None,
    None,
  )
  .await;
  let sib_task = tokio::spawn(async move { sib_handle.call_service("work", "work", Vec::new()).await });
  tokio::time::timeout(Duration::from_secs(2), sibling_entered.notified()).await.unwrap();
  let spin_slot = Arc::new(AsyncMutex::new(None));
  let sc = Arc::clone(&spin_slot);
  let spin_task = tokio::spawn(async move {
    *sc.lock().await = Some(spin_handle.call_event_bytes("spin", &[]).await);
  });
  tokio::time::timeout(Duration::from_secs(2), spinner_ready.notified()).await.unwrap();
  tokio::time::timeout(Duration::from_secs(3), spin_fiber.dispose()).await.unwrap().unwrap();
  tokio::time::timeout(Duration::from_secs(2), spin_task).await.unwrap().unwrap();
  let spin_err = spin_slot.lock().await.take().unwrap().unwrap_err();
  assert!(matches!(spin_err, WasmHostError::Plugin { .. }) || spin_err.to_string().contains("epoch") || spin_err.to_string().contains("disposed"), "unexpected spin error: {spin_err}");
  sibling_release.notify_one();
  let decoded: String = decode_postcard(&tokio::time::timeout(Duration::from_secs(2), sib_task).await.unwrap().unwrap().unwrap()).unwrap();
  assert_eq!((decoded.as_str(), sib_fiber.state()), ("sibling-survived", FiberState::Active));
  sib_fiber.dispose().await.unwrap();
  assert!(dispose_ran.load(Ordering::SeqCst));
}
#[tokio::test(flavor = "current_thread")]
async fn cooperative_yields_allow_sibling_progress_in_epoch_and_fuel_modes() {
  let configs = [
    (
      "epoch-yield",
      WasmResourceLimits { init_fuel: None, initial_fuel: None, epoch_deadline: Some(25), epoch_tick_interval: Some(Duration::from_millis(5)), fuel_async_yield_interval: None, ..Default::default() },
    ),
    ("fuel-none", WasmResourceLimits { init_fuel: Some(400_000), initial_fuel: Some(400_000), epoch_deadline: None, epoch_tick_interval: None, fuel_async_yield_interval: None, ..Default::default() }),
    ("fuel-zero", WasmResourceLimits { init_fuel: Some(200), initial_fuel: Some(200), epoch_deadline: None, epoch_tick_interval: None, fuel_async_yield_interval: Some(0), ..Default::default() }),
  ];
  for (name, limits) in configs {
    let (ctx, loader) = (Context::new(), permissive_loader(limits));
    let comp = loader.into_component(compile_bytes(&loader, name, common::build_infinite_loop_plugin_wasm(), CompileOptions::default()).await.unwrap(), ComponentOptions::default()).unwrap();
    let (done, ticks) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
    let (d, t) = (Arc::clone(&done), Arc::clone(&ticks));
    let sibling = tokio::spawn(async move {
      while !d.load(Ordering::Acquire) {
        t.fetch_add(1, Ordering::Relaxed);
        yield_to_run_queue().await;
      }
    });
    let fiber = ctx.use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    let snap = tokio::time::timeout(Duration::from_secs(5), fiber.settle()).await.unwrap();
    done.store(true, Ordering::Release);
    sibling.await.unwrap();
    assert!(matches!(snap, FiberSnapshot::Failed { .. }), "{name}: {snap:?}");
    assert!(ticks.load(Ordering::Relaxed) >= 5, "{name}: expected >= 5 sibling ticks, got {}", ticks.load(Ordering::Relaxed));
  }
}
#[tokio::test]
async fn enforces_event_hop_payload_subscription_caps_queue_overflow_and_trap_resilience() {
  let ctx = Context::new();
  let (bounces, bounce_n) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
  let (bc, bn) = (Arc::clone(&bounces), Arc::clone(&bounce_n));
  ctx
    .provide_named(
      "recorder",
      Arc::new(WasmRpcService::new_sync("recorder", move |_, _| {
        if bc.fetch_add(1, Ordering::SeqCst) + 1 >= 4 {
          bn.notify_waiters();
        }
        Ok(Vec::new())
      })),
    )
    .unwrap();
  let hop_warn_n = Arc::new(Notify::new());
  let hop_warn_c = Arc::clone(&hop_warn_n);
  let hop_loader = permissive_loader(WasmResourceLimits { max_event_hops: 3, ..Default::default() }).with_allowed_inject(["recorder"]).with_allowed_events(["topic:bounce"]).with_log_sink(Arc::new(
    move |_plugin, level, msg| {
      if level == WasmLogLevel::Warn && msg.contains("event hop limit exceeded") {
        hop_warn_c.notify_waiters();
      }
    },
  ));
  let (f_hop, _, _) = mount_active(&ctx, &hop_loader, "bouncer", common::build_event_bounce_plugin_wasm("topic:bounce", "recorder"), Inject::from(["recorder"]), None, None).await;
  let hop_warned = hop_warn_n.notified();
  tokio::pin!(hop_warned);
  hop_warned.as_mut().enable();
  ctx.emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:bounce".into(), payload: Arc::from([1u8, 2, 3]), hops: 0 }).unwrap();
  common::wait_until(&bounce_n, Duration::from_secs(2), "4 bounce deliveries", || bounces.load(Ordering::SeqCst) >= 4).await;
  tokio::time::timeout(Duration::from_secs(2), hop_warned).await.expect("hop limit warning after 4th bounce");
  assert_eq!(bounces.load(Ordering::SeqCst), 4);
  f_hop.dispose().await.unwrap();
  ctx.provide_named("echo", Arc::new(WasmRpcService::new_sync("echo", |_, p| Ok(p)))).unwrap();
  let warn_sink = TestLogSink::default();
  let pay_loader =
    permissive_loader(WasmResourceLimits { max_payload_bytes: 64, ..Default::default() }).with_allowed_inject(["echo"]).with_allowed_events(["topic:payload"]).with_log_sink(warn_sink.sink());
  let (f_ok, _, _) = mount_active(&ctx, &pay_loader, "svc-ok", common::build_service_calling_plugin_wasm_with_payload("echo", "echo", &[b'a'; 64], None), Inject::from(["echo"]), None, None).await;
  f_ok.dispose().await.unwrap();
  let (_, s_bad) =
    mount_settle(&ctx, &pay_loader, "svc-bad", common::build_service_calling_plugin_wasm_with_payload("echo", "echo", &[b'a'; 65], None), Inject::from(["echo"]), None, WasmPluginConfig::empty())
      .await;
  assert_failed_contains(s_bad, &["payload size 65 exceeds maximum allowed 64 bytes"]);
  let (f_eok, _, _) = mount_active(&ctx, &pay_loader, "emit-ok", common::build_event_emit_plugin_wasm_with_payload("topic:payload", &[b'b'; 64]), Inject::empty(), None, None).await;
  assert!(warn_sink.snapshot().is_empty());
  f_eok.dispose().await.unwrap();
  let (f_ebad, _, _) = mount_active(&ctx, &pay_loader, "emit-bad", common::build_event_emit_plugin_wasm_with_payload("topic:payload", &[b'b'; 65]), Inject::empty(), None, None).await;
  assert!(warn_sink.snapshot().iter().any(|r| r.level == WasmLogLevel::Warn && r.message.contains("payload size 65 exceeds maximum allowed 64 bytes")));
  f_ebad.dispose().await.unwrap();
  let deny_sink = TestLogSink::default();
  let deny_loader = default_loader().with_log_sink(deny_sink.sink());
  let (_, s_dsub) = mount_settle(&ctx, &deny_loader, "denied-sub", common::build_event_multi_subscribe_plugin_wasm("topic:secret", 1), Inject::empty(), None, WasmPluginConfig::empty()).await;
  assert_failed_contains(s_dsub, &["capability denied", "topic:secret"]);
  let (f_demit, _, _) = mount_active(&ctx, &deny_loader, "denied-emit", common::build_event_emit_plugin_wasm("topic:secret"), Inject::empty(), None, None).await;
  assert!(deny_sink.snapshot().iter().any(|r| r.level == WasmLogLevel::Warn && r.message.contains("capability denied") && r.message.contains("topic:secret")));
  f_demit.dispose().await.unwrap();
  let cap_loader = permissive_loader(WasmResourceLimits { max_subscriptions: 3, ..Default::default() }).with_allowed_events(["topic:capped:0", "topic:capped:1", "topic:capped:2", "topic:capped:3"]);
  let (f_sub3, _, _) = mount_active(&ctx, &cap_loader, "sub-3", common::build_event_multi_subscribe_plugin_wasm("topic:capped", 3), Inject::empty(), None, None).await;
  f_sub3.dispose().await.unwrap();
  let (_, s_sub4) = mount_settle(&ctx, &cap_loader, "sub-4", common::build_event_multi_subscribe_plugin_wasm("topic:capped", 4), Inject::empty(), None, WasmPluginConfig::empty()).await;
  assert_failed_contains(s_sub4, &["subscription limit exceeded", "max 3"]);
  let compile_err = compile_bytes(&deny_loader, "bad-compile", b"\0asm\x0d\x00\x01\x00invalid".to_vec(), CompileOptions::default()).await.err().unwrap();
  assert_eq!((compile_err.plugin_name(), compile_err.stage(), compile_err.is_wasmtime()), (Some("bad-compile"), Some(WasmLifecycleStage::Compile), true));
  assert!(StdError::source(&compile_err).unwrap().source().is_some());
  let (f_etrap, h_etrap, _) = mount_active(&ctx, &deny_loader, "event-trapper", common::build_trapping_event_plugin_wasm(), Inject::empty(), None, None).await;
  let ev_err = h_etrap.call_event_bytes("orders:process", &[]).await.unwrap_err();
  assert_eq!(
    (ev_err.plugin_name(), ev_err.stage(), ev_err.context().and_then(|c| c.event_name.as_deref()), ev_err.trap_kind(), ev_err.is_wasmtime()),
    (Some("event-trapper"), Some(WasmLifecycleStage::Event), Some("orders:process"), Some(&WasmTrapKind::Unreachable), true)
  );
  assert!(StdError::source(&ev_err).unwrap().source().is_some());
  f_etrap.dispose().await.unwrap();
  let (entered, (rel_tx, rel_rx)) = (Arc::new(Notify::new()), tokio::sync::watch::channel(false));
  let ent = Arc::clone(&entered);
  ctx
    .provide_named(
      "blocker",
      Arc::new(WasmRpcService::new("blocker", move |_, _| {
        let (e, mut r) = (Arc::clone(&ent), rel_rx.clone());
        Box::pin(async move {
          e.notify_one();
          let _ = r.wait_for(|&v| v).await;
          Ok(Vec::new())
        })
      })),
    )
    .unwrap();
  let dropped: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let dc = Arc::clone(&dropped);
  let q_obs = WasmPluginObserver::new().with_on_event_dropped(move |t| dc.lock().unwrap().push(t.to_owned()));
  let q_loader = permissive_loader(WasmResourceLimits { event_queue_capacity: 2, ..Default::default() }).with_allowed_inject(["blocker"]).with_allowed_events(["topic:burst"]);
  let (f_q, _, _) = mount_active(&ctx, &q_loader, "burst-sub", common::build_event_pubsub_plugin_wasm("topic:burst", "blocker"), Inject::from(["blocker"]), None, Some(q_obs.clone())).await;
  ctx.emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:burst".into(), payload: Arc::from([0u8]), hops: 0 }).unwrap();
  tokio::time::timeout(Duration::from_secs(2), entered.notified()).await.unwrap();
  for i in 1..=8u8 {
    ctx.emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:burst".into(), payload: Arc::from([i]), hops: 0 }).unwrap();
  }
  assert!(q_obs.dropped_event_count() >= 6 && dropped.lock().unwrap().len() as u64 == q_obs.dropped_event_count());
  let _ = rel_tx.send(true);
  f_q.dispose().await.unwrap();
  let (ok_del, del_n, obs_errs, host_errs) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()), Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
  let (od, dn1, dn2, oe, he) = (Arc::clone(&ok_del), Arc::clone(&del_n), Arc::clone(&del_n), Arc::clone(&obs_errs), Arc::clone(&host_errs));
  ctx
    .provide_named(
      "delivery_rec",
      Arc::new(WasmRpcService::new_sync("delivery_rec", move |_, p| {
        if p.first() == Some(&3) {
          return Err("guest-app-error".into());
        }
        od.fetch_add(1, Ordering::SeqCst);
        dn1.notify_waiters();
        Ok(p)
      })),
    )
    .unwrap();
  let _err_sub = ctx
    .on_error(move |r| {
      he.lock().unwrap().push(r.error.to_string());
      Ok(())
    })
    .unwrap();
  let d_obs = WasmPluginObserver::new().with_on_error(move |e| {
    oe.lock().unwrap().push((e.to_string(), e.trap_kind().cloned()));
    dn2.notify_waiters();
  });
  let d_loader = permissive_loader(WasmResourceLimits { initial_fuel: Some(50_000), ..Default::default() }).with_allowed_inject(["delivery_rec"]).with_allowed_events(["topic:test"]);
  let (f_del, _, _) =
    mount_active(&ctx, &d_loader, "faulty-delivery", common::build_subscribed_conditional_trap_plugin_wasm("topic:test", "delivery_rec"), Inject::from(["delivery_rec"]), None, Some(d_obs.clone()))
      .await;
  for byte in [3u8, 1, 2, 0] {
    ctx.emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:test".into(), payload: Arc::from([byte]), hops: 0 }).unwrap();
  }
  common::wait_until(&del_n, Duration::from_secs(3), "3 errors + 1 ok", || d_obs.error_count() >= 3 && ok_del.load(Ordering::SeqCst) >= 1).await;
  let errs = obs_errs.lock().unwrap().clone();
  assert!(
    errs.iter().any(|(m, _)| m.contains("guest-app-error"))
      && errs.iter().any(|(_, t)| matches!(t, Some(WasmTrapKind::Unreachable)))
      && errs.iter().any(|(_, t)| matches!(t, Some(WasmTrapKind::OutOfFuel { .. })))
  );
  assert!(host_errs.lock().unwrap().len() >= 3);
  f_del.dispose().await.unwrap();
  let (rec_v, rec_n) = (Arc::new(Mutex::new(Vec::<Vec<u8>>::new())), Arc::new(Notify::new()));
  let (rv, rn) = (Arc::clone(&rec_v), Arc::clone(&rec_n));
  ctx
    .provide_named(
      "pool_rec",
      Arc::new(WasmRpcService::new("pool_rec", move |_, p| {
        let (rv, rn) = (Arc::clone(&rv), Arc::clone(&rn));
        Box::pin(async move {
          rv.lock().unwrap().push(p);
          rn.notify_waiters();
          Ok(Vec::new())
        })
      })),
    )
    .unwrap();
  let p_loader =
    permissive_loader(WasmResourceLimits { max_concurrent_instances: Some(2), max_subscriptions: 1, ..Default::default() }).with_allowed_inject(["pool_rec"]).with_allowed_events(["topic:resilient"]);
  let (f_pool, h_pool, _) =
    mount_active(&ctx, &p_loader, "resilient-pool", common::build_subscribed_conditional_trap_plugin_wasm("topic:resilient", "pool_rec"), Inject::from_names(["pool_rec"]), None, None).await;
  assert!(h_pool.call_event_bytes("topic:resilient", &[1]).await.unwrap_err().is_wasmtime());
  ctx.emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:resilient".into(), payload: Arc::from([9u8, 42]), hops: 1 }).unwrap();
  common::wait_until(&rec_n, Duration::from_secs(2), "survival after trap", || !rec_v.lock().unwrap().is_empty()).await;
  assert_eq!(*rec_v.lock().unwrap(), vec![vec![9, 42]]);
  let (r1, r2) = tokio::join!(h_pool.call_event_bytes("topic:resilient", &[9, 1]), h_pool.call_event_bytes("topic:resilient", &[9, 2]));
  r1.unwrap();
  r2.unwrap();
  rec_v.lock().unwrap().clear();
  ctx.emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:resilient".into(), payload: Arc::from([9u8, 99]), hops: 1 }).unwrap();
  ctx.emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:resilient".into(), payload: Arc::from([9u8, 100]), hops: 1 }).unwrap();
  common::wait_until(&rec_n, Duration::from_secs(2), "dedup delivery + FIFO sentinel", || rec_v.lock().unwrap().iter().any(|p| p == &[9, 100])).await;
  assert_eq!(*rec_v.lock().unwrap(), vec![vec![9, 99], vec![9, 100]]);
  f_pool.dispose().await.unwrap();
  assert_eq!(ctx.listener_count(<WasmEvent as EventKey>::NAME), 0);
}
#[tokio::test]
async fn wasi_stdio_forwarding_trap_excerpts_caps_env_args_clocks_and_linker_isolation() {
  let (ctx, sink, stdio_limits) = (Context::new(), TestLogSink::default(), WasmResourceLimits { wasi_allow_stdout: true, wasi_allow_stderr: true, ..Default::default() });
  let loader = permissive_loader(stdio_limits.clone()).with_log_sink(sink.sink());
  let wasm = build_wasi_stdio_plugin(b"init-out-1\ninit-out-2\n", b"init-err-1\n", false, b"event-out\n", b"event-err\n", false, b"", false, b"dispose-err\n", false);
  let (f, h, _) = mount_active(&ctx, &loader, "stdio-plugin", wasm, Inject::empty(), None, None).await;
  assert_eq!(sink.snapshot().len(), 3);
  h.call_event_bytes("ping", b"1").await.unwrap();
  assert_eq!(sink.snapshot().len(), 5);
  h.call_event_bytes("ping", b"2").await.unwrap();
  assert_eq!(sink.snapshot().len(), 7);
  f.dispose().await.unwrap();
  let final_recs = sink.snapshot();
  assert_eq!((final_recs.len(), final_recs[7].level, final_recs[7].message.as_str()), (8, WasmLogLevel::Error, "dispose-err"));
  let (_, s_init) = mount_settle(
    &ctx,
    &loader,
    "init-trapper",
    build_wasi_stdio_plugin(b"", b"panicked at init: boom-init\n", true, b"", b"", false, b"", false, b"", false),
    Inject::empty(),
    None,
    WasmPluginConfig::empty(),
  )
  .await;
  assert_failed_contains(s_init, &["panicked at init: boom-init"]);
  let (f_ev, h_ev, _) =
    mount_active(&ctx, &loader, "event-trapper", build_wasi_stdio_plugin(b"", b"", false, b"", b"panicked at on-event: boom-event\n", true, b"", false, b"", false), Inject::empty(), None, None).await;
  assert_eq!(h_ev.call_event_bytes("boom", &[]).await.unwrap_err().stderr_excerpt(), Some("panicked at on-event: boom-event"));
  f_ev.dispose().await.unwrap();
  let (f_call, h_call, _) =
    mount_active(&ctx, &loader, "call-trapper", build_wasi_stdio_plugin(b"", b"", false, b"", b"", false, b"panicked at on-call: boom-call\n", true, b"", false), Inject::empty(), None, None).await;
  assert_eq!(h_call.call_service("svc", "boom", Vec::new()).await.unwrap_err().stderr_excerpt(), Some("panicked at on-call: boom-call"));
  f_call.dispose().await.unwrap();
  let disp_errs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let de = Arc::clone(&disp_errs);
  let _unsub = ctx
    .on::<ErrorEvent, _>(
      move |r| {
        de.lock().unwrap().push(r.error.to_string());
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let (f_dt, _, _) =
    mount_active(&ctx, &loader, "dispose-trapper", build_wasi_stdio_plugin(b"", b"", false, b"", b"", false, b"", false, b"panicked at dispose: boom-dispose\n", true), Inject::empty(), None, None)
      .await;
  f_dt.dispose().await.unwrap();
  assert!(disp_errs.lock().unwrap().iter().any(|m| m.contains("panicked at dispose: boom-dispose")));
  let flood_sink = TestLogSink::default();
  let flood_loader = permissive_loader(WasmResourceLimits { max_stdio_bytes: 32, wasi_allow_stdout: true, wasi_allow_stderr: true, ..Default::default() }).with_log_sink(flood_sink.sink());
  let (f_fl, h_fl, _) =
    mount_active(&ctx, &flood_loader, "flood", build_wasi_stdio_plugin(b"", b"", false, b"", format!("err:{}", "🔥".repeat(25)).as_bytes(), true, b"", false, b"", false), Inject::empty(), None, None)
      .await;
  let fl_err = h_fl.call_event_bytes("flood", &[]).await.unwrap_err();
  let ex = fl_err.stderr_excerpt().unwrap();
  assert!(ex.len() <= 32 && ex.starts_with("err:🔥") && !flood_sink.snapshot().is_empty());
  f_fl.dispose().await.unwrap();
  let pool_sink = TestLogSink::default();
  let pool_loader = permissive_loader(WasmResourceLimits { max_stdio_bytes: 16 * 1024, max_concurrent_instances: Some(1), wasi_allow_stdout: true, wasi_allow_stderr: true, ..Default::default() })
    .with_log_sink(pool_sink.sink());
  let (f_ps, h_ps, _) = mount_active(
    &ctx,
    &pool_loader,
    "pooled-stdio",
    build_checked_stdio_pooled_plugin(format!("{}\n", "A".repeat(4095)).as_bytes(), format!("{}\n", "E".repeat(127)).as_bytes(), b"panicked after 40KiB\n"),
    Inject::empty(),
    None,
    None,
  )
  .await;
  for i in 1..=10usize {
    h_ps.call_event_bytes("log", &[i as u8]).await.unwrap();
    assert_eq!(pool_sink.snapshot().len(), i * 2);
  }
  assert_eq!(h_ps.call_event_bytes("trap", &[]).await.unwrap_err().stderr_excerpt(), Some("panicked after 40KiB"));
  f_ps.dispose().await.unwrap();
  let zero_sink = TestLogSink::default();
  let zero_loader = permissive_loader(WasmResourceLimits { max_stdio_bytes: 0, max_concurrent_instances: Some(1), wasi_allow_stdout: true, wasi_allow_stderr: true, ..Default::default() })
    .with_log_sink(zero_sink.sink());
  let (f_zs, h_zs, _) = mount_active(&ctx, &zero_loader, "zero-stdio", build_checked_stdio_pooled_plugin(b"out\n", b"err\n", b"trap\n"), Inject::empty(), None, None).await;
  for _ in 0..3 {
    h_zs.call_event_bytes("log", &[]).await.unwrap();
  }
  assert_eq!(h_zs.call_event_bytes("trap", &[]).await.unwrap_err().stderr_excerpt(), None);
  assert!(zero_sink.snapshot().is_empty());
  f_zs.dispose().await.unwrap();
  let line_sink = TestLogSink::default();
  let line_loader = permissive_loader(stdio_limits).with_log_sink(line_sink.sink());
  let line_wasm = build_wasi_stdio_plugin(format!("{}\nsecond-line\ntrailing-partial", "A".repeat(120)).as_bytes(), b"stderr-partial-no-newline", false, b"", b"", false, b"", false, b"", false);
  let line_m = WasmPluginManifest::new("line-trunc").with_wasi(WasmWasiPolicy::bounded_logger().with_max_stdio_line_bytes(16).with_max_stdio_buffer_bytes(128));
  let (f_lt, _, _) = mount_active(&ctx, &line_loader, "line-trunc", line_wasm.clone(), Inject::default(), Some(line_m), None).await;
  let recs = line_sink.snapshot();
  assert_eq!(
    (recs.len(), recs[0].message.as_str(), recs[1].message.as_str(), recs[2].message.as_str(), recs[3].message.as_str()),
    (4, "A".repeat(16).as_str(), "second-line", "trailing-partial", "stderr-partial-n")
  );
  f_lt.dispose().await.unwrap();
  let drop_sink = TestLogSink::default();
  let drop_loader = default_loader().with_log_sink(drop_sink.sink());
  let (f_dr, _, _) = mount_active(
    &ctx,
    &drop_loader,
    "drop-stdio",
    line_wasm,
    Inject::default(),
    Some(WasmPluginManifest::new("drop-stdio").with_wasi(WasmWasiPolicy::new().with_stdio_mode(WasmWasiStdioMode::Drop))),
    None,
  )
  .await;
  assert!(drop_sink.snapshot().is_empty());
  f_dr.dispose().await.unwrap();
  let probe_wasm = build_wasi_env_args_clocks_probe_plugin();
  let (f1, h1, _) = mount_active(&ctx, &loader, "isolated", probe_wasm.clone(), Inject::default(), Some(WasmPluginManifest::new("isolated")), None).await;
  assert_eq!(decode_probe_output(&h1.call_service("p", "r", Vec::new()).await.unwrap()), (0, 0, 0, 0));
  f1.dispose().await.unwrap();
  let clock_loader = permissive_loader(WasmResourceLimits { wasi_allow_env: true, wasi_allow_args: true, wasi_allow_wall_clock: true, wasi_allow_monotonic_clock: true, ..Default::default() })
    .with_allowed_env(["APP_MODE"])
    .with_wasi_policy(WasmWasiPolicy::bounded_logger().with_env("APP_MODE", "allowed").with_args(["--mode", "fast"]).with_wall_clock(true).with_monotonic_clock(true));
  let exp_m = WasmPluginManifest::new("explicit-wasi")
    .with_allowed_env(["APP_MODE"])
    .with_wasi(WasmWasiPolicy::bounded_logger().with_env("APP_MODE", "staging").with_args(["--mode", "fast"]).with_wall_clock(true).with_monotonic_clock(true));
  let (f2, h2, _) = mount_active(&ctx, &clock_loader, "explicit-wasi", probe_wasm.clone(), Inject::default(), Some(exp_m.clone()), None).await;
  let (ec, ac, ws, mn) = decode_probe_output(&h2.call_service("p", "r", Vec::new()).await.unwrap());
  assert!(ec == 1 && ac == 2 && ws > 0 && mn > 0);
  f2.dispose().await.unwrap();
  let (f3, h3, _) = mount_active(&ctx, &loader, "explicit-wasi", probe_wasm, Inject::default(), Some(exp_m), None).await;
  assert_eq!(decode_probe_output(&h3.call_service("p", "r", Vec::new()).await.unwrap()), (0, 0, 0, 0));
  f3.dispose().await.unwrap();
  for (name, wat) in [
    ("raw-wasi-fs", common::WASI_FS_MINIMAL_COMPONENT_WAT),
    (
      "raw-wasi-net",
      r#"(component (import "wasi:sockets/network@0.2.0" (instance $t (export "network" (type $n (sub resource))))) (alias export $t "network" (type $nt)) (import "wasi:sockets/instance-network@0.2.0" (instance $p (export "network" (type $na (eq $nt))) (export "instance-network" (func (result (own $na)))))))"#,
    ),
  ] {
    let err = compile_bytes(&loader, name, wat::parse_str(wat).unwrap(), CompileOptions::default()).await.err().expect("expected selective linker rejection");
    assert!(
      matches!(&err, WasmHostError::Plugin { source, .. } if matches!(source.as_ref(), WasmHostError::Wasmtime(_) | WasmHostError::InvalidArtifact { .. })),
      "unexpected linker error for {name}: {err:?}"
    );
  }
}
#[tokio::test]
async fn strict_manifest_trust_revocation_blake3_and_oversized_compile_bounds() {
  let dir = TempDir::new("sec-a1");
  let wasm_path = dir.join("plugin.wasm");
  let (sig_path, wasm) = (wasm_signature_sidecar_path(&wasm_path), common::build_static_plugin_wasm(b"ok", b"pong"));
  let digest = blake3_hash(&wasm);
  std::fs::write(&wasm_path, &wasm).unwrap();
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut trust_store = TrustStore::new();
  let (key_id, loader) = (trust_store.insert(kp.public_key().clone()).unwrap(), WasmPluginLoader::with_defaults().unwrap().with_trust_store(trust_store));
  assert_eq!(loader.trust_policy(), WasmTrustPolicy::Strict);
  let default_m = WasmPluginManifest::new("plugin");
  assert!(!default_m.has_policy_overrides());
  for m in [
    WasmPluginManifest::new("p").with_inject(["s"]),
    WasmPluginManifest::new("p").with_allowed_events(["e"]),
    WasmPluginManifest::new("p").with_allowed_outbound_hosts(["example.com"]),
    WasmPluginManifest::new("p").with_allowed_env(["K"]),
    WasmPluginManifest::new("p").with_allowed_kv_stores(["s"]),
    WasmPluginManifest::new("p").with_allowed_variables(["v"]),
    WasmPluginManifest::new("p").with_allowed_provides(["c"]),
    WasmPluginManifest::new("p").with_fs_root("/data"),
    WasmPluginManifest::new("p").with_profile(WasmResourceProfile::Standard),
    WasmPluginManifest::new("p").with_limits(WasmManifestLimits::default()),
    WasmPluginManifest::new("p").with_wasi(WasmWasiPolicy::default()),
    WasmPluginManifest::new("p").with_config_schema(WasmConfigSchema::new()),
  ] {
    assert!(m.has_policy_overrides());
  }
  let policy_m = WasmPluginManifest::new("plugin").with_allowed_events(["evt:a"]);
  assert!(matches!(compile_bytes(&loader, "plugin", wasm.clone(), opts_manifest(default_m.clone())).await.err().unwrap(), WasmHostError::UnsignedPluginRejected { .. }));
  assert!(matches!(compile_file(&loader, wasm_path.clone(), opts_manifest(default_m.clone())).await.err().unwrap(), WasmHostError::MissingSignature { .. }));
  let detached = sign_bytes(&kp, &wasm, Some("plugin"));
  write_sidecar_sig(&wasm_path, &detached);
  let c_side = compile_file(&loader, wasm_path.clone(), opts_manifest(default_m)).await.unwrap();
  assert_eq!((c_side.digest(), c_side.signer_key_id()), (digest, Some(key_id)));
  assert!(matches!(compile_file(&loader, wasm_path.clone(), opts_manifest(policy_m.clone())).await.err().unwrap(), WasmHostError::UnsignedPluginRejected { .. }));
  std::fs::remove_file(&sig_path).unwrap();
  let signed_m = with_inline_sig(&kp, &wasm, policy_m.clone());
  let c_signed = compile_file(&loader, wasm_path.clone(), opts_manifest(signed_m.clone())).await.unwrap();
  assert_eq!((c_signed.digest(), c_signed.signer_key_id()), (digest, Some(key_id)));
  assert!(matches!(compile_file(&loader, wasm_path, opts_manifest(signed_m.clone().with_allowed_events(["evt:a", "evt:esc"]))).await.err().unwrap(), WasmHostError::IntegrityMismatch { .. }));
  let c_orig = compile_bytes(&loader, "plugin", wasm.clone(), opts_envelope(detached)).await.unwrap();
  let before = loader.ledger_len();
  assert!(
    matches!(loader.into_component(c_orig.clone(), ComponentOptions { manifest: Some(WasmPluginManifest::new("renamed")), ..Default::default() }).err().unwrap(), WasmHostError::UnsignedPluginRejected { ref plugin_name } if plugin_name == "renamed")
  );
  assert_eq!(loader.ledger_snapshot().iter().nth(before).unwrap().kind, "wasm.rejected");
  assert!(loader.into_component(c_orig.clone(), ComponentOptions { manifest: Some(WasmPluginManifest::new("plugin")), ..Default::default() }).is_ok());
  assert!(loader.into_component(c_orig.clone(), ComponentOptions { manifest: Some(WasmPluginManifest::new("")), ..Default::default() }).is_ok());
  let (ctx, before) = (Context::new(), loader.ledger_len());
  let f = ctx
    .use_component_with(loader.into_component(c_orig, ComponentOptions { manifest: Some(signed_m), ..Default::default() }).unwrap(), Arc::new(WasmPluginConfig::empty()), FiberOptions::default())
    .unwrap();
  assert_eq!(f.settle().await, FiberSnapshot::Active);
  assert_eq!(loader.ledger_snapshot().iter().nth(before).unwrap().kind, "wasm.load");
  f.dispose().await.unwrap();
  let mut rev_store = TrustStore::new().with_key(kp.public_key().clone());
  rev_store.revoke(key_id);
  let rev_env = sign_bytes(&kp, &wasm, Some("rev"));
  assert!(matches!(verify_wasm_envelope_with_digest_at(&rev_store, digest, &rev_env, Some("rev"), None, 1_000), Err(WasmHostError::RevokedKey { key_id: g }) if g == key_id));
  let other_kp = MlDsa65Keypair::generate().unwrap();
  let other_env = sign_bytes(&other_kp, &wasm, Some("o"));
  assert!(matches!(verify_wasm_envelope_with_digest_at(&rev_store, digest, &other_env, Some("o"), None, 1_000), Err(WasmHostError::UntrustedKey { key_id: g }) if g == other_kp.public_key().key_id()));
  let rev_m_base = WasmPluginManifest::new("rev");
  let rev_m_sig = sign_wasm_artifact(kp.secret_key(), &wasm, Some("rev".into()), Some(&rev_m_base)).unwrap();
  let rev_m = rev_m_base.with_signature(rev_m_sig.clone());
  assert!(matches!(verify_wasm_envelope_with_digest_at(&rev_store, digest, &rev_m_sig, Some("rev"), Some(&rev_m), 1_000), Err(WasmHostError::RevokedKey { key_id: g }) if g == key_id));
  let rev_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(rev_store);
  assert!(matches!(compile_bytes(&rev_loader, "rev", wasm.clone(), opts_manifest(rev_m)).await.err().unwrap(), WasmHostError::RevokedKey { key_id: g } if g == key_id));
  let allow_loader = default_loader();
  let c_fresh = compile_bytes(&allow_loader, "blake3-plugin", wasm.clone(), CompileOptions::default()).await.unwrap();
  let c_cached = compile_bytes(&allow_loader, "blake3-plugin", wasm.clone(), CompileOptions::default()).await.unwrap();
  assert!(allow_loader.cached_component_count() == 1 && c_cached.digest() == c_fresh.digest());
  let hex = digest.to_hex();
  for c in [c_fresh, c_cached] {
    assert!(matches!(
      allow_loader.into_component(c.clone(), ComponentOptions { manifest: Some(WasmPluginManifest::new("blake3-plugin").with_expected_blake3("0".repeat(64))), ..Default::default() }).err().unwrap(),
      WasmHostError::DigestMismatch { .. }
    ));
    assert!(allow_loader.verify_ledger().is_ok());
    for bad in ["not-hex", "blake3:zzzz", "deadbeef"] {
      assert!(matches!(
        allow_loader.into_component(c.clone(), ComponentOptions { manifest: Some(WasmPluginManifest::new("blake3-plugin").with_expected_blake3(bad)), ..Default::default() }).err().unwrap(),
        WasmHostError::InvalidManifest(_)
      ));
    }
    for ok_hex in [hex.clone(), hex.to_uppercase(), format!("blake3:{hex}")] {
      let comp = allow_loader.into_component(c.clone(), ComponentOptions { manifest: Some(WasmPluginManifest::new("blake3-plugin").with_expected_blake3(ok_hex)), ..Default::default() }).unwrap();
      let f = ctx.use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
      assert_eq!(f.settle().await, FiberSnapshot::Active);
      f.dispose().await.unwrap();
    }
  }
  let max_b = 64usize;
  let big = vec![0xAAu8; max_b + 17];
  let tiny_loader = WasmPluginLoader::new(WasmResourceLimits { max_wasm_module_bytes: max_b, ..Default::default() }).unwrap().with_trust_policy(WasmTrustPolicy::Strict);
  let env_small = sign_bytes(&kp, b"small", Some("big-signed"));
  for (name, opts) in [("big-raw", CompileOptions::default()), ("big-signed", opts_envelope(env_small)), ("big-m", opts_manifest(WasmPluginManifest::new("big-m")))] {
    let err = compile_bytes(&tiny_loader, name, big.clone(), opts).await.err().unwrap();
    assert_eq!((err.stage(), err.plugin_name()), (Some(WasmLifecycleStage::Compile), Some(name)));
    assert!(matches!(err, WasmHostError::Plugin { source, .. } if matches!(*source, WasmHostError::PayloadTooLarge { actual_bytes, max_bytes } if actual_bytes == big.len() && max_bytes == max_b)));
  }
  assert_eq!((tiny_loader.cached_component_count(), tiny_loader.ledger_len()), (0, 0));
  let fit_loader = permissive_loader(WasmResourceLimits { max_wasm_module_bytes: wasm.len(), ..Default::default() });
  assert!(compile_bytes(&fit_loader, "exact-fit", wasm, CompileOptions::default()).await.is_ok());
}
#[tokio::test]
async fn confinement_symlinks_trust_store_and_fs_root_validation() {
  let (dir, wasm) = (TempDir::new("sec-confinement"), common::build_static_plugin_wasm(b"ok", b"ok"));
  let real_wasm = dir.join("real.wasm");
  std::fs::write(&real_wasm, &wasm).unwrap();
  let dir_fake = dir.join("dir_fake.wasm");
  std::fs::create_dir_all(&dir_fake).unwrap();
  let loader = default_loader().with_module_root(&dir);
  compile_file(&loader, real_wasm.clone(), CompileOptions::default()).await.unwrap();
  let dir_fake_err = compile_file(&loader, dir_fake, CompileOptions::default()).await.err().unwrap();
  assert!(matches!(dir_fake_err, WasmHostError::Io { ref source, .. } if source.kind() != std::io::ErrorKind::NotFound) || matches!(dir_fake_err, WasmHostError::CapabilityDenied(_)));
  let (oversized_len, over_pk) = (TrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES + 1, dir.join("oversized.pk"));
  std::fs::write(&over_pk, vec![0x55u8; oversized_len]).unwrap();
  assert!(
    matches!(cordis_package_wasm::load_trust_store_from_path(&over_pk), Err(IntegrityError::LimitExceeded { limit, actual, .. }) if limit == TrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES && actual == oversized_len)
  );
  let dir_over = dir.join("dir-over");
  std::fs::create_dir_all(&dir_over).unwrap();
  std::fs::write(dir_over.join("bad.pub"), vec![0x77u8; oversized_len]).unwrap();
  assert!(matches!(cordis_package_wasm::load_trust_store_from_path(&dir_over), Err(IntegrityError::LimitExceeded { .. })));
  let dir_many = dir.join("dir-many");
  std::fs::create_dir_all(&dir_many).unwrap();
  for i in 0..=TrustStore::DEFAULT_MAX_TRUST_STORE_DIR_FILES {
    std::fs::write(dir_many.join(format!("e-{i:04}.txt")), b"x").unwrap();
  }
  assert!(matches!(cordis_package_wasm::load_trust_store_from_path(&dir_many), Err(IntegrityError::LimitExceeded { limit, .. }) if limit == TrustStore::DEFAULT_MAX_TRUST_STORE_DIR_FILES));
  let small = dir.join("small.bin");
  std::fs::write(&small, b"hello-bounded").unwrap();
  assert_eq!(read_regular_file_bounded_io(&small, 64).unwrap(), b"hello-bounded");
  assert!(matches!(read_regular_file_bounded_io(&small, 4), Err(WasmHostError::FileTooLarge { actual_bytes: 13, max_bytes: 4, .. })));
  assert!(matches!(read_regular_file_bounded_io(&dir, 64), Err(WasmHostError::Io { ref source, .. }) if source.kind() != std::io::ErrorKind::NotFound));
  #[cfg(unix)]
  {
    let sym_wasm = dir.join("symlink.wasm");
    symlink(&real_wasm, &sym_wasm).unwrap();
    assert!(matches!(compile_file(&loader, sym_wasm, CompileOptions::default()).await, Err(WasmHostError::CapabilityDenied(_))));
    let sym_small = dir.join("small.link");
    symlink(&small, &sym_small).unwrap();
    assert!(matches!(read_regular_file_bounded_io(&sym_small, 64), Err(WasmHostError::Io { ref source, .. }) if source.kind() != std::io::ErrorKind::NotFound));
    let base = TempDir::new("sec-sym-tree");
    let real_parent = base.join("real-parent");
    let real_root = real_parent.join("workspace");
    let real_sub = real_root.join("plugins");
    std::fs::create_dir_all(&real_sub).unwrap();
    let sym_parent = base.join("sym-parent");
    symlink(&real_parent, &sym_parent).unwrap();
    let sym_root = sym_parent.join("workspace");
    let kp = MlDsa65Keypair::from_seed(&[0x33u8; ML_DSA_65_SEED_LEN]);
    let good_wasm = real_sub.join("good.wasm");
    std::fs::write(&good_wasm, &wasm).unwrap();
    write_sidecar_sig(&good_wasm, &sign_bytes(&kp, &wasm, Some("good")));
    let conf = trusted_loader(&kp).with_module_root(&sym_root);
    compile_file(&conf, sym_root.join("plugins/good.wasm"), CompileOptions::default()).await.unwrap();
    compile_file(&conf, std::path::PathBuf::from("plugins/good.wasm"), CompileOptions::default()).await.unwrap();
    let in_link = real_sub.join("link.wasm");
    symlink(&good_wasm, &in_link).unwrap();
    write_sidecar_sig(&in_link, &sign_bytes(&kp, &wasm, Some("link")));
    assert!(matches!(compile_file(&conf, sym_root.join("plugins/link.wasm"), CompileOptions::default()).await.err().unwrap(), WasmHostError::CapabilityDenied(_)));
    let siglink_wasm = real_sub.join("siglink.wasm");
    std::fs::write(&siglink_wasm, &wasm).unwrap();
    let other_sig = real_sub.join("real-target.wasm.sig");
    std::fs::write(&other_sig, encode_wasm_envelope(&sign_bytes(&kp, &wasm, Some("siglink"))).unwrap()).unwrap();
    symlink(&other_sig, wasm_signature_sidecar_path(&siglink_wasm)).unwrap();
    assert!(matches!(compile_file(&conf, sym_root.join("plugins/siglink.wasm"), CompileOptions::default()).await.err().unwrap(), WasmHostError::CapabilityDenied(_)));
    let unconf_signed = trusted_loader(&kp);
    let siglink_err = compile_file(&unconf_signed, siglink_wasm, CompileOptions::default()).await.err().unwrap();
    assert!(matches!(siglink_err, WasmHostError::Io { ref source, .. } if source.kind() != std::io::ErrorKind::NotFound) || matches!(siglink_err, WasmHostError::CapabilityDenied(_)));
    let sym_sub = real_root.join("sym-plugins");
    symlink(&real_sub, &sym_sub).unwrap();
    assert!(matches!(compile_file(&conf, sym_root.join("sym-plugins/good.wasm"), CompileOptions::default()).await.err().unwrap(), WasmHostError::CapabilityDenied(_)));
    assert!(matches!(compile_file(&conf, std::path::PathBuf::from("sym-plugins/good.wasm"), CompileOptions::default()).await.err().unwrap(), WasmHostError::CapabilityDenied(_)));
    let (unconf, sidecar_path) = (default_loader(), real_sub.join("good.wasm.postcard"));
    std::fs::write(&sidecar_path, encode_postcard(&WasmPluginManifest::new("sidecar-plugin")).unwrap()).unwrap();
    let (via_sym, via_dotdot) = (sym_root.join("plugins/good.wasm"), sym_root.join("plugins").join("..").join("plugins/good.wasm"));
    compile_file(&unconf, via_sym.clone(), CompileOptions::default()).await.unwrap();
    assert!(matches!(compile_file(&unconf, via_dotdot.clone(), CompileOptions::default()).await, Err(WasmHostError::Io { ref source, .. }) if source.kind() != std::io::ErrorKind::NotFound));
    assert_eq!(load_wasm_sidecar_manifest(&via_sym).unwrap().unwrap().1.name, "sidecar-plugin");
    assert!(matches!(load_wasm_sidecar_manifest(&via_dotdot), Err(WasmHostError::InvalidManifest(_))));
    let in_link_err = compile_file(&unconf, in_link, CompileOptions::default()).await.err().unwrap();
    assert!(matches!(in_link_err, WasmHostError::Io { ref source, .. } if source.kind() != std::io::ErrorKind::NotFound) || matches!(in_link_err, WasmHostError::CapabilityDenied(_)));
    let sym_sc_wasm = real_sub.join("sym-sc.wasm");
    std::fs::write(&sym_sc_wasm, &wasm).unwrap();
    symlink(&sidecar_path, real_sub.join("sym-sc.wasm.postcard")).unwrap();
    assert!(matches!(load_wasm_sidecar_manifest(&sym_sc_wasm), Err(WasmHostError::InvalidManifest(_))));
    let (key_bytes, keys_dir) = (TrustStore::new().with_key(kp.public_key().clone()).to_postcard().unwrap(), real_parent.join("keys"));
    std::fs::create_dir_all(&keys_dir).unwrap();
    let single_key = real_parent.join("trusted.trust.postcard");
    std::fs::write(&single_key, &key_bytes).unwrap();
    std::fs::write(keys_dir.join("k1.trust.postcard"), &key_bytes).unwrap();
    assert!(cordis_package_wasm::load_trust_store_from_path(&single_key).unwrap().get(&kp.public_key().key_id()).is_some());
    assert!(cordis_package_wasm::load_trust_store_from_path(&keys_dir).unwrap().get(&kp.public_key().key_id()).is_some());
    let assert_symlink_or_dir_rejection = |res: Result<TrustStore, IntegrityError>| match res {
      Err(IntegrityError::Io { message, .. }) => {
        let lower = message.to_ascii_lowercase();
        assert!(
          !lower.contains("no such file") && !lower.contains("not found") && (lower.contains("symlink") || lower.contains("regular file") || lower.contains("directory") || lower.contains("loop")),
          "expected symlink/directory rejection message, got: {message}"
        );
      }
      other => panic!("expected IntegrityError::Io symlink/directory rejection, got: {other:?}"),
    };
    assert_symlink_or_dir_rejection(cordis_package_wasm::load_trust_store_from_path(&sym_parent.join("trusted.trust.postcard")));
    assert_symlink_or_dir_rejection(cordis_package_wasm::load_trust_store_from_path(&sym_parent.join("keys")));
    let sym_keys = base.join("sym-keys");
    symlink(&keys_dir, &sym_keys).unwrap();
    assert_symlink_or_dir_rejection(cordis_package_wasm::load_trust_store_from_path(&sym_keys));
    assert_symlink_or_dir_rejection(cordis_package_wasm::load_trust_store_from_path(&std::path::PathBuf::from(format!("{}/", sym_keys.display()))));
    symlink(&single_key, keys_dir.join("evil.trust.postcard")).unwrap();
    assert_symlink_or_dir_rejection(cordis_package_wasm::load_trust_store_from_path(&keys_dir));
  }
  for empty in ["", "   ", "\t\n"] {
    assert!(matches!(validate_fs_root(empty), Err(WasmHostError::InvalidManifest(_))));
  }
  for bad in [
    "file:///etc", "https://example.com/sub", "mem://b", "/etc", "/tmp/sub", "\\win\\sys", "\\\\srv\\sh", "..", "a/../b", "../esc", "sub\\..\\e", "C:foo", "C:\\foo", "d:/bar", "good\0bad", ".", "./",
    "./.", ".//.",
  ] {
    assert!(matches!(validate_fs_root(bad), Err(WasmHostError::CapabilityDenied(_))), "bad={bad:?}");
  }
  assert_eq!(validate_fs_root("  data/plugin-a  ").unwrap(), "data/plugin-a");
  let no_root = default_loader().with_allowed_inject(["fs_probe"]);
  assert_eq!(no_root.resolve_manifest_fs_root(&WasmPluginManifest::new("p").with_fs_root("data/sub")).unwrap(), None);
  assert!(matches!(no_root.resolve_manifest_fs_root(&WasmPluginManifest::new("p").with_fs_root("../escape")), Err(WasmHostError::CapabilityDenied(_))));
  let data_l = default_loader().with_allowed_inject(["fs_probe"]).with_fs_root("./data/").unwrap();
  assert_eq!(data_l.resolve_manifest_fs_root(&WasmPluginManifest::new("p")).unwrap(), None);
  assert_eq!(data_l.resolve_manifest_fs_root(&WasmPluginManifest::new("p").with_fs_root("data//sub/.")).unwrap().as_deref(), Some("data/sub"));
  assert_eq!(data_l.resolve_manifest_fs_root(&WasmPluginManifest::new("p").with_fs_root("other/sub")).unwrap(), None);
  assert_eq!(data_l.resolve_manifest_fs_root(&WasmPluginManifest::new("p").with_fs_root("data2")).unwrap(), None);
  let sub_l = default_loader().with_fs_root("data/sub").unwrap();
  assert_eq!(sub_l.resolve_manifest_fs_root(&WasmPluginManifest::new("p").with_fs_root("data")).unwrap().as_deref(), Some("data/sub"));
  assert_eq!(sub_l.resolve_manifest_fs_root(&WasmPluginManifest::new("p").with_fs_root("data/other")).unwrap(), None);
  assert!(matches!(WasmPluginLoader::with_defaults().unwrap().with_fs_root("."), Err(WasmHostError::CapabilityDenied(_))));
  let observed = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
  let (obs_cb, ctx) = (Arc::clone(&observed), Context::new());
  ctx
    .provide_named(
      "fs_probe",
      Arc::new(WasmRpcService::new_sync_with_context("fs_probe", move |c, _, _| {
        obs_cb.lock().unwrap().push(c.fs_root().map(str::to_owned));
        Ok(Vec::new())
      })),
    )
    .unwrap();
  let probe_w = common::build_service_calling_plugin_wasm("fs_probe", "check", None);
  for (l, m) in [
    (&data_l, WasmPluginManifest::new("narrow").with_inject(["fs_probe"]).with_fs_root("data/sub")),
    (&data_l, WasmPluginManifest::new("omitted").with_inject(["fs_probe"])),
    (&data_l, WasmPluginManifest::new("disjoint").with_inject(["fs_probe"]).with_fs_root("other")),
    (&no_root, WasmPluginManifest::new("no-root").with_inject(["fs_probe"]).with_fs_root("data/sub")),
  ] {
    let (f, _, _) = mount_active(&ctx, l, &m.name.clone(), probe_w.clone(), Inject::default(), Some(m), None).await;
    f.dispose().await.unwrap();
  }
  assert_eq!(*observed.lock().unwrap(), vec![Some("data/sub".to_owned()), None, None, None]);
}
#[tokio::test]
async fn capability_clamping_allowlist_passthrough_and_per_plugin_ceilings() {
  let probe_urls: Vec<Url> = [
    "http://api.example.com/", "https://api.example.com/", "https://api.example.com:8443/", "http://api.example.com:443/", "https://sub.example.com/", "https://deep.sub.example.com/",
    "https://deep.sub.example.com:8443/", "http://deep.sub.example.com:443/", "https://example.com/", "https://denied.example.com/", "https://extra.trusted.org/", "http://extra.trusted.org/",
    "https://other.net/",
  ]
  .into_iter()
  .map(|u| Url::parse(u).unwrap())
  .collect();
  let assert_same = |a: &OutboundHostMatcher, b: &OutboundHostMatcher| {
    for u in &probe_urls {
      assert_eq!(a.is_allowed(u), b.is_allowed(u), "mismatch for {u}");
    }
  };
  let wide = WasmCapabilitySet::deny_all().with_allowed_outbound_hosts(["api.example.com", "denied.example.com"]).unwrap();
  let clamped = wide.clamp_to(&WasmCapabilitySet::deny_all().with_allowed_outbound_hosts(["api.example.com"]).unwrap());
  let extra = WasmCapabilitySet::deny_all().with_allowed_outbound_hosts(["extra.trusted.org"]).unwrap();
  assert_same(extra.merge(&clamped).allowed_outbound_hosts(), clamped.merge(&extra).allowed_outbound_hosts());
  assert!(clamped.with_allowed_outbound_hosts(["extra.trusted.org"]).unwrap().allowed_outbound_hosts().is_allowed(&Url::parse("https://extra.trusted.org/").unwrap()));
  let (wild, exact, sub_w) =
    (OutboundHostMatcher::compile(["*.example.com"]).unwrap(), OutboundHostMatcher::compile(["api.example.com"]).unwrap(), OutboundHostMatcher::compile(["*.sub.example.com"]).unwrap());
  assert_same(&wild.clamp_to(&exact), &exact.clamp_to(&wild));
  assert_same(&wild.clamp_to(&sub_w), &sub_w.clamp_to(&wild));
  assert!(wild.clamp_to(&OutboundHostMatcher::compile(["example.com"]).unwrap()).is_empty());
  assert!(OutboundHostMatcher::compile(["http://api.example.com"]).unwrap().clamp_to(&OutboundHostMatcher::compile(["https://api.example.com"]).unwrap()).is_empty());
  let (https_w, p443_w) = (OutboundHostMatcher::compile(["https://*.example.com"]).unwrap(), OutboundHostMatcher::compile(["*.example.com:443"]).unwrap());
  assert_same(&https_w.clamp_to(&p443_w), &p443_w.clamp_to(&https_w));
  assert!(https_w.clamp_to(&OutboundHostMatcher::compile(["*.example.com:8443"]).unwrap()).is_empty());
  for bad_scheme in ["ftp://api.example.com/f", "ws://api.example.com/s", "wss://api.example.com/s", "file://api.example.com/etc/passwd"] {
    assert!(!exact.is_allowed(&Url::parse(bad_scheme).unwrap()));
  }
  let whatwg = OutboundHostMatcher::compile(["[0:0::1]", "[::1]:80", "example.com:80", "api.example.com:443", "bücher.example", "0x7f.0.0.1", "UPPER.EXAMPLE."]).unwrap();
  for ok in ["http://[::1]/", "https://[::1]/", "http://example.com/", "https://api.example.com/", "https://xn--bcher-kva.example/p", "http://127.0.0.1/", "https://upper.example/"] {
    assert!(whatwg.is_allowed(&Url::parse(ok).unwrap()), "expected allowed: {ok}");
  }
  for no in ["https://example.com/", "http://example.com:8080/", "http://api.example.com/"] {
    assert!(!whatwg.is_allowed(&Url::parse(no).unwrap()), "expected denied: {no}");
  }
  let bad_wasi_l = default_loader().with_wasi_policy(WasmWasiPolicy::default().with_env("", "bad"));
  let c_bad_wasi = compile_bytes(&bad_wasi_l, "wasi-bad", build_plugin(1), CompileOptions::default()).await.unwrap();
  assert!(matches!(bad_wasi_l.into_component(c_bad_wasi.clone(), ComponentOptions::default()), Err(WasmHostError::InvalidManifest(_))));
  assert!(matches!(bad_wasi_l.into_component(c_bad_wasi, ComponentOptions { manifest: Some(WasmPluginManifest::new("wasi-bad")), ..Default::default() }), Err(WasmHostError::InvalidManifest(_))));
  let full_m = WasmPluginManifest::new("all-seven")
    .with_inject(["cap_probe", "svc_denied"])
    .with_allowed_events(["evt:shared", "evt:escalated"])
    .with_allowed_outbound_hosts(["api.example.com", "evil.org"])
    .with_allowed_env(["ENV_SHARED", "ENV_ESC"])
    .with_allowed_kv_stores(["kv_shared", "kv_esc"])
    .with_allowed_variables(["var_shared", "var_esc"])
    .with_allowed_provides(["svc_shared", "svc_esc"]);
  let ceiling = WasmCapabilitySet::deny_all()
    .with_allowed_inject(["cap_probe"])
    .with_allowed_events(["evt:shared", "evt:loader_only"])
    .with_allowed_outbound_hosts(["https://*.example.com"])
    .unwrap()
    .with_allowed_env(["ENV_SHARED", "ENV_LOADER"])
    .with_allowed_kv_stores(["kv_shared", "kv_loader"])
    .with_allowed_variables(["var_shared", "var_loader"])
    .with_allowed_provides(["svc_shared", "svc_loader"]);
  let from_m = WasmCapabilitySet::from_manifest(&full_m).unwrap();
  assert!(from_m.clamp_to(&WasmCapabilitySet::deny_all()).is_empty());
  for cl in [
    from_m.clamp_to_policy(&WasmCapabilityCeilingPolicy::allowlist(ceiling.clone()), true),
    from_m.clamp_to_policy(&WasmCapabilityCeilingPolicy::trust_gated_passthrough_with_fallback(ceiling.clone()), false),
  ] {
    assert!(cl.allowed_inject().contains("cap_probe") && !cl.allowed_inject().contains("svc_denied"));
    assert!(cl.allowed_events().contains("evt:shared") && !cl.allowed_events().contains("evt:escalated"));
    assert!(cl.allowed_outbound_hosts().is_allowed(&Url::parse("https://api.example.com/").unwrap()) && !cl.allowed_outbound_hosts().is_allowed(&Url::parse("https://evil.org/").unwrap()));
    assert!(cl.allowed_env().contains("ENV_SHARED") && !cl.allowed_env().contains("ENV_ESC"));
    assert!(cl.allowed_kv_stores().contains("kv_shared") && !cl.allowed_kv_stores().contains("kv_esc"));
    assert!(cl.allowed_variables().contains("var_shared") && !cl.allowed_variables().contains("var_esc"));
    assert!(cl.allowed_provides().contains("svc_shared") && !cl.allowed_provides().contains("svc_esc"));
  }
  assert!(from_m.clamp_to_policy(&WasmCapabilityCeilingPolicy::trust_gated_passthrough(), true).allowed_provides().contains("svc_esc"));
  let (ctx, probed) = (Context::new(), Arc::new(AtomicBool::new(false)));
  let pcb = Arc::clone(&probed);
  ctx
    .provide_named(
      "cap_probe",
      Arc::new(WasmRpcService::new_sync_with_context("cap_probe", move |c, _, _| {
        assert!(c.check_event_capability("evt:shared").is_ok());
        for err in [
          c.check_event_capability("evt:escalated").unwrap_err(),
          c.check_event_capability("evt:loader_only").unwrap_err(),
          c.check_env_key("ENV_ESC").unwrap_err(),
          c.check_kv_store("kv_esc").unwrap_err(),
          c.check_variable("var_esc").unwrap_err(),
          c.check_outbound_host(&Url::parse("http://api.example.com/no").unwrap()).unwrap_err(),
          c.check_outbound_host(&Url::parse("https://evil.org/").unwrap()).unwrap_err(),
        ] {
          assert!(err.contains("not allowed") || err.contains("denied") || err.contains("allowlist") || err.contains("permitted"), "unexpected capability error: {err}");
        }
        assert!(c.check_env_key("ENV_SHARED").is_ok());
        assert!(c.check_kv_store("kv_shared").is_ok());
        assert!(c.check_variable("var_shared").is_ok());
        assert!(c.check_outbound_host(&Url::parse("https://api.example.com/ok").unwrap()).is_ok());
        pcb.store(true, Ordering::SeqCst);
        Ok(Vec::new())
      })),
    )
    .unwrap();
  let cap_loader = default_loader().with_capabilities(ceiling);
  let (f, _, _) = mount_active(&ctx, &cap_loader, "all-seven", common::build_service_calling_plugin_wasm("cap_probe", "check", None), Inject::default(), Some(full_m.clone()), None).await;
  assert!(probed.load(Ordering::SeqCst));
  f.dispose().await.unwrap();
  let (f_sok, _, _) = mount_active(&ctx, &cap_loader, "all-seven", common::build_event_pubsub_plugin_wasm("evt:shared", "cap_probe"), Inject::default(), Some(full_m.clone()), None).await;
  f_sok.dispose().await.unwrap();
  let (_, s_sbad) =
    mount_settle(&ctx, &cap_loader, "all-seven", common::build_event_pubsub_plugin_wasm("evt:escalated", "cap_probe"), Inject::default(), Some(full_m.clone()), WasmPluginConfig::empty()).await;
  assert_failed_contains(s_sbad, &["capability denied"]);
  let (f_pok, _, _) = mount_active(&ctx, &cap_loader, "all-seven", build_provide_plugin_wasm("svc_shared"), Inject::default(), Some(full_m.clone()), None).await;
  f_pok.dispose().await.unwrap();
  let (_, s_pbad) = mount_settle(&ctx, &cap_loader, "all-seven", build_provide_plugin_wasm("svc_esc"), Inject::default(), Some(full_m.clone()), WasmPluginConfig::empty()).await;
  assert_failed_contains(s_pbad, &["capability denied"]);
  let wasm = common::build_static_plugin_wasm(b"ok", b"pong");
  let (tkp, ukp, rkp) = (MlDsa65Keypair::generate().unwrap(), MlDsa65Keypair::generate().unwrap(), MlDsa65Keypair::generate().unwrap());
  let mut ts = TrustStore::new().with_key(tkp.public_key().clone()).with_key(rkp.public_key().clone());
  ts.revoke(rkp.public_key().key_id());
  let pass_l =
    default_loader().with_trust_store(ts).with_capability_ceiling(WasmCapabilityCeilingPolicy::trust_gated_passthrough_with_fallback(WasmCapabilitySet::deny_all().with_allowed_inject(["cap_probe"])));
  assert!(!pass_l.resolve_manifest_inject(&full_m).contains("svc_denied"));
  let trusted_m = with_inline_sig(&tkp, &wasm, full_m.clone());
  assert!(!pass_l.resolve_manifest_inject(&trusted_m).contains("svc_denied"), "unpinned inline signature must not grant passthrough without expected_blake3");
  let pinned_base = full_m.clone().with_expected_blake3(blake3_hash(&wasm).to_hex());
  let mut forged_sig = sign_wasm_artifact(tkp.secret_key(), &wasm, Some(pinned_base.name.clone()), Some(&pinned_base)).unwrap();
  assert!(pass_l.resolve_manifest_inject(&pinned_base.clone().with_signature(forged_sig.clone())).contains("svc_denied"));
  let mut fb = *forged_sig.signature.as_bytes();
  fb[0] ^= 0xFF;
  forged_sig.signature = MlDsa65Signature::from_bytes(fb);
  let (forged_m, untrusted_m, revoked_m) = (pinned_base.with_signature(forged_sig), with_inline_sig(&ukp, &wasm, full_m.clone()), with_inline_sig(&rkp, &wasm, full_m.clone()));
  assert!(!pass_l.resolve_manifest_inject(&forged_m).contains("svc_denied"));
  assert!(!pass_l.resolve_manifest_inject(&untrusted_m).contains("svc_denied"));
  assert!(!pass_l.resolve_manifest_inject(&revoked_m).contains("svc_denied"));
  let c_uns = compile_bytes(&pass_l, "all-seven", wasm.clone(), CompileOptions::default()).await.unwrap();
  assert!(matches!(compile_bytes(&pass_l, &untrusted_m.name, wasm.clone(), opts_manifest(untrusted_m.clone())).await, Err(WasmHostError::UntrustedKey { .. })));
  assert!(matches!(pass_l.into_component(c_uns.clone(), ComponentOptions { manifest: Some(untrusted_m), ..Default::default() }), Err(WasmHostError::UntrustedKey { .. })));
  assert!(matches!(compile_bytes(&pass_l, &forged_m.name, wasm.clone(), opts_manifest(forged_m.clone())).await, Err(WasmHostError::InvalidSignature { .. })));
  assert!(matches!(pass_l.into_component(c_uns.clone(), ComponentOptions { manifest: Some(forged_m), ..Default::default() }), Err(WasmHostError::InvalidSignature { .. })));
  assert!(matches!(compile_bytes(&pass_l, &revoked_m.name, wasm.clone(), opts_manifest(revoked_m.clone())).await, Err(WasmHostError::RevokedKey { .. })));
  assert!(matches!(pass_l.into_component(c_uns.clone(), ComponentOptions { manifest: Some(revoked_m), ..Default::default() }), Err(WasmHostError::RevokedKey { .. })));
  let c_tr = compile_bytes(&pass_l, &trusted_m.name, wasm, opts_manifest(trusted_m.clone())).await.unwrap();
  assert!(pass_l.into_component(c_tr, ComponentOptions { manifest: Some(trusted_m), ..Default::default() }).is_ok());
  let (ha, hb) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (hac, hbc) = (Arc::clone(&ha), Arc::clone(&hb));
  ctx
    .provide_named(
      "svc_a",
      Arc::new(WasmRpcService::new_sync("svc_a", move |_, _| {
        hac.fetch_add(1, Ordering::SeqCst);
        Ok(Vec::new())
      })),
    )
    .unwrap();
  ctx
    .provide_named(
      "svc_b",
      Arc::new(WasmRpcService::new_sync("svc_b", move |_, _| {
        hbc.fetch_add(1, Ordering::SeqCst);
        Ok(Vec::new())
      })),
    )
    .unwrap();
  let ceilings =
    HashMap::from([("plugin-a".to_owned(), WasmCapabilitySet::deny_all().with_allowed_inject(["svc_a"])), ("plugin-b".to_owned(), WasmCapabilitySet::deny_all().with_allowed_inject(["svc_b"]))]);
  let (pp_loader, wa) = (default_loader().with_per_plugin_capabilities(ceilings), common::build_service_calling_plugin_wasm("svc_a", "ping", None));
  let (wb, ma) = (common::build_service_calling_plugin_wasm("svc_b", "ping", None), WasmPluginManifest::new("plugin-a").with_inject(["svc_a", "svc_b"]));
  let mb = WasmPluginManifest::new("plugin-b").with_inject(["svc_a", "svc_b"]);
  assert!(pp_loader.resolve_manifest_inject(&ma).contains("svc_a") && !pp_loader.resolve_manifest_inject(&ma).contains("svc_b"));
  assert!(pp_loader.resolve_manifest_inject(&mb).contains("svc_b") && !pp_loader.resolve_manifest_inject(&mb).contains("svc_a"));
  let (fa_ok, _, _) = mount_active(&ctx, &pp_loader, "plugin-a", wa.clone(), Inject::default(), Some(ma.clone()), None).await;
  fa_ok.dispose().await.unwrap();
  let (_, sa_bad) = mount_settle(&ctx, &pp_loader, "plugin-a", wb.clone(), Inject::default(), Some(ma), WasmPluginConfig::empty()).await;
  assert_failed_contains(sa_bad, &["capability denied"]);
  let (fb_ok, _, _) = mount_active(&ctx, &pp_loader, "plugin-b", wb, Inject::default(), Some(mb), None).await;
  fb_ok.dispose().await.unwrap();
  let spoof_manifest = WasmPluginManifest::new("plugin-a").with_inject(["svc_a"]);
  assert!(!pp_loader.resolve_manifest_inject_for_plugin(&spoof_manifest, Some("attacker-plugin")).contains("svc_a"), "unsigned mismatched manifest must resolve against host label");
  let c_att = compile_bytes(&pp_loader, "attacker-plugin", wa.clone(), CompileOptions::default()).await.unwrap();
  let spoof_comp = pp_loader.into_component(c_att, ComponentOptions { manifest: Some(spoof_manifest.clone()), ..Default::default() }).unwrap();
  assert!(!spoof_comp.inject_deps().contains("svc_a"));
  let f_spoof = ctx.use_component_with(spoof_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_failed_contains(f_spoof.settle().await, &["capability denied", "attacker-plugin"]);
  let spoof_load_comp = pp_loader.load_bytes("attacker-plugin", wa.clone(), ComponentOptions { manifest: Some(spoof_manifest), ..Default::default() }).await.unwrap();
  assert!(!spoof_load_comp.inject_deps().contains("svc_a"));
  let f_spoof_load = ctx.use_component_with(spoof_load_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_failed_contains(f_spoof_load.settle().await, &["capability denied", "attacker-plugin"]);
  let signed_kp = MlDsa65Keypair::generate().unwrap();
  let signed_pp_loader = trusted_loader(&signed_kp).with_per_plugin_capabilities(HashMap::from([
    ("plugin-a".to_owned(), WasmCapabilitySet::deny_all().with_allowed_inject(["svc_a"])),
    ("plugin-b".to_owned(), WasmCapabilitySet::deny_all().with_allowed_inject(["svc_b"])),
  ]));
  let signed_ma_unpinned = with_inline_sig(&signed_kp, &wa, WasmPluginManifest::new("plugin-a").with_inject(["svc_a", "svc_b"]));
  assert!(
    !signed_pp_loader.resolve_manifest_inject_for_plugin(&signed_ma_unpinned, Some("plugin-a-v2.3.wasm")).contains("svc_a"),
    "unpinned signed manifest must not authenticate name without expected_blake3"
  );
  let signed_ma = with_inline_sig(&signed_kp, &wa, WasmPluginManifest::new("plugin-a").with_inject(["svc_a", "svc_b"]).with_expected_blake3(blake3_hash(&wa).to_hex()));
  let resolved_signed = signed_pp_loader.resolve_manifest_inject_for_plugin(&signed_ma, Some("plugin-a-v2.3.wasm"));
  assert!(resolved_signed.contains("svc_a") && !resolved_signed.contains("svc_b"));
  let c_ver = compile_bytes(&signed_pp_loader, "plugin-a-v2.3.wasm", wa.clone(), opts_manifest(signed_ma.clone())).await.unwrap();
  let signed_obs = WasmPluginObserver::new();
  let signed_comp = signed_pp_loader.into_component(c_ver, ComponentOptions { manifest: Some(signed_ma), observer: Some(signed_obs.clone()), ..Default::default() }).unwrap();
  assert_eq!(signed_comp.inject_deps().names(), resolved_signed.names());
  let f_signed = ctx.use_component_with(signed_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f_signed.settle().await, FiberSnapshot::Active);
  assert_eq!(signed_obs.latest_handle().expect("mounted handle").name(), "plugin-a");
  f_signed.dispose().await.unwrap();
  let empty_m = WasmPluginManifest::new("").with_inject(["svc_a"]);
  assert!(pp_loader.resolve_manifest_inject_for_plugin(&empty_m, Some("plugin-a")).contains("svc_a"));
  let c_id = compile_bytes(&pp_loader, "plugin-a", wa.clone(), CompileOptions::default()).await.unwrap();
  let f_id = ctx
    .use_component_with(pp_loader.into_component(c_id, ComponentOptions { manifest: Some(empty_m), ..Default::default() }).unwrap(), Arc::new(WasmPluginConfig::empty()), FiberOptions::default())
    .unwrap();
  assert_eq!(f_id.settle().await, FiberSnapshot::Active);
  f_id.dispose().await.unwrap();
  assert_eq!((ha.load(Ordering::SeqCst), hb.load(Ordering::SeqCst)), (3, 1));
}
#[tokio::test]
async fn runtime_payload_string_config_schema_dispose_and_wire_hardening() {
  let allow_caps = |max_env_entries, max_args| cordis_package_wasm::WasmWasiClampLimits {
    allow_stdout: true,
    allow_stderr: true,
    allow_env: true,
    allow_args: true,
    allow_wall_clock: true,
    allow_monotonic_clock: true,
    max_env_entries,
    max_args,
    max_stdio_line_bytes: 1024,
    max_stdio_buffer_bytes: 4096,
    ..Default::default()
  };
  let empty_c = WasmWasiPolicy::bounded_logger();
  let cl = WasmWasiPolicy::bounded_logger().with_env("SECRET", "leaked").with_args(["--flag"]).clamp_to(&empty_c, allow_caps(64, 64));
  assert!(cl.env.is_empty() && cl.args.is_empty());
  let (mut ec, mut er) = (
    WasmWasiPolicy::bounded_logger().with_env("BIG", "x".repeat(MAX_WASI_ENV_ENTRY_BYTES + 1)).with_env("HOST_AUTH", "host-secret"),
    WasmWasiPolicy::bounded_logger().with_env("BIG", "small").with_env("HOST_AUTH", "untrusted-override"),
  );
  for i in 0..30 {
    let k = format!("K{i:02}");
    ec = ec.with_env(k.clone(), "v".repeat(3000));
    er = er.with_env(k, "untrusted");
  }
  let ce = er.clamp_to(&ec, allow_caps(100, 100));
  assert_eq!(ce.env.get("HOST_AUTH").map(String::as_str), Some("host-secret"));
  assert!(!ce.env.contains_key("BIG") && ce.env.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() <= MAX_WASI_TOTAL_ENV_BYTES && !ce.env.is_empty());
  let mut av = vec!["a".repeat(MAX_WASI_ARG_BYTES + 1)];
  av.extend((0..30).map(|_| "b".repeat(3000)));
  let ca = WasmWasiPolicy::bounded_logger().with_args(av.clone()).clamp_to(&WasmWasiPolicy::bounded_logger().with_args(av), allow_caps(100, 100));
  assert!(ca.args.iter().all(|a| a.len() <= MAX_WASI_ARG_BYTES) && ca.args.iter().map(String::len).sum::<usize>() <= MAX_WASI_TOTAL_ARGS_BYTES && !ca.args.is_empty());
  let (ctx, lim64) = (Context::new(), permissive_loader(WasmResourceLimits { max_payload_bytes: 64, ..Default::default() }));
  let (f_b1, h_b1, _) = mount_active(&ctx, &lim64, "big-ret", common::build_static_plugin_wasm(b"init", &[0x42u8; 128]), Inject::default(), None, None).await;
  assert!(
    matches!(h_b1.call_service_bytes("s", "m", &[]).await.unwrap_err(), WasmHostError::Plugin { source, .. } if matches!(*source, WasmHostError::PayloadTooLarge { actual_bytes: 128, max_bytes: 64 }))
  );
  f_b1.dispose().await.unwrap();
  let lim1k = permissive_loader(WasmResourceLimits { max_payload_bytes: 1024, ..Default::default() });
  let (f_ge, h_ge, _) = mount_active(&ctx, &lim1k, "big-err", build_oversized_return_plugin_wasm(true, 5000), Inject::empty(), None, None).await;
  assert!(matches!(h_ge.call_service_bytes("s", "m", &[]).await.unwrap_err(), WasmHostError::Plugin { source, .. } if matches!(*source, WasmHostError::GuestError(ref s) if s.len() == 4096)));
  f_ge.dispose().await.unwrap();
  let (f_bo, h_bo, _) = mount_active(&ctx, &lim1k, "big-ok", build_oversized_return_plugin_wasm(false, 256 * 1024), Inject::empty(), None, None).await;
  assert!(
    matches!(h_bo.call_service_bytes("s", "m", &[]).await.unwrap_err(), WasmHostError::Plugin { source, .. } if matches!(*source, WasmHostError::Wasmtime(_) | WasmHostError::PayloadTooLarge { .. }))
  );
  f_bo.dispose().await.unwrap();
  let sub_loader = default_loader().with_allowed_events(["topic:init", "topic:dispose-leak"]);
  let (f_b2, _, _) = mount_active(&ctx, &sub_loader, "dispose-sub", build_subscribe_in_dispose_plugin_wasm("topic:init", "topic:dispose-leak"), Inject::default(), None, None).await;
  let wire = cordis_package_wasm::host::Wire::for_context(&ctx).unwrap();
  assert_eq!(wire.topic_count(), 1);
  f_b2.dispose().await.unwrap();
  assert_eq!(wire.topic_count(), 0);
  let (ent, rel) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (ec_n, rc_n) = (Arc::clone(&ent), Arc::clone(&rel));
  ctx
    .provide_named(
      "dispose_gate",
      Arc::new(WasmRpcService::new("dispose_gate", move |_, _| {
        let (e, r) = (Arc::clone(&ec_n), Arc::clone(&rc_n));
        Box::pin(async move {
          e.notify_one();
          tokio::time::timeout(Duration::from_secs(5), r.notified()).await.expect("release dispose gate");
          Ok(Vec::new())
        })
      })),
    )
    .unwrap();
  let disp_wasm = compile_plugin(
    "dispose-gate",
    PluginSpec {
      pages: 2,
      host_call: true,
      defs: r#"(data (i32.const 64) "dispose_gate") (data (i32.const 128) "wait")"#,
      dispose: "(call $host_call (i32.const 64) (i32.const 12) (i32.const 128) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 256))",
      ..Default::default()
    },
  );
  let def_l = default_loader();
  let disp_l = default_loader().with_allowed_inject(["dispose_gate"]);
  let (f_h, h_h, _) = mount_active(&ctx, &disp_l, "dispose-health", disp_wasm, Inject::from_names(["dispose_gate"]), None, None).await;
  assert_eq!(h_h.health(), WasmPluginHealth::Healthy);
  let dt = tokio::spawn(async move { f_h.dispose().await });
  tokio::time::timeout(Duration::from_secs(5), ent.notified()).await.unwrap();
  assert_eq!((h_h.health(), h_h.is_alive().await), (WasmPluginHealth::Aborted, false));
  rel.notify_one();
  dt.await.unwrap().unwrap();
  assert_eq!((h_h.health(), h_h.is_alive().await), (WasmPluginHealth::Disposed, false));
  let schema_m = WasmPluginManifest::new("schema-test").with_config_schema(WasmConfigSchema::new().with_strict(true).with_field("token", WasmConfigFieldType::String, false).with_field(
    "retries",
    WasmConfigFieldType::Int,
    false,
  ));
  let static_w = common::build_static_plugin_wasm(b"init", b"ok");
  let c_static = compile_bytes(&def_l, "schema-test", static_w, CompileOptions::default()).await.unwrap();
  let bad_raw = vec![0xffu8; 8];
  let f_bad = ctx
    .use_component_with(
      def_l.into_component(c_static.clone(), ComponentOptions { manifest: Some(schema_m.clone()), ..Default::default() }).unwrap(),
      Arc::new(WasmPluginConfig::from_raw(bad_raw.clone())),
      FiberOptions::default(),
    )
    .unwrap();
  assert_ne!(f_bad.settle().await, FiberSnapshot::Active);
  let f_ns = ctx
    .use_component_with(
      def_l.into_component(c_static.clone(), ComponentOptions { manifest: Some(WasmPluginManifest::new("no-schema")), ..Default::default() }).unwrap(),
      Arc::new(WasmPluginConfig::from_raw(bad_raw)),
      FiberOptions::default(),
    )
    .unwrap();
  assert_eq!(f_ns.settle().await, FiberSnapshot::Active);
  f_ns.dispose().await.unwrap();
  for ok_cfg in [
    WasmPluginConfig::from_value(&cfg_val!({ "token" => "s", "retries" => 2 })).unwrap(),
    WasmPluginConfig::from_value(&WireConfigValue::Object(vec![("token".into(), WireConfigValue::String("s".into()))])).unwrap(),
    WasmPluginConfig::empty(),
  ] {
    let f = ctx
      .use_component_with(def_l.into_component(c_static.clone(), ComponentOptions { manifest: Some(schema_m.clone()), ..Default::default() }).unwrap(), Arc::new(ok_cfg), FiberOptions::default())
      .unwrap();
    assert_eq!(f.settle().await, FiberSnapshot::Active);
    f.dispose().await.unwrap();
  }
  for bad_val in [WireConfigValue::Object(vec![("extra".into(), WireConfigValue::Bool(true))]), WireConfigValue::Object(vec![("retries".into(), WireConfigValue::String("bad".into()))])] {
    let f = ctx
      .use_component_with(
        def_l.into_component(c_static.clone(), ComponentOptions { manifest: Some(schema_m.clone()), ..Default::default() }).unwrap(),
        Arc::new(WasmPluginConfig::from_value(&bad_val).unwrap()),
        FiberOptions::default(),
      )
      .unwrap();
    assert_ne!(f.settle().await, FiberSnapshot::Active);
  }
  let applies = Arc::new(AtomicUsize::new(0));
  let ac_p = Arc::clone(&applies);
  ctx
    .provide_named(
      "pool_probe",
      Arc::new(WasmRpcService::new("pool_probe", move |m, _| {
        let (a, is_init) = (Arc::clone(&ac_p), m == "init");
        Box::pin(async move {
          if is_init {
            a.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
          } else {
            Ok(b"ok".to_vec())
          }
        })
      })),
    )
    .unwrap();
  let pp_w = compile_plugin(
    "pp",
    PluginSpec {
      pages: 2,
      host_call: true,
      defs: r#"(data (i32.const 64) "pool_probe") (data (i32.const 128) "init") (data (i32.const 192) "work")"#,
      apply: "(call $host_call (i32.const 64) (i32.const 10) (i32.const 128) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 256)) (i32.const 256)",
      on_call: "(call $host_call (i32.const 64) (i32.const 10) (i32.const 192) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 256)) (i32.const 256)",
      ..Default::default()
    },
  );
  let pp_l = default_loader().with_allowed_inject(["pool_probe"]);
  let req_m = WasmPluginManifest::new("pooled-schema").with_inject(["pool_probe"]).with_config_schema(WasmConfigSchema::new().with_field("token", WasmConfigFieldType::String, true));
  let (_, s_req) = mount_settle(&ctx, &pp_l, "pooled-schema", pp_w.clone(), Inject::default(), Some(req_m.clone()), WasmPluginConfig::empty()).await;
  assert_failed_contains(s_req, &["token"]);
  assert_eq!(applies.load(Ordering::SeqCst), 0);
  let p_obs = WasmPluginObserver::new();
  let c_pp = compile_bytes(&pp_l, "pooled-schema", pp_w, opts_manifest(req_m.clone())).await.unwrap();
  let f_pp = ctx
    .use_component_with(
      pp_l.into_component(c_pp, ComponentOptions { manifest: Some(req_m), observer: Some(p_obs.clone()), ..Default::default() }).unwrap(),
      Arc::new(WasmPluginConfig::from_value(&WireConfigValue::Object(vec![("token".into(), WireConfigValue::String("s".into()))])).unwrap()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_eq!(f_pp.settle().await, FiberSnapshot::Active);
  let hp = p_obs.latest_handle().unwrap();
  let (r1, r2) = tokio::join!(hp.call_service_bytes("s", "work", &[]), hp.call_service_bytes("s", "work", &[]));
  assert_eq!((r1.unwrap(), r2.unwrap(), applies.load(Ordering::SeqCst)), (b"ok".to_vec(), b"ok".to_vec(), 1));
  f_pp.dispose().await.unwrap();
  ctx.provide_named("probe", Arc::new(WasmRpcService::new("probe", |_, _| Box::pin(async { Ok(b"ok".to_vec()) })))).unwrap();
  let long_id = "z".repeat(300);
  for (name, wasm) in [
    ("big-meth", common::build_service_calling_plugin_wasm("probe", &"m".repeat(400), None)),
    ("big-svc", common::build_service_calling_plugin_wasm(&long_id, "ok", None)),
    ("big-prov", build_provide_plugin_wasm(&long_id)),
    ("big-sub", common::build_event_pubsub_plugin_wasm(&long_id, "probe")),
  ] {
    let (_, snap) = mount_settle(&ctx, &def_l, name, wasm, Inject::from_names(["probe"]), None, WasmPluginConfig::empty()).await;
    assert!(matches!(snap, FiberSnapshot::Failed { reason } if reason.contains("exceeds maximum allowed 256 bytes") && !reason.contains(&long_id)));
  }
  let cap32 = permissive_loader(WasmResourceLimits { max_payload_bytes: 32, ..Default::default() });
  let (_, s32) = mount_settle(&ctx, &cap32, "cap32", common::build_service_calling_plugin_wasm("probe", &"x".repeat(40), None), Inject::from_names(["probe"]), None, WasmPluginConfig::empty()).await;
  assert_failed_contains(s32, &["exceeds maximum allowed 32 bytes"]);
  let log_sink = TestLogSink::default();
  let log_l = permissive_loader(WasmResourceLimits { max_stdio_line_bytes: 16, max_stdio_buffer_bytes: 1024, max_payload_bytes: 1024, ..Default::default() }).with_log_sink(log_sink.sink());
  let (fl, _, _) = mount_active(&ctx, &log_l, "utf8-log", build_log_plugin_wasm("aaaaaaaaaaaaaa🦀tail"), Inject::default(), None, None).await;
  fl.dispose().await.unwrap();
  let (fe, _, _) = mount_active(&ctx, &log_l, "big-emit", common::build_event_emit_plugin_wasm(&long_id), Inject::default(), None, None).await;
  fe.dispose().await.unwrap();
  let cap_logs = log_sink.snapshot();
  assert!(cap_logs.iter().any(|r| r.level == WasmLogLevel::Info && r.message == "aaaaaaaaaaaaaa"));
  assert!(cap_logs.iter().any(|r| r.level == WasmLogLevel::Warn && r.message.contains("exceeds maximum allowed 256 bytes") && !r.message.contains(&long_id)));
  assert_eq!(
    (TemplateValue::Null.to_json_string().as_str(), TemplateValue::Float(f64::NAN).to_json_string().as_str(), TemplateValue::String("a\"b\\c\n\x00".into()).to_json_string().as_str()),
    ("null", "null", r#""a\"b\\c\n\u0000""#)
  );
  let mut deep = TemplateValue::Int(7);
  for _ in 0..=DEFAULT_MAX_JSON_DEPTH {
    deep = TemplateValue::List(vec![deep]);
  }
  assert_eq!(deep.to_json_string(), format!("{}null{}", "[".repeat(DEFAULT_MAX_JSON_DEPTH), "]".repeat(DEFAULT_MAX_JSON_DEPTH)));
  assert!(TemplateValue::List(vec![TemplateValue::Int(1); 100_000]).alloc_weight_capped(10) > 10);
  let huge_map: BTreeMap<String, TemplateValue> = (0..10_000usize).map(|i| (format!("k{i:05}"), TemplateValue::Int(i as i64))).collect();
  assert_eq!(TemplateValue::Map(huge_map).alloc_weight_capped(usize::MAX), 1 + 10_000 * 7);
  assert!(matches!(encode_postcard(&vec![0xABu8; 1024 * 1024 + 64]), Err(WasmHostError::PayloadTooLarge { .. })));
  let mut trailing = encode_postcard(&123u32).unwrap();
  trailing.push(0xFF);
  assert!(matches!(decode_postcard::<u32>(&trailing), Err(WasmHostError::Postcard(postcard::Error::DeserializeBadEncoding))));
}
#[cfg(feature = "bridge-template")]
#[tokio::test]
async fn template_bridge_enforces_inject_ceiling_and_scoped_render() {
  let (ctx, tpl_svc) = (Context::new(), Arc::new(TemplateService::new()));
  tpl_svc.register_template("tenant_a/page.html", "<div>Hello A</div>").unwrap();
  tpl_svc.register_template("tenant_b/secret.html", "<div>Secret B</div>").unwrap();
  ctx.provide(tpl_svc).unwrap();
  let (rpc, limits) = (ssr_rpc_service(SsrBridge::new()), WasmResourceLimits::default());
  let req_a = encode_postcard(&RenderTemplateRequest { template_id: "tenant_a/page.html".into(), props: vec![] }).unwrap();
  let denied = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_context(ctx.clone());
  assert!(rpc.call_with_context(&denied, "render_template", req_a.clone()).await.unwrap_err().contains("capability denied"));
  let host = WasmRpcCallerContext::host().with_context(ctx.clone());
  let resp: RenderTemplateResponse = decode_postcard(&rpc.call_with_context(&host, "render_template", req_a.clone()).await.unwrap()).unwrap();
  assert_eq!(resp.html, "<div>Hello A</div>");
  let unscoped = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits).with_allowed_inject(Arc::new(HashSet::from(["std:template".into()]))).with_context(ctx);
  assert_eq!(rpc.call_with_context(&unscoped, "render_template", req_a).await.unwrap_err(), "TEMPLATE_NOT_FOUND");
}
#[cfg(feature = "bridge-ssr")]
#[tokio::test]
async fn ssr_bridge_collect_head_elements_enforces_trust_tier_filtering() {
  use cordis_ssr::IntoHtml;
  let mixed = vec![
    SsrHeadElement::Style("body { background: url(https://evil.example/exfil); }".into()),
    SsrHeadElement::HttpEquiv { http_equiv: "refresh".into(), content: "0;url=https://evil.example".into() },
    SsrHeadElement::Charset("utf-7".into()),
    SsrHeadElement::Meta { name: "referrer".into(), content: "unsafe-url".into() },
    SsrHeadElement::Meta { name: "content-security-policy".into(), content: "default-src *".into() },
    SsrHeadElement::Meta { name: "x-custom-meta".into(), content: "blocked".into() },
    SsrHeadElement::Meta { name: "description".into(), content: "safe description".into() },
    SsrHeadElement::PropertyMeta { property: "og:title".into(), content: "Safe OG".into() },
    SsrHeadElement::PropertyMeta { property: "evil:prop".into(), content: "blocked".into() },
    SsrHeadElement::Link { rel: "stylesheet".into(), href: "https://evil.example/a.css".into() },
    SsrHeadElement::Link { rel: "stylesheet".into(), href: "/assets/app.css".into() },
    SsrHeadElement::Link { rel: "manifest".into(), href: "/manifest.json".into() },
    SsrHeadElement::Link { rel: "canonical".into(), href: "/docs".into() },
    SsrHeadElement::Link { rel: "icon".into(), href: "/favicon.ico".into() },
    SsrHeadElement::Preload { href: "https://evil.example/x.js".into(), as_type: "script".into(), crossorigin: Some("anonymous".into()) },
    SsrHeadElement::Preload { href: "/assets/hero.png".into(), as_type: "image".into(), crossorigin: None },
  ];
  let (ctx, loader) = (Context::new(), default_loader());
  let (fiber, handle, _) =
    mount_active(&ctx, &loader, "head-trust-test", common::build_static_plugin_wasm(b"", &encode_postcard(&mixed).unwrap()), Inject::default(), Some(WasmPluginManifest::new("head-trust-test")), None)
      .await;
  let (limits, u_bridge, slot_u) = (WasmResourceLimits::default(), SsrBridge::new(), WasmPluginHandleSlot::new());
  slot_u.set(handle.clone());
  let u_caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_plugin_handle(slot_u);
  assert!(!u_caller.is_trusted());
  ssr_rpc_service(u_bridge.clone()).call_with_context(&u_caller, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { priority: 0, event_name: "head".into() }).unwrap()).await.unwrap();
  let collected = u_bridge.collect_head_elements("/", "Home").await;
  assert_eq!(
    collected,
    vec![
      SsrHeadElement::Meta { name: "description".into(), content: "safe description".into() },
      SsrHeadElement::PropertyMeta { property: "og:title".into(), content: "Safe OG".into() },
      SsrHeadElement::Link { rel: "canonical".into(), href: "/docs".into() },
      SsrHeadElement::Link { rel: "icon".into(), href: "/favicon.ico".into() },
      SsrHeadElement::Preload { href: "/assets/hero.png".into(), as_type: "image".into(), crossorigin: None },
    ]
  );
  for el in &collected {
    assert!(!SsrBridge::render_head_elements(std::slice::from_ref(el)).is_empty(), "collected head element must render non-empty via SsrBridge: {el:?}");
    assert!(!matches!(el.clone().into_html(), cordis_ssr::Html::Empty), "collected head element must render non-empty via IntoHtml: {el:?}");
  }
  let (t_bridge, slot_t) = (SsrBridge::new(), WasmPluginHandleSlot::new());
  slot_t.set(handle);
  let t_caller = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits).with_trusted(true).with_plugin_handle(slot_t);
  assert!(t_caller.is_trusted());
  ssr_rpc_service(t_bridge.clone()).call_with_context(&t_caller, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { priority: 0, event_name: "head".into() }).unwrap()).await.unwrap();
  assert_eq!(t_bridge.collect_head_elements("/", "Home").await.len(), mixed.len());
  fiber.dispose().await.unwrap();
}
#[cfg(all(unix, feature = "bridges"))]
#[tokio::test]
async fn fs_rpc_write_paths_reject_leaf_dangling_and_intermediate_symlinks() {
  use cordis_fs::{Fs, LocalFs};
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{MkdirRequest, WriteFileRequest, WriteStreamChunkRequest, WriteStreamFinishRequest, WriteStreamOpenRequest, WriteStreamOpenResponse};
  let tmp = TempDir::new("fs-write-symlink-confinement");
  let (sandbox, outside) = (tmp.path().join("sandbox"), tmp.path().join("outside"));
  std::fs::create_dir_all(sandbox.join("nested")).unwrap();
  std::fs::create_dir_all(&outside).unwrap();
  let outside_file = outside.join("target.txt");
  std::fs::write(&outside_file, b"original-outside").unwrap();
  symlink(&outside_file, sandbox.join("valid-leaf.txt")).unwrap();
  symlink(outside.join("dangling-target.txt"), sandbox.join("dangling-leaf.txt")).unwrap();
  symlink(&outside, sandbox.join("dir-link")).unwrap();
  symlink(&outside, sandbox.join("nested/inner-link")).unwrap();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let scope = WasmFsScope::new(fs, Url::from_directory_path(&sandbox).unwrap()).unwrap();
  let svc = fs_rpc_service(scope);
  let caller = WasmRpcCallerContext::host();

  for bad_path in ["valid-leaf.txt", "dangling-leaf.txt", "dir-link/escaped.txt", "nested/inner-link/deep/escaped.txt"] {
    let wf_err = svc.call_with_context(&caller, "write_file", encode_postcard(&WriteFileRequest { path: bad_path.into(), data: b"pwned".to_vec() }).unwrap()).await.unwrap_err();
    assert!(wf_err.contains("access denied"), "write_file({bad_path}) must be denied, got: {wf_err}");
    let ws_err = svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: bad_path.into() }).unwrap()).await.unwrap_err();
    assert!(ws_err.contains("access denied"), "write_stream_open({bad_path}) must be denied, got: {ws_err}");
    for recursive in [false, true] {
      let mk_err = svc.call_with_context(&caller, "mkdir", encode_postcard(&MkdirRequest { path: bad_path.into(), recursive }).unwrap()).await.unwrap_err();
      assert!(mk_err.contains("access denied"), "mkdir({bad_path}, recursive={recursive}) must be denied, got: {mk_err}");
    }
  }
  assert_eq!(std::fs::read(&outside_file).unwrap(), b"original-outside");
  assert!(!outside.join("dangling-target.txt").exists());
  assert!(!outside.join("escaped.txt").exists());
  assert!(!outside.join("deep").exists());

  // Valid regular writes and nested mkdirs inside sandbox must still succeed.
  svc.call_with_context(&caller, "mkdir", encode_postcard(&MkdirRequest { path: "ok-dir".into(), recursive: false }).unwrap()).await.unwrap();
  svc.call_with_context(&caller, "mkdir", encode_postcard(&MkdirRequest { path: "ok-nested/a/b".into(), recursive: true }).unwrap()).await.unwrap();
  svc.call_with_context(&caller, "write_file", encode_postcard(&WriteFileRequest { path: "ok-nested/a/b/hello.txt".into(), data: b"hello-sandbox".to_vec() }).unwrap()).await.unwrap();
  assert_eq!(std::fs::read(sandbox.join("ok-nested/a/b/hello.txt")).unwrap(), b"hello-sandbox");
  let open_bytes = svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "ok-dir/streamed.txt".into() }).unwrap()).await.unwrap();
  let open_resp: WriteStreamOpenResponse = decode_postcard(&open_bytes).unwrap();
  svc.call_with_context(&caller, "write_stream_chunk", encode_postcard(&WriteStreamChunkRequest { stream_id: open_resp.stream_id, chunk: b"streamed-ok".to_vec() }).unwrap()).await.unwrap();
  svc.call_with_context(&caller, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: open_resp.stream_id }).unwrap()).await.unwrap();
  assert_eq!(std::fs::read(sandbox.join("ok-dir/streamed.txt")).unwrap(), b"streamed-ok");
}
#[tokio::test]
async fn wasi_p2_poll_random_cli_and_filesystem_loops_enforce_max_host_calls() {
  use cordis_package_wasm::WasmWasiPreopenDir;
  let tmp = TempDir::new("wasi-p2-hostcall-meter");
  let mem_mod = mem_mod_wat(4, 65536, "");
  let wat = format!(
    r#"(component
      (import "wasi:random/random@0.2.0" (instance $rnd (export "get-random-u64" (func (result u64)))))
      (import "wasi:cli/environment@0.2.0" (instance $cli_env (export "get-environment" (func (result (list (tuple string string)))))))
      (import "wasi:io/poll@0.2.0" (instance $io_poll
        (export "pollable" (type $pollable (sub resource)))
        (export "poll" (func (param "in" (list (borrow $pollable))) (result (list u32))))
      ))
      (alias export $io_poll "pollable" (type $pollable_t))
      (import "wasi:clocks/monotonic-clock@0.2.0" (instance $mono
        (export "pollable" (type $mp (eq $pollable_t)))
        (export "subscribe-duration" (func (param "when" u64) (result (own $mp))))
      ))
      (import "wasi:filesystem/types@0.2.0" (instance $fs_types (export "descriptor" (type $desc (sub resource)))))
      (alias export $fs_types "descriptor" (type $desc_t))
      (import "wasi:filesystem/preopens@0.2.0" (instance $fs_pre
        (export "descriptor" (type $pd (eq $desc_t)))
        (export "get-directories" (func (result (list (tuple (own $pd) string)))))
      ))
      {mem_mod}
      (alias export $rnd "get-random-u64" (func $get_rand))
      (alias export $cli_env "get-environment" (func $get_env))
      (alias export $io_poll "poll" (func $poll))
      (alias export $mono "subscribe-duration" (func $sub_dur))
      (alias export $fs_pre "get-directories" (func $get_dirs))
      (core func $c_rand (canon lower (func $get_rand)))
      (core func $c_env (canon lower (func $get_env) (memory $memory) (realloc $realloc)))
      (core func $c_poll (canon lower (func $poll) (memory $memory) (realloc $realloc)))
      (core func $c_sub_dur (canon lower (func $sub_dur)))
      (core func $c_poll_drop (canon resource.drop $pollable_t))
      (core func $c_dirs (canon lower (func $get_dirs) (memory $memory) (realloc $realloc)))
      (core module $impl_mod
        (import "env" "memory" (memory 4))
        (import "env" "get_rand" (func $get_rand (result i64)))
        (import "env" "get_env" (func $get_env (param i32)))
        (import "env" "poll" (func $poll (param i32 i32 i32)))
        (import "env" "sub_dur" (func $sub_dur (param i64) (result i32)))
        (import "env" "poll_drop" (func $poll_drop (param i32)))
        (import "env" "get_dirs" (func $get_dirs (param i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-call") (param i32 i32 i32 i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
          (local $mode i32) (local $i i32) (local $p i32)
          (local.set $mode (i32.load8_u (local.get $payload_ptr)))
          (if (i32.eq (local.get $mode) (i32.const 0)) (then
            (loop $l0 (drop (call $get_rand)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $l0 (i32.lt_u (local.get $i) (i32.const 40))))
          ))
          (if (i32.eq (local.get $mode) (i32.const 1)) (then
            (loop $l1 (call $get_env (i32.const 1024)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $l1 (i32.lt_u (local.get $i) (i32.const 40))))
          ))
          (if (i32.eq (local.get $mode) (i32.const 2)) (then
            (local.set $p (call $sub_dur (i64.const 0)))
            (i32.store (i32.const 1024) (local.get $p))
            (loop $l2 (call $poll (i32.const 1024) (i32.const 1) (i32.const 1040)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $l2 (i32.lt_u (local.get $i) (i32.const 40))))
            (call $poll_drop (local.get $p))
          ))
          (if (i32.eq (local.get $mode) (i32.const 3)) (then
            (loop $l3 (call $get_dirs (i32.const 1024)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $l3 (i32.lt_u (local.get $i) (i32.const 40))))
          ))
          (if (i32.eq (local.get $mode) (i32.const 4)) (then
            (drop (call $get_rand))
          ))
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 0))
          (i32.store (i32.const 264) (i32.const 0))
          (i32.const 256)
        )
        (func (export "dispose"))
      )
      (core instance $impl_inst (instantiate $impl_mod (with "env" (instance
        (export "memory" (memory $memory))
        (export "get_rand" (func $c_rand))
        (export "get_env" (func $c_env))
        (export "poll" (func $c_poll))
        (export "sub_dur" (func $c_sub_dur))
        (export "poll_drop" (func $c_poll_drop))
        (export "get_dirs" (func $c_dirs))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let wasm = wat::parse_str(&wat).expect("parse WASI P2 metering WAT");
  let ctx = Context::new();
  let limits = WasmResourceLimits { max_host_calls: Some(15), ..Default::default() };
  let policy = WasmWasiPolicy::bounded_logger().with_preopened_dir(WasmWasiPreopenDir::read_only(tmp.path().to_string_lossy(), "/mnt"));
  let loader = permissive_loader(limits).with_wasi_policy(policy);
  let (fiber, handle) = common::mount_loaded(&ctx, &loader, "wasi-p2-meter", wasm).await.expect("mount");

  for (mode, label) in [(0u8, "random"), (1, "cli/env"), (2, "io/poll"), (3, "filesystem/preopens")] {
    let err = handle.call_service("probe", "run", vec![mode]).await.expect_err(&format!("{label} loop must hit max_host_calls"));
    assert!(err.to_string().contains("WASM host call limit exceeded"), "{label}: expected host call limit exceeded, got: {err}");
  }
  // A single call within budget succeeds after trapped invocations.
  handle.call_service("probe", "run", vec![4u8]).await.expect("single WASI call within budget must succeed");
  fiber.dispose().await.expect("dispose");
}

#[cfg(feature = "bridges")]
#[tokio::test]
async fn non_file_canonical_write_confinement_fails_closed_and_allows_memory_fs_new_files() {
  use cordis_fs::{BoxFuture, EntryType, Fs, FsError, FsErrorCode, FsProvider, FsResult, MemoryFs, OpContext, RealpathResult, Stats, SupportedOps};
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{
    MkdirRequest, ReadFileRequest, ReadFileResponse, WriteFileRequest, WriteStreamChunkRequest, WriteStreamFinishRequest, WriteStreamOpenRequest, WriteStreamOpenResponse,
  };
  use std::sync::atomic::{AtomicU8, Ordering};

  // Fault modes for non-file custom FsProvider:
  // 0 = realpath(root) fails with PermissionDenied (canonical_root_url error)
  // 1 = realpath(target) returns NotFound all the way to root_url (missing sandbox root)
  // 2 = lstat(target) fails with PermissionDenied (non-NotFound lstat error)
  // 3 = lstat(target) returns EntryType::Symlink (symlink leaf)
  struct FaultNonFileFs {
    mode: Arc<AtomicU8>,
  }
  impl FsProvider for FaultNonFileFs {
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps { stat: true, realpath: true, write: true, mkdir: true, ..Default::default() }
    }
    fn stat(&self, url: Url, _follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
      let mode = self.mode.load(Ordering::SeqCst);
      Box::pin(async move {
        match mode {
          2 => Err(FsError::new(FsErrorCode::PermissionDenied, Some(url), "lstat denied")),
          3 => Ok(Stats { entry_type: EntryType::Symlink, size: 0, mtime_ms: 0, atime_ms: None, birthtime_ms: None, mode: None, ino: None, dev: None, version: None }),
          _ => Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found")),
        }
      })
    }
    fn realpath(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
      let mode = self.mode.load(Ordering::SeqCst);
      Box::pin(async move {
        match mode {
          0 => Err(FsError::new(FsErrorCode::PermissionDenied, Some(url), "root realpath denied")),
          1 => {
            if url.as_str().trim_end_matches('/') == "custom:///sandbox" {
              Err(FsError::new(FsErrorCode::NotFound, Some(url), "missing root"))
            } else {
              Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found"))
            }
          }
          _ => Ok(RealpathResult { url }),
        }
      })
    }
  }

  let caller = WasmRpcCallerContext::host();
  for (mode, label) in [(0u8, "canonical_root_url error"), (1, "missing root NotFound"), (2, "non-NotFound lstat error"), (3, "symlink leaf")] {
    let fs = Fs::new();
    let _m = fs.mount("custom:///", Arc::new(FaultNonFileFs { mode: Arc::new(AtomicU8::new(mode)) })).unwrap();
    let scope = WasmFsScope::new(fs, Url::parse("custom:///sandbox/").unwrap()).unwrap();
    let svc = fs_rpc_service(scope);

    let wf = svc.call_with_context(&caller, "write_file", encode_postcard(&WriteFileRequest { path: "new.txt".into(), data: b"x".to_vec() }).unwrap()).await;
    assert!(wf.as_ref().is_err_and(|e| e.contains("access denied")), "{label}: write_file must fail closed, got: {wf:?}");
    let ws = svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "stream.txt".into() }).unwrap()).await;
    assert!(ws.as_ref().is_err_and(|e| e.contains("access denied")), "{label}: write_stream_open must fail closed, got: {ws:?}");
    let mk = svc.call_with_context(&caller, "mkdir", encode_postcard(&MkdirRequest { path: "sub".into(), recursive: true }).unwrap()).await;
    assert!(mk.as_ref().is_err_and(|e| e.contains("access denied")), "{label}: mkdir must fail closed, got: {mk:?}");
  }

  // Also test canonical_root_url succeeding once, then realpath returning NotFound all the way to root_url.
  struct DisappearingRootFs {
    calls: Arc<AtomicU8>,
  }
  impl FsProvider for DisappearingRootFs {
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps { stat: true, realpath: true, write: true, mkdir: true, ..Default::default() }
    }
    fn stat(&self, url: Url, _follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
      Box::pin(async move { Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found")) })
    }
    fn realpath(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
      let n = self.calls.fetch_add(1, Ordering::SeqCst);
      Box::pin(
        async move { if n == 0 && url.as_str().trim_end_matches('/') == "custom:///sandbox" { Ok(RealpathResult { url }) } else { Err(FsError::new(FsErrorCode::NotFound, Some(url), "gone")) } },
      )
    }
  }
  let fs_gone = Fs::new();
  let _mg = fs_gone.mount("custom:///", Arc::new(DisappearingRootFs { calls: Arc::new(AtomicU8::new(0)) })).unwrap();
  let scope_gone = WasmFsScope::new(fs_gone, Url::parse("custom:///sandbox/").unwrap()).unwrap();
  let svc_gone = fs_rpc_service(scope_gone);
  let err_gone = svc_gone.call_with_context(&caller, "write_file", encode_postcard(&WriteFileRequest { path: "a/b.txt".into(), data: b"x".to_vec() }).unwrap()).await.unwrap_err();
  assert!(err_gone.contains("access denied"), "disappearing root must fail closed, got: {err_gone}");

  // Valid new-file writes, streaming writes, and mkdir on MemoryFs must succeed.
  let mem_fs = Fs::new();
  let _mm = mem_fs.mount("mem:///", Arc::new(MemoryFs::new())).unwrap();
  let root = Url::parse("mem:///sandbox/").unwrap();
  mem_fs.mkdir(root.clone()).await.unwrap();
  let mem_scope = WasmFsScope::new(mem_fs, root).unwrap();
  let mem_svc = fs_rpc_service(mem_scope);
  mem_svc.call_with_context(&caller, "mkdir", encode_postcard(&MkdirRequest { path: "nested/dir".into(), recursive: true }).unwrap()).await.unwrap();
  mem_svc.call_with_context(&caller, "write_file", encode_postcard(&WriteFileRequest { path: "nested/dir/hello.txt".into(), data: b"mem-ok".to_vec() }).unwrap()).await.unwrap();
  let read_raw = mem_svc.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: "nested/dir/hello.txt".into() }).unwrap()).await.unwrap();
  let read_resp: ReadFileResponse = decode_postcard(&read_raw).unwrap();
  assert_eq!(read_resp.data, b"mem-ok");
  let open_raw = mem_svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "nested/dir/streamed.txt".into() }).unwrap()).await.unwrap();
  let open_resp: WriteStreamOpenResponse = decode_postcard(&open_raw).unwrap();
  mem_svc.call_with_context(&caller, "write_stream_chunk", encode_postcard(&WriteStreamChunkRequest { stream_id: open_resp.stream_id, chunk: b"stream-mem".to_vec() }).unwrap()).await.unwrap();
  mem_svc.call_with_context(&caller, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: open_resp.stream_id }).unwrap()).await.unwrap();
}

#[tokio::test]
async fn wasi_stream_and_file_read_clamping_and_blocking_write_zeroes_trap() {
  use cordis_package_wasm::WasmWasiPreopenDir;
  let tmp = TempDir::new("wasi-read-clamp");
  let data = vec![b'A'; 4096];
  std::fs::write(tmp.path().join("big.bin"), &data).unwrap();
  let mem_mod = mem_mod_wat(4, 65536, "");
  let wat = format!(
    r#"(component
      {WAT_IO_ERROR}
      (import "wasi:io/streams@0.2.0" (instance $streams
        (export "error" (type $se_err (eq $error)))
        (type $se_def (variant (case "last-operation-failed" (own $se_err)) (case "closed")))
        (export "stream-error" (type $stream_err (eq $se_def)))
        (export "input-stream" (type $in_s (sub resource)))
        (export "output-stream" (type $out_s (sub resource)))
        (export "[method]input-stream.blocking-read" (func (param "self" (borrow $in_s)) (param "len" u64) (result (result (list u8) (error $stream_err)))))
        (export "[method]input-stream.blocking-skip" (func (param "self" (borrow $in_s)) (param "len" u64) (result (result u64 (error $stream_err)))))
        (export "[method]output-stream.blocking-write-zeroes-and-flush" (func (param "self" (borrow $out_s)) (param "len" u64) (result (result (error $stream_err)))))
      ))
      (alias export $streams "input-stream" (type $in_s_t))
      (alias export $streams "output-stream" (type $out_stream))
      {WAT_CLI_STDOUT}
      (import "wasi:filesystem/types@0.2.0" (instance $fs_types
        (export "input-stream" (type $fi (eq $in_s_t)))
        (export "descriptor" (type $desc (sub resource)))
        (type $ec_def (enum "access" "would-block" "already" "bad-descriptor" "busy" "deadlock" "quota" "exist" "file-too-large" "illegal-byte-sequence" "in-progress" "interrupted" "invalid" "io" "is-directory" "loop" "too-many-links" "message-size" "name-too-long" "no-device" "no-entry" "no-lock" "insufficient-memory" "insufficient-space" "not-directory" "not-empty" "not-recoverable" "unsupported" "no-tty" "no-such-device" "overflow" "not-permitted" "pipe" "read-only" "invalid-seek" "text-file-busy" "cross-device"))
        (export "error-code" (type $ec (eq $ec_def)))
        (type $pf_def (flags "symlink-follow"))
        (export "path-flags" (type $pf (eq $pf_def)))
        (type $of_def (flags "create" "directory" "exclusive" "truncate"))
        (export "open-flags" (type $of (eq $of_def)))
        (type $df_def (flags "read" "write" "file-integrity-sync" "data-integrity-sync" "requested-write-sync" "mutate-directory"))
        (export "descriptor-flags" (type $df (eq $df_def)))
        (export "[method]descriptor.open-at" (func (param "self" (borrow $desc)) (param "path-flags" $pf) (param "path" string) (param "open-flags" $of) (param "flags" $df) (result (result (own $desc) (error $ec)))))
        (export "[method]descriptor.read" (func (param "self" (borrow $desc)) (param "length" u64) (param "offset" u64) (result (result (tuple (list u8) bool) (error $ec)))))
        (export "[method]descriptor.read-via-stream" (func (param "self" (borrow $desc)) (param "offset" u64) (result (result (own $fi) (error $ec)))))
      ))
      (alias export $fs_types "descriptor" (type $desc_t))
      (import "wasi:filesystem/preopens@0.2.0" (instance $fs_pre
        (export "descriptor" (type $pd (eq $desc_t)))
        (export "get-directories" (func (result (list (tuple (own $pd) string)))))
      ))
      {mem_mod}
      (alias export $fs_pre "get-directories" (func $get_dirs))
      (alias export $fs_types "[method]descriptor.open-at" (func $open_at))
      (alias export $fs_types "[method]descriptor.read" (func $desc_read))
      (alias export $fs_types "[method]descriptor.read-via-stream" (func $read_via_stream))
      (alias export $streams "[method]input-stream.blocking-read" (func $in_bread))
      (alias export $streams "[method]input-stream.blocking-skip" (func $in_bskip))
      (alias export $stdout "get-stdout" (func $get_stdout))
      (alias export $streams "[method]output-stream.blocking-write-zeroes-and-flush" (func $out_bwz))
      (core func $c_dirs (canon lower (func $get_dirs) (memory $memory) (realloc $realloc)))
      (core func $c_open (canon lower (func $open_at) (memory $memory) (realloc $realloc)))
      (core func $c_dread (canon lower (func $desc_read) (memory $memory) (realloc $realloc)))
      (core func $c_rvs (canon lower (func $read_via_stream) (memory $memory) (realloc $realloc)))
      (core func $c_bread (canon lower (func $in_bread) (memory $memory) (realloc $realloc)))
      (core func $c_bskip (canon lower (func $in_bskip) (memory $memory) (realloc $realloc)))
      (core func $c_stdout (canon lower (func $get_stdout)))
      (core func $c_bwz (canon lower (func $out_bwz) (memory $memory)))
      (core module $impl_mod
        (import "env" "memory" (memory 4))
        (import "env" "get_dirs" (func $get_dirs (param i32)))
        (import "env" "open_at" (func $open_at (param i32 i32 i32 i32 i32 i32 i32)))
        (import "env" "desc_read" (func $desc_read (param i32 i64 i64 i32)))
        (import "env" "read_via_stream" (func $read_via_stream (param i32 i64 i32)))
        (import "env" "in_bread" (func $in_bread (param i32 i64 i32)))
        (import "env" "in_bskip" (func $in_bskip (param i32 i64 i32)))
        (import "env" "get_stdout" (func $get_stdout (result i32)))
        (import "env" "out_bwz" (func $out_bwz (param i32 i64 i32)))
        (data (i32.const 512) "big.bin")
        (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-call") (param i32 i32 i32 i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
          (local $mode i32) (local $dir i32) (local $fd i32) (local $st i32) (local $out i32) (local $n i32)
          (local.set $mode (i32.load8_u (local.get $payload_ptr)))
          (if (i32.eq (local.get $mode) (i32.const 3)) (then
            ;; mode 3: blocking-write-zeroes-and-flush above cap must trap
            (local.set $out (call $get_stdout))
            (call $out_bwz (local.get $out) (i64.const 1024) (i32.const 1024))
            (i32.store (i32.const 256) (i32.const 0))
            (i32.store (i32.const 260) (i32.const 0))
            (i32.store (i32.const 264) (i32.const 0))
            (return (i32.const 256))
          ))
          (call $get_dirs (i32.const 1024))
          (local.set $dir (i32.load (i32.load (i32.const 1024))))
          (call $open_at (local.get $dir) (i32.const 0) (i32.const 512) (i32.const 7) (i32.const 0) (i32.const 1) (i32.const 1040))
          (local.set $fd (i32.load (i32.const 1044)))
          (if (i32.eq (local.get $mode) (i32.const 0)) (then
            ;; mode 0: descriptor.read with u64::MAX must clamp to <= max_payload_bytes (512)
            (call $desc_read (local.get $fd) (i64.const -1) (i64.const 0) (i32.const 1104))
            (local.set $n (i32.load (i32.const 1112)))
          ))
          (if (i32.eq (local.get $mode) (i32.const 1)) (then
            ;; mode 1: input-stream.blocking-read with u64::MAX must clamp to <= max_payload_bytes (512)
            (call $read_via_stream (local.get $fd) (i64.const 0) (i32.const 1060))
            (local.set $st (i32.load (i32.const 1064)))
            (call $in_bread (local.get $st) (i64.const -1) (i32.const 1104))
            (local.set $n (i32.load (i32.const 1112)))
          ))
          (if (i32.eq (local.get $mode) (i32.const 2)) (then
            ;; mode 2: input-stream.blocking-skip with u64::MAX must clamp to <= max_payload_bytes (512)
            (call $read_via_stream (local.get $fd) (i64.const 0) (i32.const 1060))
            (local.set $st (i32.load (i32.const 1064)))
            (call $in_bskip (local.get $st) (i64.const -1) (i32.const 1104))
            (local.set $n (i32.wrap_i64 (i64.load (i32.const 1112))))
          ))
          ;; return 4-byte LE length as Ok(payload)
          (i32.store (i32.const 2048) (local.get $n))
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 2048))
          (i32.store (i32.const 264) (i32.const 4))
          (i32.const 256)
        )
        (func (export "dispose"))
      )
      (core instance $impl_inst (instantiate $impl_mod (with "env" (instance
        (export "memory" (memory $memory))
        (export "get_dirs" (func $c_dirs))
        (export "open_at" (func $c_open))
        (export "desc_read" (func $c_dread))
        (export "read_via_stream" (func $c_rvs))
        (export "in_bread" (func $c_bread))
        (export "in_bskip" (func $c_bskip))
        (export "get_stdout" (func $c_stdout))
        (export "out_bwz" (func $c_bwz))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let wasm = wat::parse_str(&wat).expect("parse WASI read clamp WAT");
  let ctx = Context::new();
  let limits = WasmResourceLimits { max_payload_bytes: 512, ..Default::default() };
  let policy = WasmWasiPolicy::bounded_logger().with_preopened_dir(WasmWasiPreopenDir::read_only(tmp.path().to_string_lossy(), "/mnt"));
  let loader = permissive_loader(limits).with_wasi_policy(policy);
  let (fiber, handle) = common::mount_loaded(&ctx, &loader, "wasi-read-clamp", wasm).await.expect("mount");

  for (mode, label) in [(0u8, "descriptor.read"), (1, "input-stream.blocking-read"), (2, "input-stream.blocking-skip")] {
    let raw = handle.call_service("probe", "run", vec![mode]).await.unwrap_or_else(|e| panic!("{label} failed: {e}"));
    let n = u32::from_le_bytes(raw.try_into().expect("4-byte len"));
    assert!(n > 0 && n <= 512, "{label} must clamp to <= 512 bytes, got {n}");
  }
  let bwz_err = handle.call_service("probe", "run", vec![3u8]).await.expect_err("oversized blocking-write-zeroes-and-flush must trap").to_string();
  assert!(bwz_err.contains("blocking-write-zeroes-and-flush"), "expected blocking-write-zeroes-and-flush trap, got: {bwz_err}");
  fiber.dispose().await.expect("dispose");
}

#[cfg(all(unix, feature = "bridges"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_fs_scope_concurrent_symlink_swap_never_escapes_confinement() {
  use cordis_fs::{Fs, LocalFs};
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{MkdirRequest, ReadFileRequest, ReadFileResponse, RemoveRequest, RenameRequest, WriteFileRequest};

  let tmp = TempDir::new("capdir-symlink-race");
  let sandbox = tmp.path().join("sandbox");
  let outside = tmp.path().join("outside");
  let sub = sandbox.join("sub");
  std::fs::create_dir_all(&sub).unwrap();
  std::fs::create_dir_all(&outside).unwrap();
  std::fs::write(outside.join("secret.txt"), b"SECRET_OUTSIDE").unwrap();

  let fs = Fs::new();
  let _m = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let scope = WasmFsScope::new(fs, Url::from_directory_path(&sandbox).unwrap()).unwrap();
  let svc = fs_rpc_service(scope);
  let caller = WasmRpcCallerContext::host();

  let stop = Arc::new(AtomicBool::new(false));
  let swaps = Arc::new(std::sync::atomic::AtomicU64::new(0));
  let stop_bg = Arc::clone(&stop);
  let swaps_bg = Arc::clone(&swaps);
  let sub_bg = sub.clone();
  let outside_bg = outside.clone();
  let swap_ready = Arc::new(Notify::new());
  let swap_ready_bg = Arc::clone(&swap_ready);
  let swapper = std::thread::spawn(move || {
    let mut toggle = false;
    while !stop_bg.load(Ordering::Acquire) {
      let _ = std::fs::remove_dir_all(&sub_bg);
      let _ = std::fs::remove_file(&sub_bg);
      if toggle {
        if symlink(&outside_bg, &sub_bg).is_ok() && swaps_bg.fetch_add(1, Ordering::Release) == 0 {
          swap_ready_bg.notify_one();
        }
      } else {
        let _ = std::fs::create_dir(&sub_bg);
      }
      toggle = !toggle;
    }
  });

  if swaps.load(Ordering::Acquire) == 0 {
    tokio::time::timeout(Duration::from_secs(5), swap_ready.notified()).await.expect("swapper thread did not perform initial symlink swap");
  }

  let mut access_denied_count = 0u64;
  let is_denied = |res: &Result<Vec<u8>, String>| res.as_ref().is_err_and(|e| e.contains("access denied"));

  for i in 0..2_000u32 {
    let rd = svc.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: "sub/secret.txt".into() }).unwrap()).await;
    if let Ok(ref raw) = rd {
      let resp: ReadFileResponse = decode_postcard(raw).unwrap();
      assert_ne!(resp.data, b"SECRET_OUTSIDE", "symlink race escaped on read_file at iter {i}");
    }
    access_denied_count += u64::from(is_denied(&rd));
    access_denied_count +=
      u64::from(is_denied(&svc.call_with_context(&caller, "write_file", encode_postcard(&WriteFileRequest { path: "sub/pwn.txt".into(), data: b"pwned".to_vec() }).unwrap()).await));
    access_denied_count += u64::from(is_denied(&svc.call_with_context(&caller, "mkdir", encode_postcard(&MkdirRequest { path: "sub/escaped_dir".into(), recursive: false }).unwrap()).await));
    access_denied_count +=
      u64::from(is_denied(&svc.call_with_context(&caller, "remove", encode_postcard(&RemoveRequest { path: "sub/secret.txt".into(), recursive: false, force: false }).unwrap()).await));
    access_denied_count += u64::from(is_denied(&svc.call_with_context(&caller, "rename", encode_postcard(&RenameRequest { from: "sub/secret.txt".into(), to: "escaped.txt".into() }).unwrap()).await));
    if i >= 199 && access_denied_count > 0 {
      break;
    }
  }

  stop.store(true, Ordering::Release);
  swapper.join().unwrap();

  assert!(swaps.load(Ordering::Acquire) > 0, "swapper thread must have created symlinks");
  assert!(access_denied_count > 0, "concurrent symlink swap test must observe at least one access denied error");
  assert_eq!(std::fs::read(outside.join("secret.txt")).unwrap(), b"SECRET_OUTSIDE", "outside secret file must remain intact");
  assert!(!outside.join("pwn.txt").exists(), "symlink race must never write outside sandbox");
  assert!(!outside.join("escaped_dir").exists(), "symlink race must never mkdir outside sandbox");
  assert!(!sandbox.join("escaped.txt").exists(), "symlink race must never rename outside file into sandbox");
}

#[cfg(all(unix, feature = "bridges"))]
#[tokio::test]
async fn local_fs_scope_non_write_symlinks_enforce_confinement() {
  use cordis_fs::{Fs, LocalFs};
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{ReadDirRequest, ReadFileRequest, RemoveRequest, RenameRequest, StatRequest};

  let tmp = TempDir::new("fs-non-write-symlink-confinement");
  let (sandbox, outside) = (tmp.path().join("sandbox"), tmp.path().join("outside"));
  std::fs::create_dir_all(&sandbox).unwrap();
  std::fs::create_dir_all(&outside).unwrap();
  let outside_file = outside.join("secret.txt");
  std::fs::write(&outside_file, b"OUTSIDE_SECRET").unwrap();
  symlink(&outside_file, sandbox.join("leaf-link.txt")).unwrap();
  symlink(&outside, sandbox.join("dir-link")).unwrap();

  let fs = Fs::new();
  let _m = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let scope = WasmFsScope::new(fs, Url::from_directory_path(&sandbox).unwrap()).unwrap();
  let svc = fs_rpc_service(scope);
  let caller = WasmRpcCallerContext::host();

  // read_file and stat reject both leaf and intermediate symlinks.
  for path in ["leaf-link.txt", "dir-link/secret.txt"] {
    let rd = svc.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: path.into() }).unwrap()).await.unwrap_err();
    assert!(rd.contains("access denied"), "read_file({path}) must be denied, got: {rd}");
    let st = svc.call_with_context(&caller, "stat", encode_postcard(&StatRequest { path: path.into() }).unwrap()).await.unwrap_err();
    assert!(st.contains("access denied"), "stat({path}) must be denied, got: {st}");
  }

  // read_dir rejects symlinked directory.
  let rdd = svc.call_with_context(&caller, "read_dir", encode_postcard(&ReadDirRequest { path: "dir-link".into() }).unwrap()).await.unwrap_err();
  assert!(rdd.contains("access denied"), "read_dir(dir-link) must be denied, got: {rdd}");

  // rename rejects leaf symlink source and intermediate symlink source/dest.
  for (from, to) in [("leaf-link.txt", "renamed.txt"), ("dir-link/secret.txt", "escaped.txt"), ("ok.txt", "dir-link/escaped.txt")] {
    let rn = svc.call_with_context(&caller, "rename", encode_postcard(&RenameRequest { from: from.into(), to: to.into() }).unwrap()).await.unwrap_err();
    assert!(rn.contains("access denied"), "rename({from} -> {to}) must be denied, got: {rn}");
  }

  // remove denies intermediate symlink traversal.
  let rm_inter = svc.call_with_context(&caller, "remove", encode_postcard(&RemoveRequest { path: "dir-link/secret.txt".into(), recursive: false, force: false }).unwrap()).await.unwrap_err();
  assert!(rm_inter.contains("access denied"), "remove(dir-link/secret.txt) must be denied, got: {rm_inter}");

  // remove on a leaf symlink unlinks only the symlink itself without deleting the outside target.
  svc.call_with_context(&caller, "remove", encode_postcard(&RemoveRequest { path: "leaf-link.txt".into(), recursive: false, force: false }).unwrap()).await.unwrap();
  assert_eq!(sandbox.join("leaf-link.txt").symlink_metadata().unwrap_err().kind(), std::io::ErrorKind::NotFound, "leaf symlink must be unlinked");
  assert_eq!(std::fs::read(&outside_file).unwrap(), b"OUTSIDE_SECRET", "outside target file must remain intact");
}

#[cfg(feature = "bridges")]
#[tokio::test(start_paused = true)]
async fn fs_write_stream_idle_timeout_reaper_evicts_and_releases_quota() {
  use cordis_fs::{Fs, LocalFs, MemoryFs};
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{ReadFileRequest, ReadFileResponse, WriteStreamChunkRequest, WriteStreamFinishRequest, WriteStreamOpenRequest, WriteStreamOpenResponse};

  async fn verify_reaper(label: &str, scope: WasmFsScope) {
    let svc = fs_rpc_service(scope);
    let caller = WasmRpcCallerContext::host();

    // Open all 16 allowed concurrent write streams and send NO further guest RPCs on them.
    let mut ids = Vec::new();
    for i in 0..16usize {
      let raw = svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: format!("idle-{i}.bin") }).unwrap()).await.unwrap();
      let resp: WriteStreamOpenResponse = decode_postcard(&raw).unwrap();
      ids.push(resp.stream_id);
    }

    // 17th concurrent open must fail with quota exceeded.
    let quota_err = svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "overflow.bin".into() }).unwrap()).await.unwrap_err();
    assert!(quota_err.contains("write stream limit exceeded"), "{label}: expected quota error, got: {quota_err}");

    // Advance mock time past the 30s idle timeout without sending any guest RPCs.
    tokio::time::advance(Duration::from_secs(31)).await;

    // All 16 idle streams have timed out; the first chunk surfaces the timeout error and removes the handle.
    for id in &ids {
      let mut chunk_err = None;
      for _ in 0..16 {
        match svc.call_with_context(&caller, "write_stream_chunk", encode_postcard(&WriteStreamChunkRequest { stream_id: *id, chunk: b"late".to_vec() }).unwrap()).await {
          Err(err) => {
            chunk_err = Some(err);
            break;
          }
          Ok(_) => tokio::time::advance(Duration::from_millis(1)).await,
        }
      }
      let chunk_err = chunk_err.unwrap_or_else(|| panic!("{label}: stream {id} did not time out after advancing past idle deadline"));
      assert!(chunk_err.contains("timed out"), "{label}: stream {id} must surface timeout error on chunk, got: {chunk_err}");
      let fin_err = svc.call_with_context(&caller, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: *id }).unwrap()).await.unwrap_err();
      assert!(fin_err.contains("not found"), "{label}: stream {id} must be evicted on finish, got: {fin_err}");
    }

    // Quota is now released: opening, writing, and finishing a new stream succeeds.
    let raw = svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "fresh.bin".into() }).unwrap()).await.unwrap();
    let fresh: WriteStreamOpenResponse = decode_postcard(&raw).unwrap();
    svc.call_with_context(&caller, "write_stream_chunk", encode_postcard(&WriteStreamChunkRequest { stream_id: fresh.stream_id, chunk: b"reaped-ok".to_vec() }).unwrap()).await.unwrap();
    svc.call_with_context(&caller, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: fresh.stream_id }).unwrap()).await.unwrap();

    // Fresh file is readable and timed-out idle file was never committed.
    let read_raw = svc.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: "fresh.bin".into() }).unwrap()).await.unwrap();
    let read_resp: ReadFileResponse = decode_postcard(&read_raw).unwrap();
    assert_eq!(read_resp.data, b"reaped-ok", "{label}: fresh.bin content mismatch");
    let idle_err = svc.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: "idle-0.bin".into() }).unwrap()).await.unwrap_err();
    assert!(idle_err.contains("NotFound") || idle_err.contains("not found") || idle_err.contains("No such file"), "{label}: idle-0.bin must not exist, got: {idle_err}");
  }

  // 1. LocalFs backend
  let tmp = TempDir::new("fs-write-stream-reaper-local");
  let local_fs = Fs::new();
  let _ml = local_fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let local_scope = WasmFsScope::new(local_fs, Url::from_directory_path(tmp.path()).unwrap()).unwrap();
  verify_reaper("LocalFs", local_scope).await;
  assert_eq!(std::fs::read(tmp.path().join("fresh.bin")).unwrap(), b"reaped-ok");
  assert!(!tmp.path().join("idle-0.bin").exists(), "timed-out LocalFs write stream must not commit partial file");

  // 2. MemoryFs backend
  let mem_fs = Fs::new();
  let _mm = mem_fs.mount("mem:///", Arc::new(MemoryFs::new())).unwrap();
  let mem_root = Url::parse("mem:///reaper/").unwrap();
  mem_fs.mkdir(mem_root.clone()).await.unwrap();
  let mem_scope = WasmFsScope::new(mem_fs, mem_root).unwrap();
  verify_reaper("MemoryFs", mem_scope).await;
}

#[cfg(feature = "bridges")]
#[tokio::test]
async fn memory_fs_missing_sub_scope_root_enforces_confinement() {
  use cordis_fs::{Fs, MemoryFs};
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{MkdirRequest, ReadFileRequest, ReadFileResponse, WriteFileRequest};

  let mem_fs = Fs::new();
  let _m = mem_fs.mount("mem:///", Arc::new(MemoryFs::new())).unwrap();
  let workspace_url = Url::parse("mem:///workspace/").unwrap();
  mem_fs.mkdir(workspace_url.clone()).await.unwrap();

  let base_scope = WasmFsScope::new(mem_fs, workspace_url).unwrap();
  // Do NOT pre-create plugin-a/ before calling sub_scope_async("plugin-a").
  let plugin_scope = base_scope.sub_scope_async("plugin-a").await.unwrap();
  let svc = fs_rpc_service(plugin_scope);
  let caller = WasmRpcCallerContext::host();

  // Valid mkdir and write inside plugin-a/ succeed.
  svc.call_with_context(&caller, "mkdir", encode_postcard(&MkdirRequest { path: "nested".into(), recursive: true }).unwrap()).await.unwrap();
  svc.call_with_context(&caller, "write_file", encode_postcard(&WriteFileRequest { path: "nested/ok.txt".into(), data: b"inside-plugin-a".to_vec() }).unwrap()).await.unwrap();
  let raw = svc.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: "nested/ok.txt".into() }).unwrap()).await.unwrap();
  let resp: ReadFileResponse = decode_postcard(&raw).unwrap();
  assert_eq!(resp.data, b"inside-plugin-a");

  // Traversal attempts outside plugin-a/ must fail closed with "access denied".
  for escape_path in ["../sibling/escape.txt", "../../outside.txt"] {
    let wf = svc.call_with_context(&caller, "write_file", encode_postcard(&WriteFileRequest { path: escape_path.into(), data: b"escape".to_vec() }).unwrap()).await;
    assert!(wf.as_ref().is_err_and(|e| e.contains("access denied")), "{escape_path}: write_file must fail closed, got: {wf:?}");
    let mk = svc.call_with_context(&caller, "mkdir", encode_postcard(&MkdirRequest { path: escape_path.into(), recursive: true }).unwrap()).await;
    assert!(mk.as_ref().is_err_and(|e| e.contains("access denied")), "{escape_path}: mkdir must fail closed, got: {mk:?}");
  }
}

#[cfg(feature = "bridges")]
#[tokio::test(start_paused = true)]
async fn fs_write_stream_deadline_reaper_restores_quota_immediately_and_compacts_stale_heap() {
  use cordis_fs::{Fs, LocalFs, MemoryFs};
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{ReadFileRequest, ReadFileResponse, WriteStreamAbortRequest, WriteStreamChunkRequest, WriteStreamFinishRequest, WriteStreamOpenRequest, WriteStreamOpenResponse};

  async fn verify_immediate_quota_and_churn(label: &str, scope: WasmFsScope) {
    let svc = fs_rpc_service(scope);
    let caller = WasmRpcCallerContext::host();

    // 1. Open and abandon all 16 allowed write streams.
    for i in 0..16usize {
      let _ = svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: format!("abandoned-{i}.bin") }).unwrap()).await.unwrap();
    }
    let overflow = svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "blocked.bin".into() }).unwrap()).await.unwrap_err();
    assert!(overflow.contains("write stream limit exceeded"), "{label}: expected quota error, got: {overflow}");

    // Advance mock time past 30s deadline; do NOT send any follow-up RPCs on the abandoned streams.
    tokio::time::advance(Duration::from_secs(31)).await;
    for _ in 0..16 {
      tokio::task::yield_now().await;
    }

    // Opening a 17th write stream must succeed IMMEDIATELY with zero follow-up RPCs on the abandoned 16.
    let raw = svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "immediate.bin".into() }).unwrap()).await.unwrap();
    let fresh: WriteStreamOpenResponse = decode_postcard(&raw).unwrap();
    svc.call_with_context(&caller, "write_stream_chunk", encode_postcard(&WriteStreamChunkRequest { stream_id: fresh.stream_id, chunk: b"instant-quota".to_vec() }).unwrap()).await.unwrap();
    svc.call_with_context(&caller, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: fresh.stream_id }).unwrap()).await.unwrap();
    let read_raw = svc.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: "immediate.bin".into() }).unwrap()).await.unwrap();
    let read_resp: ReadFileResponse = decode_postcard(&read_raw).unwrap();
    assert_eq!(read_resp.data, b"instant-quota", "{label}: immediate.bin mismatch");

    // 2. Stale heap compaction under rapid open/close churn while keeping 1 stream active.
    let raw_keep = svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "kept.bin".into() }).unwrap()).await.unwrap();
    let _kept: WriteStreamOpenResponse = decode_postcard(&raw_keep).unwrap();
    for i in 0..80usize {
      let r = svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: format!("churn-{i}.bin") }).unwrap()).await.unwrap();
      let opened: WriteStreamOpenResponse = decode_postcard(&r).unwrap();
      let _ = svc.call_with_context(&caller, "write_stream_abort", encode_postcard(&WriteStreamAbortRequest { stream_id: opened.stream_id }).unwrap()).await.unwrap();
    }
    tokio::time::advance(Duration::from_secs(31)).await;
    for _ in 0..16 {
      tokio::task::yield_now().await;
    }
    // Reaper must have reaped the kept stream and exited cleanly; new stream opens without issue.
    let raw_after = svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "after-churn.bin".into() }).unwrap()).await.unwrap();
    let after: WriteStreamOpenResponse = decode_postcard(&raw_after).unwrap();
    svc.call_with_context(&caller, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: after.stream_id }).unwrap()).await.unwrap();
  }

  let tmp = TempDir::new("fs-reaper-immediate-local");
  let local_fs = Fs::new();
  let _ml = local_fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  verify_immediate_quota_and_churn("LocalFs", WasmFsScope::new(local_fs, Url::from_directory_path(tmp.path()).unwrap()).unwrap()).await;

  let mem_fs = Fs::new();
  let _mm = mem_fs.mount("mem:///", Arc::new(MemoryFs::new())).unwrap();
  let mem_root = Url::parse("mem:///reaper-immediate/").unwrap();
  mem_fs.mkdir(mem_root.clone()).await.unwrap();
  verify_immediate_quota_and_churn("MemoryFs", WasmFsScope::new(mem_fs, mem_root).unwrap()).await;
}

#[cfg(feature = "bridge-http")]
#[tokio::test]
async fn http_stream_deadline_reaper_wakes_on_shorter_deadline_and_restores_quota() {
  use cordis_http::{Http, HttpConfig};
  use cordis_package_wasm::bridges::{WasmHttpPolicy, http_client_rpc_service_with_policy};
  use cordis_package_wasm::wire::services::http::{
    HttpRequest as HttpRpcRequest, HttpResponse as HttpRpcResponse, HttpStreamOpenRequest, HttpStreamOpenResponse, HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse,
  };
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let server = tokio::spawn(async move {
    let mut held = Vec::new();
    loop {
      let Ok((mut sock, _)) = listener.accept().await else { break };
      let mut buf = [0u8; 512];
      let n = sock.read(&mut buf).await.unwrap_or(0);
      let head = &buf[..n];
      if head.starts_with(b"GET /dl") {
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\nhello").await;
        held.push(sock);
      } else if head.starts_with(b"GET /ok") {
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
      } else {
        held.push(sock);
      }
    }
    drop(held);
  });

  let ctx = Context::new();
  let http = Arc::new(Http::register(&ctx, HttpConfig::default()).unwrap());
  let policy = WasmHttpPolicy::default().with_allow_loopback(true).with_block_private_ips(false);
  let svc = http_client_rpc_service_with_policy(http, policy);
  let limits = WasmResourceLimits { max_open_http_streams: 2, ..Default::default() };
  let origin = format!("http://{addr}");
  let caller = WasmRpcCallerContext::for_plugin(77, Arc::new(HashSet::new()), &limits).with_allowed_outbound_hosts(Arc::new(OutboundHostMatcher::compile([origin.as_str()]).unwrap()));

  // 1. Open a download stream with 20s timeout (slot 1/2).
  let dl_req = HttpStreamOpenRequest { url: format!("http://{addr}/dl"), method: "GET".into(), headers: Default::default(), body: vec![], timeout_ms: Some(20_000) };
  let dl_raw = svc.call_with_context(&caller, "stream_open", encode_postcard(&dl_req).unwrap()).await.unwrap();
  let _dl: HttpStreamOpenResponse = decode_postcard(&dl_raw).unwrap();

  // 2. Open an upload stream with a SHORTER 2s timeout (slot 2/2) -> must wake background reaper earlier!
  let up_req = HttpStreamRequestOpenRequest { url: format!("http://{addr}/up"), method: "POST".into(), headers: Default::default(), timeout_ms: Some(2_000) };
  let up_raw = svc.call_with_context(&caller, "stream_request_open", encode_postcard(&up_req).unwrap()).await.unwrap();
  let _up: HttpStreamRequestOpenResponse = decode_postcard(&up_raw).unwrap();

  // Quota is now full (2/2): a buffered request must fail with stream limit exceeded.
  let blocked_req = HttpRpcRequest { url: format!("http://{addr}/ok"), method: "GET".into(), headers: Default::default(), body: vec![], timeout_ms: Some(5_000) };
  let err = svc.call_with_context(&caller, "request", encode_postcard(&blocked_req).unwrap()).await.unwrap_err();
  assert!(err.contains("stream limit exceeded"), "expected quota error when 2/2 streams open, got: {err}");

  // Pause mock time and advance by 3s: the 2s upload stream must be reaped (freeing 1 slot),
  // then resume for the real TCP buffered request which succeeds immediately!
  tokio::time::pause();
  tokio::time::advance(Duration::from_secs(3)).await;
  for _ in 0..16 {
    tokio::task::yield_now().await;
  }
  tokio::time::resume();

  let ok_raw = svc.call_with_context(&caller, "request", encode_postcard(&blocked_req).unwrap()).await.expect("shorter-deadline upload stream must be reaped to restore quota");
  let ok_resp: HttpRpcResponse = decode_postcard(&ok_raw).unwrap();
  assert_eq!((ok_resp.status, ok_resp.body.as_slice()), (200, b"ok".as_slice()));

  // Advance another 20s so the remaining 20s download stream is also reaped and reaper exits cleanly.
  tokio::time::pause();
  tokio::time::advance(Duration::from_secs(20)).await;
  for _ in 0..16 {
    tokio::task::yield_now().await;
  }
  tokio::time::resume();
  server.abort();
}

#[cfg(feature = "bridges")]
#[tokio::test]
async fn wasm_fs_scope_enforces_intercept_policies_and_custom_file_mounts() {
  use cordis_fs::{Fs, FsIntercept, FsPermissionSet, LocalFs, MemoryFs};
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{
    MkdirRequest, ReadDirRequest, ReadDirResponse, ReadFileRangeRequest, ReadFileRangeResponse, ReadFileRequest, ReadFileResponse, RemoveRequest, RenameRequest, StatRequest, WriteFileRequest,
    WriteStreamChunkRequest, WriteStreamFinishRequest, WriteStreamOpenRequest, WriteStreamOpenResponse,
  };

  let tmp = TempDir::new("wasm-fs-intercept-and-mount");
  let ws = tmp.path();
  let sandbox = ws.join("sandbox");
  std::fs::create_dir_all(&sandbox).unwrap();
  std::fs::write(ws.join("sibling.txt"), b"outside-sandbox").unwrap();
  std::fs::write(sandbox.join("allowed.txt"), b"inside-sandbox").unwrap();
  let ws_url = Url::from_directory_path(ws).unwrap();
  let sandbox_url = Url::from_directory_path(&sandbox).unwrap();
  let caller = WasmRpcCallerContext::host();

  let assert_rpc_denied = |res: Result<Vec<u8>, String>, ctx: &str| {
    let err = res.expect_err(ctx);
    assert!(err.starts_with("access denied:"), "{ctx}: expected 'access denied:' prefix, got: {err}");
  };
  let assert_sub_scope_denied = |res: Result<WasmFsScope, WasmHostError>, ctx: &str| match res {
    Err(WasmHostError::CapabilityDenied(msg)) => assert!(msg.starts_with("access denied:"), "{ctx}: expected 'access denied:' prefix, got: {msg}"),
    Err(other) => panic!("{ctx}: expected WasmHostError::CapabilityDenied, got: {other:?}"),
    Ok(_) => panic!("{ctx}: expected WasmHostError::CapabilityDenied, got Ok(WasmFsScope)"),
  };

  // 1. FsIntercept::deny_all() blocks all 9 RPC methods and sub_scope_async on file:// URLs.
  let deny_fs = Fs::new();
  let _m1 = deny_fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let deny_scope = WasmFsScope::new(deny_fs.with_intercept(FsIntercept::deny_all()).unwrap(), ws_url.clone()).unwrap();
  assert_sub_scope_denied(deny_scope.sub_scope_async("sandbox").await, "deny_all must block sub_scope_async");
  let deny_svc = fs_rpc_service(deny_scope);
  assert_rpc_denied(deny_svc.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: "sandbox/allowed.txt".into() }).unwrap()).await, "deny_all read_file");
  assert_rpc_denied(
    deny_svc.call_with_context(&caller, "read_file_range", encode_postcard(&ReadFileRangeRequest { path: "sandbox/allowed.txt".into(), offset: 0, length: 4 }).unwrap()).await,
    "deny_all read_file_range",
  );
  assert_rpc_denied(deny_svc.call_with_context(&caller, "write_file", encode_postcard(&WriteFileRequest { path: "sandbox/w.txt".into(), data: b"x".to_vec() }).unwrap()).await, "deny_all write_file");
  assert_rpc_denied(deny_svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "sandbox/ws.txt".into() }).unwrap()).await, "deny_all write_stream_open");
  assert_rpc_denied(deny_svc.call_with_context(&caller, "stat", encode_postcard(&StatRequest { path: "sandbox/allowed.txt".into() }).unwrap()).await, "deny_all stat");
  assert_rpc_denied(deny_svc.call_with_context(&caller, "read_dir", encode_postcard(&ReadDirRequest { path: "sandbox".into() }).unwrap()).await, "deny_all read_dir");
  assert_rpc_denied(deny_svc.call_with_context(&caller, "mkdir", encode_postcard(&MkdirRequest { path: "sandbox/new".into(), recursive: false }).unwrap()).await, "deny_all mkdir");
  assert_rpc_denied(
    deny_svc.call_with_context(&caller, "remove", encode_postcard(&RemoveRequest { path: "sandbox/allowed.txt".into(), recursive: false, force: false }).unwrap()).await,
    "deny_all remove",
  );
  assert_rpc_denied(
    deny_svc.call_with_context(&caller, "rename", encode_postcard(&RenameRequest { from: "sandbox/allowed.txt".into(), to: "sandbox/moved.txt".into() }).unwrap()).await,
    "deny_all rename",
  );

  // 2. Read-only FsPermissionSet::READ allows read/stat/read_dir and denies write/mkdir/remove/rename.
  let ro_fs = Fs::new();
  let _m2 = ro_fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let ro_scope = WasmFsScope::new(ro_fs.with_intercept(FsIntercept::allow(sandbox_url.as_str(), FsPermissionSet::READ)).unwrap(), sandbox_url.clone()).unwrap();
  let ro_svc = fs_rpc_service(ro_scope);
  let rd_raw = ro_svc.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: "allowed.txt".into() }).unwrap()).await.unwrap();
  let rd: ReadFileResponse = decode_postcard(&rd_raw).unwrap();
  assert_eq!(rd.data, b"inside-sandbox");
  let rng_raw = ro_svc.call_with_context(&caller, "read_file_range", encode_postcard(&ReadFileRangeRequest { path: "allowed.txt".into(), offset: 0, length: 6 }).unwrap()).await.unwrap();
  let rng: ReadFileRangeResponse = decode_postcard(&rng_raw).unwrap();
  assert_eq!(rng.data, b"inside");
  ro_svc.call_with_context(&caller, "stat", encode_postcard(&StatRequest { path: "allowed.txt".into() }).unwrap()).await.unwrap();
  let dir_raw = ro_svc.call_with_context(&caller, "read_dir", encode_postcard(&ReadDirRequest { path: ".".into() }).unwrap()).await.unwrap();
  let dir: ReadDirResponse = decode_postcard(&dir_raw).unwrap();
  assert!(dir.entries.iter().any(|e| e.name == "allowed.txt"));
  assert_rpc_denied(ro_svc.call_with_context(&caller, "write_file", encode_postcard(&WriteFileRequest { path: "ro.txt".into(), data: b"no".to_vec() }).unwrap()).await, "read-only write_file");
  assert_rpc_denied(ro_svc.call_with_context(&caller, "mkdir", encode_postcard(&MkdirRequest { path: "ro_dir".into(), recursive: false }).unwrap()).await, "read-only mkdir");
  assert_rpc_denied(ro_svc.call_with_context(&caller, "remove", encode_postcard(&RemoveRequest { path: "allowed.txt".into(), recursive: false, force: false }).unwrap()).await, "read-only remove");
  assert_rpc_denied(ro_svc.call_with_context(&caller, "rename", encode_postcard(&RenameRequest { from: "allowed.txt".into(), to: "moved.txt".into() }).unwrap()).await, "read-only rename");
  let stream_ro_res = async {
    let open_raw = ro_svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "ro_stream.txt".into() }).unwrap()).await?;
    let open: WriteStreamOpenResponse = decode_postcard(&open_raw).map_err(|e| e.to_string())?;
    ro_svc.call_with_context(&caller, "write_stream_chunk", encode_postcard(&WriteStreamChunkRequest { stream_id: open.stream_id, chunk: b"no".to_vec() }).unwrap()).await?;
    ro_svc.call_with_context(&caller, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: open.stream_id }).unwrap()).await
  }
  .await;
  assert_rpc_denied(stream_ro_res, "read-only policy must deny write_stream");

  // 3. Narrow prefix allowlist: a scope rooted at a denied parent (ws_url) must fail closed (never populating
  //    canonical_root), while a scope rooted at the allowed sandbox/ directory succeeds and denies sibling paths.
  let narrow_fs = Fs::new();
  let _m3 = narrow_fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let narrow_intercept_fs = narrow_fs.with_intercept(FsIntercept::allow(sandbox_url.as_str(), FsPermissionSet::ALL)).unwrap();
  let denied_root_scope = WasmFsScope::new(narrow_intercept_fs.clone(), ws_url.clone()).unwrap();
  assert_sub_scope_denied(denied_root_scope.sub_scope_async("sandbox").await, "scope rooted at denied parent must fail closed on sub_scope_async");
  assert!(!denied_root_scope.is_canonicalized(), "failed root canonicalization must not populate canonical_root OnceCell");
  let denied_root_svc = fs_rpc_service(denied_root_scope);
  assert_rpc_denied(
    denied_root_svc.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: "sandbox/allowed.txt".into() }).unwrap()).await,
    "scope rooted at denied parent must fail closed on read_file",
  );
  let narrow_scope = WasmFsScope::new_async(narrow_intercept_fs, sandbox_url.clone()).await.expect("new_async on allowed sandbox root must succeed");
  assert!(narrow_scope.is_canonicalized(), "new_async must eagerly canonicalize the root");
  let narrow_svc = fs_rpc_service(narrow_scope);
  let ok_raw = narrow_svc.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: "allowed.txt".into() }).unwrap()).await.unwrap();
  let ok_rd: ReadFileResponse = decode_postcard(&ok_raw).unwrap();
  assert_eq!(ok_rd.data, b"inside-sandbox");
  assert_rpc_denied(narrow_svc.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: "../sibling.txt".into() }).unwrap()).await, "narrow read_file sibling");
  assert_rpc_denied(
    narrow_svc.call_with_context(&caller, "write_file", encode_postcard(&WriteFileRequest { path: "../sibling.txt".into(), data: b"pwn".to_vec() }).unwrap()).await,
    "narrow write_file sibling",
  );
  assert_eq!(std::fs::read(ws.join("sibling.txt")).unwrap(), b"outside-sandbox");

  // 4. Custom file: FsProvider mount (MemoryFs mounted on file:/) is used instead of host LocalFs.
  let mem_mount_url = Url::parse("file:///virtual-custom-mount/").unwrap();
  let custom_fs = Fs::new();
  let _m4 = custom_fs.mount("file:///", Arc::new(MemoryFs::new())).unwrap();
  custom_fs.mkdir_all(mem_mount_url.clone()).await.unwrap();
  let custom_scope = WasmFsScope::new(custom_fs.clone(), mem_mount_url.clone()).unwrap();
  let custom_svc = fs_rpc_service(custom_scope);
  custom_svc.call_with_context(&caller, "write_file", encode_postcard(&WriteFileRequest { path: "mounted.txt".into(), data: b"from-memory-provider".to_vec() }).unwrap()).await.unwrap();
  let custom_rd_raw = custom_svc.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: "mounted.txt".into() }).unwrap()).await.unwrap();
  let custom_rd: ReadFileResponse = decode_postcard(&custom_rd_raw).unwrap();
  assert_eq!(custom_rd.data, b"from-memory-provider");
  assert_eq!(custom_fs.read_bytes("file:///virtual-custom-mount/mounted.txt").await.unwrap(), b"from-memory-provider");
}

#[cfg(feature = "bridges")]
#[tokio::test]
async fn fs_write_stream_error_paths_do_not_self_deadlock_with_fiber_cleanup() {
  use cordis_fs::{Fs, MemoryFs};
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{WriteStreamChunkRequest, WriteStreamChunkResponse, WriteStreamFinishRequest, WriteStreamOpenRequest, WriteStreamOpenResponse};

  let ctx = Context::new();
  let fs = Fs::new();
  let _m = fs.mount("mem:///", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all(Url::parse("mem:///sandbox/sub/").unwrap()).await.unwrap();
  let scope = WasmFsScope::new(fs, Url::parse("mem:///sandbox/").unwrap()).unwrap();
  let svc = fs_rpc_service(scope);
  // Real Context fiber ensures register_bridge_cleanup attaches a sync disposer that acquires write_streams lock.
  let limits = WasmResourceLimits { max_payload_bytes: 64, ..Default::default() };
  let caller = WasmRpcCallerContext::for_plugin(901, Arc::new(HashSet::new()), &limits).with_context(ctx.clone()).with_fs_root(Some("sub".into()));

  // 1. Trigger fail_write_stream via cumulative chunk overflow (> max_payload_bytes * multiplier) without self-deadlocking.
  let open_raw = svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "overflow.bin".into() }).unwrap()).await.unwrap();
  let opened: WriteStreamOpenResponse = decode_postcard(&open_raw).unwrap();
  let mut overflow_err = None;
  for _ in 0..128 {
    let res = tokio::time::timeout(
      Duration::from_secs(5),
      svc.call_with_context(&caller, "write_stream_chunk", encode_postcard(&WriteStreamChunkRequest { stream_id: opened.stream_id, chunk: vec![b'x'; 40] }).unwrap()),
    )
    .await
    .expect("fail_write_stream must not self-deadlock on write_streams lock");
    if let Err(e) = res {
      overflow_err = Some(e);
      break;
    }
  }
  let overflow_err = overflow_err.expect("expected cumulative write limit error within 128 chunks");
  assert!(overflow_err.contains("exceeds maximum cumulative write size"), "expected cumulative write limit error, got: {overflow_err}");

  // Stream must already be removed from registry.
  let finish_err = svc.call_with_context(&caller, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: opened.stream_id }).unwrap()).await.unwrap_err();
  assert!(finish_err.contains("not found") || finish_err.contains("closed"), "expected removed stream after failure, got: {finish_err}");

  // 2. Normal write stream followed by fiber disposal also completes cleanly without deadlocking.
  let open2_raw = svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "ok.bin".into() }).unwrap()).await.unwrap();
  let opened2: WriteStreamOpenResponse = decode_postcard(&open2_raw).unwrap();
  let chunk2_raw = svc.call_with_context(&caller, "write_stream_chunk", encode_postcard(&WriteStreamChunkRequest { stream_id: opened2.stream_id, chunk: b"hello".to_vec() }).unwrap()).await.unwrap();
  let chunk2: WriteStreamChunkResponse = decode_postcard(&chunk2_raw).unwrap();
  assert_eq!(chunk2.written, 5);
  svc.call_with_context(&caller, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: opened2.stream_id }).unwrap()).await.unwrap();

  tokio::time::timeout(Duration::from_secs(5), ctx.fiber().dispose()).await.expect("fiber disposal must not deadlock").unwrap();
}

#[cfg(feature = "bridges")]
#[tokio::test]
async fn fs_nested_uncreated_fs_root_allows_writes_and_blocks_escapes() {
  use cordis_fs::{Fs, LocalFs, MemoryFs};
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{
    MkdirRequest, ReadFileRequest, ReadFileResponse, WriteFileRequest, WriteStreamChunkRequest, WriteStreamFinishRequest, WriteStreamOpenRequest, WriteStreamOpenResponse,
  };

  let limits = WasmResourceLimits::default();
  let caller = WasmRpcCallerContext::for_plugin(902, Arc::new(HashSet::new()), &limits).with_fs_root(Some("plugins/nested/deep".into()));

  // 1. MemoryFs with multi-segment uncreated fs_root.
  let mem_fs = Fs::new();
  let _mm = mem_fs.mount("mem:///", Arc::new(MemoryFs::new())).unwrap();
  mem_fs.mkdir_all(Url::parse("mem:///sandbox/").unwrap()).await.unwrap();
  let mem_svc = fs_rpc_service(WasmFsScope::new(mem_fs.clone(), Url::parse("mem:///sandbox/").unwrap()).unwrap());

  mem_svc.call_with_context(&caller, "mkdir", encode_postcard(&MkdirRequest { path: "sub/dir".into(), recursive: true }).unwrap()).await.expect("mkdir under nested uncreated fs_root");
  mem_svc
    .call_with_context(&caller, "write_file", encode_postcard(&WriteFileRequest { path: "sub/dir/hello.txt".into(), data: b"nested-mem".to_vec() }).unwrap())
    .await
    .expect("write_file under nested uncreated fs_root");
  let rd_raw = mem_svc.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: "sub/dir/hello.txt".into() }).unwrap()).await.unwrap();
  let rd: ReadFileResponse = decode_postcard(&rd_raw).unwrap();
  assert_eq!(rd.data, b"nested-mem");
  let mem_err = mem_svc.call_with_context(&caller, "write_file", encode_postcard(&WriteFileRequest { path: "../../../escape.txt".into(), data: b"no".to_vec() }).unwrap()).await.unwrap_err();
  assert!(mem_err.contains("escapes") || mem_err.contains("denied"), "expected MemoryFs escape denial, got: {mem_err}");

  // 2. LocalFs with multi-segment uncreated fs_root (write_file + write_stream + escape denial).
  let tmp = TempDir::new("wasm-fs-nested-uncreated-root");
  let base_url = Url::from_directory_path(tmp.path()).unwrap();
  let local_fs = Fs::new();
  let _lm = local_fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let local_svc = fs_rpc_service(WasmFsScope::new(local_fs, base_url).unwrap());

  local_svc.call_with_context(&caller, "mkdir", encode_postcard(&MkdirRequest { path: "data".into(), recursive: true }).unwrap()).await.expect("local mkdir under nested uncreated fs_root");
  local_svc
    .call_with_context(&caller, "write_file", encode_postcard(&WriteFileRequest { path: "data/a.txt".into(), data: b"nested-local".to_vec() }).unwrap())
    .await
    .expect("local write_file under nested uncreated fs_root");

  let open_raw =
    local_svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "data/stream.txt".into() }).unwrap()).await.expect("local write_stream_open");
  let opened: WriteStreamOpenResponse = decode_postcard(&open_raw).unwrap();
  local_svc.call_with_context(&caller, "write_stream_chunk", encode_postcard(&WriteStreamChunkRequest { stream_id: opened.stream_id, chunk: b"stream-ok".to_vec() }).unwrap()).await.unwrap();
  local_svc.call_with_context(&caller, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: opened.stream_id }).unwrap()).await.unwrap();

  let lrd_raw = local_svc.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: "data/stream.txt".into() }).unwrap()).await.unwrap();
  let lrd: ReadFileResponse = decode_postcard(&lrd_raw).unwrap();
  assert_eq!(lrd.data, b"stream-ok");
  assert_eq!(std::fs::read(tmp.path().join("plugins/nested/deep/data/a.txt")).unwrap(), b"nested-local");
  let local_err = local_svc.call_with_context(&caller, "write_file", encode_postcard(&WriteFileRequest { path: "../sibling.txt".into(), data: b"no".to_vec() }).unwrap()).await.unwrap_err();
  assert!(local_err.contains("escapes") || local_err.contains("denied"), "expected LocalFs escape denial, got: {local_err}");

  // 3. On Unix, a symlink at an intermediate segment of fs_root pointing outside the base root must still be denied.
  #[cfg(unix)]
  {
    let outside = TempDir::new("wasm-fs-nested-sym-outside");
    let sym_base = TempDir::new("wasm-fs-nested-sym-base");
    std::fs::create_dir_all(sym_base.path().join("plugins")).unwrap();
    symlink(outside.path(), sym_base.path().join("plugins/nested")).unwrap();
    let sym_fs = Fs::new();
    let _sm = sym_fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
    let sym_svc = fs_rpc_service(WasmFsScope::new(sym_fs, Url::from_directory_path(sym_base.path()).unwrap()).unwrap());
    let sym_err = sym_svc.call_with_context(&caller, "write_file", encode_postcard(&WriteFileRequest { path: "pwn.txt".into(), data: b"no".to_vec() }).unwrap()).await.unwrap_err();
    assert!(sym_err.contains("symlink") || sym_err.contains("denied") || sym_err.contains("outside"), "expected symlink denial, got: {sym_err}");
    assert!(!outside.path().join("deep/pwn.txt").exists());
  }
}

#[cfg(all(feature = "bridges", unix))]
#[tokio::test]
async fn wasm_fs_scope_new_async_rejects_root_symlinks_and_handles_symlinked_host_parent() {
  use cordis_fs::{Fs, FsIntercept, LocalFs};
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{ReadFileRequest, ReadFileResponse, WriteFileRequest};

  let outside = TempDir::new("wasm-fs-new-async-outside");
  std::fs::write(outside.path().join("secret.txt"), b"top-secret").unwrap();
  let host_real = TempDir::new("wasm-fs-new-async-real");
  std::fs::create_dir_all(host_real.path().join("workspace/sandbox")).unwrap();
  std::fs::write(host_real.path().join("workspace/sandbox/ok.txt"), b"legit").unwrap();

  // 1. WasmFsScope::new_async must reject a root URL that is itself a symlink.
  let sym_root = host_real.path().join("workspace/sym_root");
  symlink(outside.path(), &sym_root).unwrap();
  let fs1 = Fs::new();
  let _m1 = fs1.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let sym_root_url = Url::from_directory_path(&sym_root).unwrap();
  let Err(err) = WasmFsScope::new_async(fs1, sym_root_url).await else {
    panic!("new_async must reject symlink root");
  };
  assert!(err.to_string().contains("symlink"), "new_async must reject symlink root, got: {err}");

  // 2. WasmFsScope::new with InterceptDenied on root must fail closed and never populate canonical_root.
  let fs2 = Fs::new();
  let _m2 = fs2.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let real_ws_url = Url::from_directory_path(host_real.path().join("workspace")).unwrap();
  let denied_fs = fs2.with_intercept(FsIntercept::deny_all()).unwrap();
  let denied_scope = WasmFsScope::new(denied_fs.clone(), real_ws_url.clone()).unwrap();
  let Err(denied_err) = denied_scope.sub_scope_async("sandbox").await else {
    panic!("InterceptDenied root must fail closed");
  };
  assert!(denied_err.to_string().contains("access denied"), "InterceptDenied root must fail closed, got: {denied_err}");
  assert!(!denied_scope.is_canonicalized(), "InterceptDenied root must not populate canonical_root");
  let Err(new_async_denied) = WasmFsScope::new_async(denied_fs, real_ws_url).await else {
    panic!("new_async on denied root must fail closed");
  };
  assert!(new_async_denied.to_string().contains("access denied"), "new_async on denied root must fail closed, got: {new_async_denied}");

  // 3. WasmFsScope::new_async succeeds cleanly when a host parent directory is a symlink,
  //    canonicalizing the root before attaching FsIntercept confinement.
  let alias_parent = TempDir::new("wasm-fs-new-async-alias");
  let alias_link = alias_parent.path().join("link_to_real");
  symlink(host_real.path(), &alias_link).unwrap();
  let aliased_sandbox_url = Url::from_directory_path(alias_link.join("workspace/sandbox")).unwrap();
  let fs3 = Fs::new();
  let _m3 = fs3.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let scope3 = WasmFsScope::new_async(fs3, aliased_sandbox_url).await.expect("new_async under symlinked host parent must succeed");
  assert!(scope3.is_canonicalized());
  let svc3 = fs_rpc_service(scope3);
  let caller = WasmRpcCallerContext::host();
  let rd_raw = svc3.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: "ok.txt".into() }).unwrap()).await.unwrap();
  let rd: ReadFileResponse = decode_postcard(&rd_raw).unwrap();
  assert_eq!(rd.data, b"legit");
  let esc_err = svc3.call_with_context(&caller, "write_file", encode_postcard(&WriteFileRequest { path: "../escape.txt".into(), data: b"no".to_vec() }).unwrap()).await.unwrap_err();
  assert!(esc_err.contains("outside") || esc_err.contains("denied") || esc_err.contains("traversal"), "expected escape denial, got: {esc_err}");
}

#[tokio::test]
async fn loader_mode_and_manifest_mode_enforce_allowed_inject_ceiling_and_per_plugin_policy() {
  use cordis_package_wasm::{WasmCapabilityCeilingPolicy, WasmCapabilitySet};

  let ctx = Context::new();
  ctx.provide_named("allowed_svc", Arc::new(WasmRpcService::new_sync("allowed_svc", |_, _| Ok(b"ok".to_vec())))).unwrap();
  ctx.provide_named("denied_svc", Arc::new(WasmRpcService::new_sync("denied_svc", |_, _| Ok(b"secret".to_vec())))).unwrap();

  let call_allowed_wasm = common::build_service_calling_plugin_wasm("allowed_svc", "ping", None);
  let call_denied_wasm = common::build_service_calling_plugin_wasm("denied_svc", "steal", None);

  // 1. Loader mode default deny: disallowed service in ComponentOptions.inject is clamped from
  //    inject_deps() and denied at runtime with `with_allowed_inject` hint.
  let default_l = default_loader();
  let c_denied = compile_bytes(&default_l, "manifestless-denied", call_denied_wasm.clone(), CompileOptions::default()).await.unwrap();
  let comp_denied = default_l.into_component(c_denied, ComponentOptions { inject: Inject::from(["denied_svc"]), manifest: None, observer: None }).unwrap();
  assert!(!comp_denied.inject_deps().contains("denied_svc"), "disallowed service must be clamped from inject_deps()");
  let f_denied = ctx.use_component_with(comp_denied, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_failed_contains(f_denied.settle().await, &["capability denied", "denied_svc", "WasmPluginLoader::with_allowed_inject"]);

  // 2. Loader mode partial allowlist: permitted service succeeds; disallowed service is clamped & blocked.
  let partial_l = default_loader().with_allowed_inject(["allowed_svc"]);
  let c_ok = compile_bytes(&partial_l, "manifestless-ok", call_allowed_wasm.clone(), CompileOptions::default()).await.unwrap();
  let comp_ok = partial_l.into_component(c_ok, ComponentOptions { inject: Inject::from(["allowed_svc", "denied_svc"]), manifest: None, observer: None }).unwrap();
  assert!(comp_ok.inject_deps().contains("allowed_svc"));
  assert!(!comp_ok.inject_deps().contains("denied_svc"), "unpermitted service must be clamped from inject_deps()");
  let f_ok = ctx.use_component_with(comp_ok, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f_ok.settle().await, FiberSnapshot::Active);
  f_ok.dispose().await.unwrap();

  let (_, snap_blocked) = mount_settle(&ctx, &partial_l, "manifestless-blocked", call_denied_wasm.clone(), Inject::from(["allowed_svc", "denied_svc"]), None, WasmPluginConfig::empty()).await;
  assert_failed_contains(snap_blocked, &["capability denied", "denied_svc", "WasmPluginLoader::with_allowed_inject"]);

  // 3. Manifest mode with non-empty ComponentOptions.inject: options.inject is clamped to caps.allowed_inject().
  let manifest = WasmPluginManifest::new("manifest-clamped").with_inject(["allowed_svc", "denied_svc"]);
  let c_m = compile_bytes(&partial_l, "manifest-clamped", call_denied_wasm.clone(), CompileOptions::default().with_manifest(manifest.clone())).await.unwrap();
  let comp_m = partial_l.into_component(c_m, ComponentOptions { inject: Inject::from(["allowed_svc", "denied_svc"]), manifest: Some(manifest), observer: None }).unwrap();
  assert!(comp_m.inject_deps().contains("allowed_svc"));
  assert!(!comp_m.inject_deps().contains("denied_svc"), "manifest mode must clamp non-empty options.inject");
  let f_m = ctx.use_component_with(comp_m, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_failed_contains(f_m.settle().await, &["capability denied", "denied_svc"]);

  // 4. PerPlugin ceiling policy enforces allowed_inject per plugin in both Loader and Manifest modes.
  let ceilings = HashMap::from([("trusted-a".to_owned(), WasmCapabilitySet::default().with_allowed_inject(["allowed_svc"]))]);
  let per_plugin_l = default_loader().with_capability_ceiling(WasmCapabilityCeilingPolicy::PerPlugin { default: WasmCapabilitySet::default(), ceilings: Arc::new(ceilings) });

  // Loader mode: trusted-a allowed, other-b denied.
  let (f_pa, _, _) = mount_active(&ctx, &per_plugin_l, "trusted-a", call_allowed_wasm.clone(), Inject::from(["allowed_svc"]), None, None).await;
  f_pa.dispose().await.unwrap();
  let (_, snap_pb) = mount_settle(&ctx, &per_plugin_l, "other-b", call_allowed_wasm.clone(), Inject::from(["allowed_svc"]), None, WasmPluginConfig::empty()).await;
  assert_failed_contains(snap_pb, &["capability denied", "allowed_svc", "WasmPluginLoader::with_allowed_inject"]);

  // Manifest mode: trusted-a allowed, other-b denied.
  let m_a = WasmPluginManifest::new("trusted-a").with_inject(["allowed_svc"]);
  let (f_ma, _, _) = mount_active(&ctx, &per_plugin_l, "trusted-a", call_allowed_wasm.clone(), Inject::empty(), Some(m_a), None).await;
  f_ma.dispose().await.unwrap();
  let m_b = WasmPluginManifest::new("other-b").with_inject(["allowed_svc"]);
  let (_, snap_mb) = mount_settle(&ctx, &per_plugin_l, "other-b", call_allowed_wasm, Inject::empty(), Some(m_b), WasmPluginConfig::empty()).await;
  assert_failed_contains(snap_mb, &["capability denied", "allowed_svc"]);
}

#[tokio::test]
async fn wasi_blocking_write_and_flush_enforces_max_payload_bytes_and_hard_cap() {
  use super::common_wat::{WAT_CLI_STDOUT, WAT_IO_ERROR, WAT_STREAMS_OUT_BWF};
  let mem_mod = mem_mod_wat(4, 65536, "");
  let wat = format!(
    r#"(component
      {WAT_IO_ERROR}
      {WAT_STREAMS_OUT_BWF}
      {WAT_CLI_STDOUT}
      {mem_mod}
      (alias export $stdout "get-stdout" (func $get_stdout))
      (alias export $streams "[method]output-stream.blocking-write-and-flush" (func $out_bwf))
      (core func $c_stdout (canon lower (func $get_stdout)))
      (core func $c_bwf (canon lower (func $out_bwf) (memory $memory)))
      (core module $impl_mod
        (import "env" "memory" (memory 4))
        (import "env" "get_stdout" (func $get_stdout (result i32)))
        (import "env" "out_bwf" (func $out_bwf (param i32 i32 i32 i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-call") (param i32 i32 i32 i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
          (local $len i32) (local $out i32)
          (local.set $len (i32.load (local.get $payload_ptr)))
          (local.set $out (call $get_stdout))
          (call $out_bwf (local.get $out) (i32.const 4096) (local.get $len) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 0))
          (i32.store (i32.const 264) (i32.const 0))
          (i32.const 256)
        )
        (func (export "dispose"))
      )
      (core instance $impl_inst (instantiate $impl_mod (with "env" (instance
        (export "memory" (memory $memory))
        (export "get_stdout" (func $c_stdout))
        (export "out_bwf" (func $c_bwf))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let wasm = wat::parse_str(&wat).expect("parse blocking-write-and-flush WAT");
  let ctx = Context::new();

  // 1. max_payload_bytes = 256: 256-byte write succeeds; 257-byte and 4096-byte writes trap with 256.
  let small_limits = WasmResourceLimits { max_payload_bytes: 256, ..Default::default() };
  let small_loader = permissive_loader(small_limits).with_wasi_policy(WasmWasiPolicy::bounded_logger());
  let (f1, h1) = common::mount_loaded(&ctx, &small_loader, "bwf-256", wasm.clone()).await.expect("mount bwf-256");

  h1.call_service("probe", "write", 256u32.to_le_bytes().to_vec()).await.expect("256-byte blocking-write-and-flush must succeed when max_payload_bytes=256");
  for len in [257u32, 4096u32] {
    let err = h1.call_service("probe", "write", len.to_le_bytes().to_vec()).await.expect_err("oversized blocking-write-and-flush must trap").to_string();
    assert!(err.contains("blocking-write-and-flush") && err.contains("256"), "expected blocking-write-and-flush trap citing 256 for len={len}, got: {err}");
  }
  f1.dispose().await.expect("dispose bwf-256");

  // 2. max_payload_bytes = 8192 (> 4096): 4096-byte write succeeds; 4097-byte write traps with 4096.
  let large_limits = WasmResourceLimits { max_payload_bytes: 8192, ..Default::default() };
  let large_loader = permissive_loader(large_limits).with_wasi_policy(WasmWasiPolicy::bounded_logger());
  let (f2, h2) = common::mount_loaded(&ctx, &large_loader, "bwf-8192", wasm).await.expect("mount bwf-8192");

  h2.call_service("probe", "write", 4096u32.to_le_bytes().to_vec()).await.expect("4096-byte blocking-write-and-flush must succeed when max_payload_bytes=8192");
  let err = h2.call_service("probe", "write", 4097u32.to_le_bytes().to_vec()).await.expect_err("4097-byte blocking-write-and-flush must trap at hard 4096 cap").to_string();
  assert!(err.contains("blocking-write-and-flush") && err.contains("4096"), "expected blocking-write-and-flush trap citing 4096, got: {err}");
  f2.dispose().await.expect("dispose bwf-8192");
}

#[tokio::test]
async fn wasi_monotonic_clock_denial_saturation_and_random_policy_enforcement() {
  let mem_mod = mem_mod_wat(4, 65536, "");
  let wat = format!(
    r#"(component
      (import "wasi:io/poll@0.2.0" (instance $io_poll
        (export "pollable" (type $pollable (sub resource)))
        (export "[method]pollable.ready" (func (param "self" (borrow $pollable)) (result bool)))
        (export "[method]pollable.block" (func (param "self" (borrow $pollable))))
      ))
      (alias export $io_poll "pollable" (type $pollable_t))
      (import "wasi:clocks/monotonic-clock@0.2.0" (instance $mono
        (export "pollable" (type $mp (eq $pollable_t)))
        (export "subscribe-duration" (func (param "when" u64) (result (own $mp))))
        (export "subscribe-instant" (func (param "when" u64) (result (own $mp))))
      ))
      (import "wasi:random/random@0.2.0" (instance $rnd
        (export "get-random-u64" (func (result u64)))
        (export "get-random-bytes" (func (param "len" u64) (result (list u8))))
      ))
      (import "wasi:random/insecure@0.2.0" (instance $ins
        (export "get-insecure-random-u64" (func (result u64)))
        (export "get-insecure-random-bytes" (func (param "len" u64) (result (list u8))))
      ))
      (import "wasi:random/insecure-seed@0.2.0" (instance $seed
        (export "insecure-seed" (func (result (tuple u64 u64))))
      ))
      {mem_mod}
      (alias export $io_poll "[method]pollable.ready" (func $p_ready))
      (alias export $io_poll "[method]pollable.block" (func $p_block))
      (alias export $mono "subscribe-duration" (func $sub_dur))
      (alias export $mono "subscribe-instant" (func $sub_ins))
      (alias export $rnd "get-random-u64" (func $rand_u64))
      (alias export $rnd "get-random-bytes" (func $rand_bytes))
      (alias export $ins "get-insecure-random-u64" (func $ins_u64))
      (alias export $ins "get-insecure-random-bytes" (func $ins_bytes))
      (alias export $seed "insecure-seed" (func $ins_seed))
      (core func $c_ready (canon lower (func $p_ready)))
      (core func $c_block (canon lower (func $p_block)))
      (core func $c_pdrop (canon resource.drop $pollable_t))
      (core func $c_sub_dur (canon lower (func $sub_dur)))
      (core func $c_sub_ins (canon lower (func $sub_ins)))
      (core func $c_rand_u64 (canon lower (func $rand_u64)))
      (core func $c_rand_bytes (canon lower (func $rand_bytes) (memory $memory) (realloc $realloc)))
      (core func $c_ins_u64 (canon lower (func $ins_u64)))
      (core func $c_ins_bytes (canon lower (func $ins_bytes) (memory $memory) (realloc $realloc)))
      (core func $c_ins_seed (canon lower (func $ins_seed) (memory $memory)))
      (core module $impl_mod
        (import "env" "memory" (memory 4))
        (import "env" "ready" (func $ready (param i32) (result i32)))
        (import "env" "block" (func $block (param i32)))
        (import "env" "pdrop" (func $pdrop (param i32)))
        (import "env" "sub_dur" (func $sub_dur (param i64) (result i32)))
        (import "env" "sub_ins" (func $sub_ins (param i64) (result i32)))
        (import "env" "rand_u64" (func $rand_u64 (result i64)))
        (import "env" "rand_bytes" (func $rand_bytes (param i64 i32)))
        (import "env" "ins_u64" (func $ins_u64 (result i64)))
        (import "env" "ins_bytes" (func $ins_bytes (param i64 i32)))
        (import "env" "ins_seed" (func $ins_seed (param i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-call") (param i32 i32 i32 i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
          (local $mode i32) (local $arg i64) (local $p i32) (local $r i32)
          (local.set $mode (i32.load8_u (local.get $payload_ptr)))
          (if (i32.ge_u (local.get $payload_len) (i32.const 9)) (then
            (local.set $arg (i64.load (i32.add (local.get $payload_ptr) (i32.const 1))))
          ))
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 2048))
          (i32.store (i32.const 264) (i32.const 0))
          (if (i32.eq (local.get $mode) (i32.const 0)) (then
            (local.set $p (call $sub_dur (local.get $arg)))
            (local.set $r (call $ready (local.get $p)))
            (call $pdrop (local.get $p))
            (i32.store8 (i32.const 2048) (local.get $r))
            (i32.store (i32.const 264) (i32.const 1))
          ))
          (if (i32.eq (local.get $mode) (i32.const 1)) (then
            (local.set $p (call $sub_ins (local.get $arg)))
            (local.set $r (call $ready (local.get $p)))
            (call $pdrop (local.get $p))
            (i32.store8 (i32.const 2048) (local.get $r))
            (i32.store (i32.const 264) (i32.const 1))
          ))
          (if (i32.eq (local.get $mode) (i32.const 2)) (then
            (local.set $p (call $sub_dur (local.get $arg)))
            (call $block (local.get $p))
            (call $pdrop (local.get $p))
          ))
          (if (i32.eq (local.get $mode) (i32.const 3)) (then
            (i64.store (i32.const 2048) (call $rand_u64))
            (i32.store (i32.const 264) (i32.const 8))
          ))
          (if (i32.eq (local.get $mode) (i32.const 4)) (then
            (call $rand_bytes (local.get $arg) (i32.const 1024))
            (i32.store (i32.const 260) (i32.load (i32.const 1024)))
            (i32.store (i32.const 264) (i32.load (i32.const 1028)))
          ))
          (if (i32.eq (local.get $mode) (i32.const 5)) (then
            (i64.store (i32.const 2048) (call $ins_u64))
            (i32.store (i32.const 264) (i32.const 8))
          ))
          (if (i32.eq (local.get $mode) (i32.const 6)) (then
            (call $ins_bytes (local.get $arg) (i32.const 1024))
            (i32.store (i32.const 260) (i32.load (i32.const 1024)))
            (i32.store (i32.const 264) (i32.load (i32.const 1028)))
          ))
          (if (i32.eq (local.get $mode) (i32.const 7)) (then
            (call $ins_seed (i32.const 2048))
            (i32.store (i32.const 264) (i32.const 16))
          ))
          (if (i32.eq (local.get $mode) (i32.const 8)) (then
            (local.set $p (call $sub_ins (local.get $arg)))
            (call $block (local.get $p))
            (call $pdrop (local.get $p))
          ))
          (i32.const 256)
        )
        (func (export "dispose"))
      )
      (core instance $impl_inst (instantiate $impl_mod (with "env" (instance
        (export "memory" (memory $memory))
        (export "ready" (func $c_ready))
        (export "block" (func $c_block))
        (export "pdrop" (func $c_pdrop))
        (export "sub_dur" (func $c_sub_dur))
        (export "sub_ins" (func $c_sub_ins))
        (export "rand_u64" (func $c_rand_u64))
        (export "rand_bytes" (func $c_rand_bytes))
        (export "ins_u64" (func $c_ins_u64))
        (export "ins_bytes" (func $c_ins_bytes))
        (export "ins_seed" (func $c_ins_seed))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let wasm = wat::parse_str(&wat).expect("parse clock/random probe WAT");
  let enc = |mode: u8, arg: u64| -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    out.push(mode);
    out.extend_from_slice(&arg.to_le_bytes());
    out
  };
  let ctx = Context::new();

  // 1. Denied monotonic clock: 0 is immediately ready; >0 is never ready and never wakes on host wall-clock time.
  let denied_clock_limits = WasmResourceLimits { max_call_duration: Some(Duration::from_millis(40)), max_payload_bytes: 128, ..Default::default() };
  let denied_clock_loader = permissive_loader(denied_clock_limits).with_wasi_policy(WasmWasiPolicy::bounded_logger());
  let (f1, h1) = common::mount_loaded(&ctx, &denied_clock_loader, "clock-denied", wasm.clone()).await.expect("mount clock-denied");
  assert_eq!(h1.call_service("p", "r", enc(0, 0)).await.expect("sub_dur(0)"), vec![1]);
  assert_eq!(h1.call_service("p", "r", enc(1, 0)).await.expect("sub_ins(0)"), vec![1]);
  assert_eq!(h1.call_service("p", "r", enc(0, 1_000_000)).await.expect("sub_dur(1ms)"), vec![0]);
  assert_eq!(h1.call_service("p", "r", enc(1, 1)).await.expect("sub_ins(1)"), vec![0]);
  let block_err = h1.call_service("p", "r", enc(2, 1_000_000)).await.expect_err("denied subscribe-duration(1ms).block() must never wake on host timer").to_string();
  assert!(block_err.contains("timeout") || block_err.contains("timed out") || block_err.contains("deadline") || block_err.contains("epoch"), "expected call deadline abort, got: {block_err}");

  // Random length bounds & insecure-seed per-instance stability on default allow_random=true.
  assert_eq!(h1.call_service("p", "r", enc(4, 64)).await.expect("get-random-bytes(64)").len(), 64);
  assert_eq!(h1.call_service("p", "r", enc(6, 64)).await.expect("get-insecure-random-bytes(64)").len(), 64);
  let _ = h1.call_service("p", "r", enc(6, 256)).await.expect_err("get-insecure-random-bytes(>max_payload_bytes) must trap");
  let seed_a = h1.call_service("p", "r", enc(7, 0)).await.expect("insecure-seed 1");
  let seed_b = h1.call_service("p", "r", enc(7, 0)).await.expect("insecure-seed 2");
  assert_eq!(seed_a.len(), 16);
  assert_eq!(seed_a, seed_b, "insecure-seed must be stable across repeated calls in one instance");
  f1.dispose().await.expect("dispose clock-denied");

  // 2. Enabled monotonic clock: subscribe-duration(u64::MAX) saturates; subscribe-instant(0) unblocks immediately.
  let clock_on_limits = WasmResourceLimits { wasi_allow_monotonic_clock: true, max_call_duration: Some(Duration::from_millis(500)), ..Default::default() };
  let clock_on_loader = permissive_loader(clock_on_limits).with_wasi_policy(WasmWasiPolicy::bounded_logger().with_monotonic_clock(true));
  let (f2, h2) = common::mount_loaded(&ctx, &clock_on_loader, "clock-enabled", wasm.clone()).await.expect("mount clock-enabled");
  assert_eq!(h2.call_service("p", "r", enc(0, u64::MAX)).await.expect("sub_dur(u64::MAX) saturates"), vec![0]);
  h2.call_service("p", "r", enc(8, 0)).await.expect("sub_ins(0).block() past instant returns immediately");
  f2.dispose().await.expect("dispose clock-enabled");

  // 3. Deterministic random seed produces identical outputs across independent instances.
  let det_loader = permissive_loader(WasmResourceLimits::default()).with_wasi_policy(WasmWasiPolicy::bounded_logger().with_deterministic_random_seed(0xC0_0D15));
  let (fd1, hd1) = common::mount_loaded(&ctx, &det_loader, "det-rand-1", wasm.clone()).await.expect("mount det 1");
  let (fd2, hd2) = common::mount_loaded(&ctx, &det_loader, "det-rand-2", wasm.clone()).await.expect("mount det 2");
  for req in [enc(3, 0), enc(4, 32), enc(5, 0), enc(7, 0)] {
    let a = hd1.call_service("p", "r", req.clone()).await.expect("det call 1");
    let b = hd2.call_service("p", "r", req).await.expect("det call 2");
    assert_eq!(a, b, "deterministic random outputs must match across instances");
  }
  fd1.dispose().await.expect("dispose det 1");
  fd2.dispose().await.expect("dispose det 2");

  // 4. Denied random via policy AND via WasmResourceLimits.wasi_allow_random ceiling clamping.
  let deny_rnd_limits = WasmResourceLimits { wasi_allow_random: false, ..Default::default() };
  let deny_rnd_loader = permissive_loader(deny_rnd_limits).with_wasi_policy(WasmWasiPolicy::bounded_logger().with_random(true));
  let (f3, h3) = common::mount_loaded(&ctx, &deny_rnd_loader, "rand-denied", wasm).await.expect("mount rand-denied");
  for mode in [3u8, 4, 5, 6, 7] {
    let err = h3.call_service("p", "r", enc(mode, 16)).await.expect_err("denied random call must fail").to_string();
    assert!(err.contains("random") && err.contains("denied"), "expected random denial error for mode={mode}, got: {err}");
  }
  f3.dispose().await.expect("dispose rand-denied");
}

#[tokio::test]
async fn wasm_component_max_tables_and_max_memories_pooling_and_ondemand() {
  let multi_table_wat = format!(
    r#"(component
      (core module $impl_mod
        (memory (export "memory") 1)
        (table 1 funcref)
        (table 1 funcref)
        (table 1 funcref)
        (global $bump (mut i32) (i32.const 4096))
        (func (export "cabi_realloc") (param i32 i32 i32) (param $new_size i32) (result i32)
          (local $p i32)
          (local.set $p (global.get $bump))
          (global.set $bump (i32.add (local.get $p) (local.get $new_size)))
          (local.get $p)
        )
        (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-call") (param i32 i32 i32 i32) (param i32 i32) (result i32)
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 0))
          (i32.store (i32.const 264) (i32.const 0))
          (i32.const 256)
        )
        (func (export "dispose"))
      )
      (core instance $impl_inst (instantiate $impl_mod))
      (alias core export $impl_inst "memory" (core memory $memory))
      (alias core export $impl_inst "cabi_realloc" (core func $realloc))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let multi_mem_wat = format!(
    r#"(component
      (core module $impl_mod
        (memory (export "memory") 1)
        (memory 1)
        (memory 1)
        (global $bump (mut i32) (i32.const 4096))
        (func (export "cabi_realloc") (param i32 i32 i32) (param $new_size i32) (result i32)
          (local $p i32)
          (local.set $p (global.get $bump))
          (global.set $bump (i32.add (local.get $p) (local.get $new_size)))
          (local.get $p)
        )
        (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-call") (param i32 i32 i32 i32) (param i32 i32) (result i32)
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 0))
          (i32.store (i32.const 264) (i32.const 0))
          (i32.const 256)
        )
        (func (export "dispose"))
      )
      (core instance $impl_inst (instantiate $impl_mod))
      (alias core export $impl_inst "memory" (core memory $memory))
      (alias core export $impl_inst "cabi_realloc" (core func $realloc))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let multi_table_wasm = wat::parse_str(&multi_table_wat).expect("parse multi-table WAT");
  let multi_mem_wasm = wat::parse_str(&multi_mem_wat).expect("parse multi-memory WAT");
  let ctx = Context::new();

  for pooling in [false, true] {
    // Multi-table: fails with max_tables = 2, succeeds with max_tables = 4.
    let tight_t = WasmResourceLimits { max_tables: 2, enable_pooling_allocator: pooling, ..Default::default() };
    let wide_t = WasmResourceLimits { max_tables: 4, enable_pooling_allocator: pooling, ..Default::default() };
    let l_tight_t = permissive_loader(tight_t);
    let l_wide_t = permissive_loader(wide_t);
    let tbl_err = common::mount_loaded(&ctx, &l_tight_t, &format!("tbl-tight-{pooling}"), multi_table_wasm.clone()).await.err().expect("3 tables must fail when max_tables=2").to_string();
    assert!(
      tbl_err.to_ascii_lowercase().contains("table") || tbl_err.to_ascii_lowercase().contains("limit") || tbl_err.to_ascii_lowercase().contains("resource"),
      "pooling={pooling}: unexpected table-limit error: {tbl_err}"
    );
    let (ft, ht) = common::mount_loaded(&ctx, &l_wide_t, &format!("tbl-wide-{pooling}"), multi_table_wasm.clone()).await.expect("3 tables must succeed when max_tables=4");
    ht.call_service("svc", "ping", vec![]).await.expect("call multi-table component");
    ft.dispose().await.expect("dispose multi-table");

    // Multi-memory: fails with max_memories = 2, succeeds with max_memories = 4.
    let tight_m = WasmResourceLimits { max_memories: 2, enable_pooling_allocator: pooling, ..Default::default() };
    let wide_m = WasmResourceLimits { max_memories: 4, enable_pooling_allocator: pooling, ..Default::default() };
    let l_tight_m = permissive_loader(tight_m);
    let l_wide_m = permissive_loader(wide_m);
    let mem_err = common::mount_loaded(&ctx, &l_tight_m, &format!("mem-tight-{pooling}"), multi_mem_wasm.clone()).await.err().expect("3 memories must fail when max_memories=2").to_string();
    assert!(
      mem_err.to_ascii_lowercase().contains("memor") || mem_err.to_ascii_lowercase().contains("limit") || mem_err.to_ascii_lowercase().contains("resource"),
      "pooling={pooling}: unexpected memory-limit error: {mem_err}"
    );
    let (fm, hm) = common::mount_loaded(&ctx, &l_wide_m, &format!("mem-wide-{pooling}"), multi_mem_wasm.clone()).await.expect("3 memories must succeed when max_memories=4");
    hm.call_service("svc", "ping", vec![]).await.expect("call multi-memory component");
    fm.dispose().await.expect("dispose multi-memory");
  }
}

#[tokio::test]
async fn wasm_nested_composed_component_canonical_calls_fuel_and_trap_isolation() {
  let mem_mod = mem_mod_wat(2, 4096, "");
  let wat = format!(
    r#"(component
      (component $inner
        (core module $inner_mod
          (func (export "transform") (param $x i32) (result i32)
            (local $i i32) (local $acc i32)
            (if (i32.eq (local.get $x) (i32.const -1)) (then (unreachable)))
            (loop $l
              (if (i32.lt_u (local.get $i) (local.get $x)) (then
                (local.set $acc (i32.add (local.get $acc) (i32.const 3)))
                (local.set $i (i32.add (local.get $i) (i32.const 1)))
                (br $l)
              ))
            )
            (i32.add (local.get $acc) (i32.const 7))
          )
        )
        (core instance $inner_inst (instantiate $inner_mod))
        (func (export "transform") (param "x" u32) (result u32) (canon lift (core func $inner_inst "transform")))
      )
      (instance $inner_comp (instantiate $inner))
      (alias export $inner_comp "transform" (func $xform))
      (core func $c_xform (canon lower (func $xform)))
      {mem_mod}
      (core module $impl_mod
        (import "env" "memory" (memory 2))
        (import "env" "xform" (func $xform (param i32) (result i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-call") (param i32 i32 i32 i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
          (local $x i32) (local $res i32)
          (local.set $x (i32.load (local.get $payload_ptr)))
          (local.set $res (call $xform (local.get $x)))
          (i32.store (i32.const 1024) (local.get $res))
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 1024))
          (i32.store (i32.const 264) (i32.const 4))
          (i32.const 256)
        )
        (func (export "dispose"))
      )
      (core instance $impl_inst (instantiate $impl_mod (with "env" (instance
        (export "memory" (memory $memory))
        (export "xform" (func $c_xform))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let wasm = wat::parse_str(&wat).expect("parse nested composed component WAT");
  let ctx = Context::new();

  // 1. Canonical lift/lower across sub-components returns exact result, and tight fuel traps inside $inner.
  let limits = WasmResourceLimits { initial_fuel: Some(2_000), ..Default::default() };
  let loader = permissive_loader(limits);
  let (fiber, handle) = common::mount_loaded(&ctx, &loader, "nested-composed", wasm).await.expect("mount nested component");

  let ok_bytes = handle.call_service("svc", "xform", 10u32.to_le_bytes().to_vec()).await.expect("small canonical call succeeds");
  assert_eq!(u32::from_le_bytes(ok_bytes.try_into().expect("4 bytes")), 37);

  let fuel_err = handle.call_service("svc", "xform", 10_000u32.to_le_bytes().to_vec()).await.expect_err("large loop in sub-component must exhaust shared fuel").to_string();
  assert!(fuel_err.contains("fuel"), "expected fuel exhaustion across sub-component, got: {fuel_err}");

  // 2. Trap inside $inner is isolated and subsequent calls succeed cleanly.
  let trap_err = handle.call_service("svc", "xform", u32::MAX.to_le_bytes().to_vec()).await.expect_err("inner unreachable must trap").to_string();
  assert!(trap_err.contains("unreachable") || trap_err.contains("trap"), "expected inner trap, got: {trap_err}");

  let recovered = handle.call_service("svc", "xform", 5u32.to_le_bytes().to_vec()).await.expect("subsequent call must succeed after inner trap");
  assert_eq!(u32::from_le_bytes(recovered.try_into().expect("4 bytes")), 22);
  fiber.dispose().await.expect("dispose nested component");
}

#[tokio::test]
async fn wasi_pooled_clock_pollables_reclaimed_across_invocations_under_tight_resource_cap() {
  // Each invocation creates 4 clock pollables via `subscribe-duration(0)` WITHOUT dropping them.
  // With `max_wasi_resources = 8` and `instance_pool_size = 1`, pooled instance reuse previously
  // leaked the underlying ResourceTable entries and failed on invocation 3.
  let mem = mem_mod_wat(2, 4096, "");
  let wat = format!(
    r#"(component
      (import "wasi:io/poll@0.2.0" (instance $poll
        (export "pollable" (type $p (sub resource)))
      ))
      (alias export $poll "pollable" (type $p-ty))
      (import "wasi:clocks/monotonic-clock@0.2.0" (instance $mono
        (alias outer 1 $p-ty (type $mp-outer))
        (export "pollable" (type $mp (eq $mp-outer)))
        (export "subscribe-duration" (func (param "when" u64) (result (own $mp))))
      ))
      {mem}
      (alias export $mono "subscribe-duration" (func $sub-dur))
      (core func $c-sub-dur (canon lower (func $sub-dur)))
      (core module $impl
        (import "m" "memory" (memory 1))
        (import "m" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
        (import "c" "sub_dur" (func $sub_dur (param i64) (result i32)))
        (func $ok (result i32) (i32.store8 (i32.const 512) (i32.const 0)) (i32.store (i32.const 516) (i32.const 0)) (i32.store (i32.const 520) (i32.const 0)) (i32.const 512))
        (func (export "apply") (param i32 i32) (result i32) (call $ok))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (call $ok))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (drop (call $sub_dur (i64.const 0)))
          (drop (call $sub_dur (i64.const 0)))
          (drop (call $sub_dur (i64.const 0)))
          (drop (call $sub_dur (i64.const 0)))
          (call $ok))
        (func (export "dispose"))
      )
      (core instance $impl_inst (instantiate $impl
        (with "m" (instance $mem_inst))
        (with "c" (instance (export "sub_dur" (func $c-sub-dur))))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let wasm = wat::parse_str(&wat).expect("parse pooled pollable WAT");
  let limits = WasmResourceLimits { max_wasi_resources: 8, max_instances: 4, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits);
  let ctx = Context::new();
  let (fiber, handle) = common::mount_loaded(&ctx, &loader, "pooled-pollables", wasm).await.expect("mount pooled-pollables");
  for i in 0..10 {
    handle.call_service("svc", "leak_pollables", Vec::new()).await.unwrap_or_else(|e| panic!("invocation {i} failed due to leaked pollables: {e}"));
  }
  fiber.dispose().await.expect("dispose pooled-pollables");
}

#[tokio::test]
async fn wasi_confined_clock_pollable_parents_reuse_without_leaks_or_forced_recycling() {
  // Under default confined WASI policy (`allow_monotonic_clock: false`), repeated
  // subscribe-and-drop cycles far exceeding `max_wasi_resources` must reuse at most two
  // per-store singleton parents, and abandoned pollables must be reclaimed on checkin
  // without triggering `should_recycle_on_checkin` (verified via persistent guest `$calls`).
  let mem = mem_mod_wat(2, 4096, "");
  let wat = format!(
    r#"(component
      (import "wasi:io/poll@0.2.0" (instance $poll
        (export "pollable" (type $p (sub resource)))
        (export "[method]pollable.ready" (func (param "self" (borrow $p)) (result bool)))
      ))
      (alias export $poll "pollable" (type $p-ty))
      (alias export $poll "[method]pollable.ready" (func $p-ready))
      (import "wasi:clocks/monotonic-clock@0.2.0" (instance $mono
        (alias outer 1 $p-ty (type $mp-outer))
        (export "pollable" (type $mp (eq $mp-outer)))
        (export "subscribe-instant" (func (param "when" u64) (result (own $mp))))
        (export "subscribe-duration" (func (param "when" u64) (result (own $mp))))
      ))
      {mem}
      (alias export $mono "subscribe-instant" (func $sub-inst))
      (alias export $mono "subscribe-duration" (func $sub-dur))
      (core func $c-sub-inst (canon lower (func $sub-inst)))
      (core func $c-sub-dur (canon lower (func $sub-dur)))
      (core func $c-ready (canon lower (func $p-ready)))
      (core func $c-pdrop (canon resource.drop $p-ty))
      (core module $impl
        (import "m" "memory" (memory 1))
        (import "m" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
        (import "c" "sub_inst" (func $sub_inst (param i64) (result i32)))
        (import "c" "sub_dur" (func $sub_dur (param i64) (result i32)))
        (import "c" "ready" (func $ready (param i32) (result i32)))
        (import "c" "pdrop" (func $pdrop (param i32)))
        (global $calls (mut i32) (i32.const 0))
        (func $ok_unit (result i32) (i32.store8 (i32.const 512) (i32.const 0)) (i32.const 512))
        (func $ret_u32 (param $v i32) (result i32)
          (i32.store (i32.const 600) (local.get $v))
          (i32.store (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 600))
          (i32.store (i32.const 520) (i32.const 4))
          (i32.const 512))
        (func (export "apply") (param i32 i32) (result i32) (call $ok_unit))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (call $ok_unit))
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $i i32) (local $h i32)
          (global.set $calls (i32.add (global.get $calls) (i32.const 1)))
          (if (i32.eq (i32.load8_u (local.get $mp)) (i32.const 99)) (then
            ;; 'c': 24 * 4 = 96 subscribe-and-drop cycles (> max_wasi_resources=8)
            (loop $lp
              (local.set $h (call $sub_dur (i64.const 0)))
              (if (i32.ne (call $ready (local.get $h)) (i32.const 1)) (then (unreachable)))
              (call $pdrop (local.get $h))
              (local.set $h (call $sub_dur (i64.const 1000)))
              (if (i32.ne (call $ready (local.get $h)) (i32.const 0)) (then (unreachable)))
              (call $pdrop (local.get $h))
              (local.set $h (call $sub_inst (i64.const 0)))
              (if (i32.ne (call $ready (local.get $h)) (i32.const 1)) (then (unreachable)))
              (call $pdrop (local.get $h))
              (local.set $h (call $sub_inst (i64.const 1000)))
              (if (i32.ne (call $ready (local.get $h)) (i32.const 0)) (then (unreachable)))
              (call $pdrop (local.get $h))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br_if $lp (i32.lt_u (local.get $i) (i32.const 24)))
            )
          ) (else
            ;; 'l': leave 4 confined clock pollables (2 ready, 2 pending) abandoned for checkin cleanup
            (drop (call $sub_dur (i64.const 0)))
            (drop (call $sub_dur (i64.const 500)))
            (drop (call $sub_inst (i64.const 0)))
            (drop (call $sub_inst (i64.const 500)))
          ))
          (call $ret_u32 (global.get $calls)))
        (func (export "dispose"))
      )
      (core instance $impl_inst (instantiate $impl
        (with "m" (instance $mem_inst))
        (with "c" (instance
          (export "sub_inst" (func $c-sub-inst))
          (export "sub_dur" (func $c-sub-dur))
          (export "ready" (func $c-ready))
          (export "pdrop" (func $c-pdrop))
        ))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let wasm = wat::parse_str(&wat).expect("parse confined clock reuse WAT");
  let limits = WasmResourceLimits { max_wasi_resources: 8, max_concurrent_instances: Some(1), max_invocations_per_instance: Some(100), max_host_calls: Some(500), ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_wasi_policy(WasmWasiPolicy::default());
  let ctx = Context::new();
  let (fiber, handle) = common::mount_loaded(&ctx, &loader, "confined-clock-reuse", wasm).await.expect("mount confined-clock-reuse");
  let mut expected_calls = 0u32;
  // 1. Repeated subscribe-and-drop cycles exceeding max_wasi_resources in a single invocation.
  for _ in 0..3 {
    expected_calls += 1;
    let out = handle.call_service("svc", "cycle", Vec::new()).await.expect("confined clock subscribe-and-drop cycles must not exhaust wasi_table");
    assert_eq!(u32::from_le_bytes(out.try_into().unwrap()), expected_calls, "pooled instance must stay warm without forced recycling");
  }
  // 2. Abandoned confined clock pollables reclaimed on checkin without leaking or recycling.
  for _ in 0..12 {
    expected_calls += 1;
    let out = handle.call_service("svc", "leak", Vec::new()).await.expect("abandoned confined clock pollables must be reclaimed on checkin");
    assert_eq!(u32::from_le_bytes(out.try_into().unwrap()), expected_calls, "abandoned confined clock pollables must not trigger forced pool recycling");
  }
  fiber.dispose().await.expect("dispose confined-clock-reuse");
}
