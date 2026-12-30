//! Bounded Wasm trap backtrace, mode control, observer delivery, and opt-in debug-symbols tests.
use crate::common::{self, OK_UNIT_WAT, PluginSpec, compile_bytes, compile_plugin, escape_wat_bytes, mount_active, permissive_loader};
use cordis_core::{Context, Inject};
use cordis_package_wasm::{
  CompileOptions, ComponentOptions, DEFAULT_BACKTRACE_MAX_FRAMES, WasmBacktraceFrame, WasmBacktraceMode, WasmErrorContext, WasmEvent, WasmEventEnvelope, WasmHostError, WasmLifecycleStage,
  WasmPluginConfig, WasmPluginObserver, WasmResourceLimits, WasmTrapKind,
};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

fn build_nested_trap_plugin_wasm() -> Vec<u8> {
  let defs = r#"
    (func $boom (unreachable))
    (func $inner (call $boom))
    (func $outer (call $inner))
  "#;
  let on_call = format!("(call $outer) {OK_UNIT_WAT}");
  compile_plugin("build_nested_trap_plugin_wasm", PluginSpec { defs, on_call: &on_call, ..Default::default() })
}

fn build_deep_recursive_trap_plugin_wasm(depth: u32) -> Vec<u8> {
  let defs = r#"
    (func $dive (param $rem i32)
      (if (i32.eqz (local.get $rem))
        (then (unreachable))
        (else (call $dive (i32.sub (local.get $rem) (i32.const 1))))
      )
    )
  "#;
  let on_call = format!("(call $dive (i32.const {depth})) {OK_UNIT_WAT}");
  compile_plugin("build_deep_recursive_trap_plugin_wasm", PluginSpec { defs, on_call: &on_call, ..Default::default() })
}

fn build_long_func_name_trap_plugin_wasm() -> Vec<u8> {
  let long_name = "f_".to_owned() + &"a".repeat(380);
  let defs = format!("(func ${long_name} (unreachable))");
  let on_call = format!("(call ${long_name}) {OK_UNIT_WAT}");
  compile_plugin("build_long_func_name_trap_plugin_wasm", PluginSpec { defs: &defs, on_call: &on_call, ..Default::default() })
}

fn build_event_trap_plugin_wasm(topic: &str) -> Vec<u8> {
  let defs = format!(
    r#"(data (i32.const 64) "{}")
       (func $event_boom (unreachable))
       (func $event_dispatch (call $event_boom))"#,
    escape_wat_bytes(topic.as_bytes()),
  );
  let apply = format!("(call $host_sub (i32.const 64) (i32.const {}) (i32.const 256)) (i32.const 256)", topic.len());
  let on_event = format!("(call $event_dispatch) {OK_UNIT_WAT}");
  compile_plugin("build_event_trap_plugin_wasm", PluginSpec { pages: 2, host_sub: true, defs: &defs, apply: &apply, on_event: &on_event, ..Default::default() })
}

#[tokio::test]
async fn enabled_mode_captures_ordered_frames_and_formats_display_with_stderr() {
  let ctx = Context::new();
  let loader = permissive_loader(WasmResourceLimits { backtrace_mode: WasmBacktraceMode::Enable, backtrace_max_frames: Some(16), initial_fuel: Some(50_000), ..Default::default() });
  let (fiber, handle, _) = mount_active(&ctx, &loader, "nested-trap", build_nested_trap_plugin_wasm(), Inject::empty(), None, None).await;
  let err = handle.call_service_bytes("svc", "boom", &[]).await.unwrap_err();
  assert_eq!(err.trap_kind(), Some(&WasmTrapKind::Unreachable));
  let frames = err.backtrace();
  assert!(frames.len() >= 3, "expected at least 3 call frames, got {frames:?}");
  assert!(frames.iter().all(|f| f.module_offset.is_some()), "expected module offsets on all frames: {frames:?}");
  assert!(frames.iter().any(|f| f.func_name.as_deref().is_some_and(|n| n.contains("boom") || n.contains("inner") || n.contains("outer"))), "expected named functions in frames: {frames:?}");
  let rendered = err.to_string();
  assert!(rendered.contains("unreachable instruction executed"), "missing trap kind in Display: {rendered}");
  assert!(rendered.contains("\nwasm backtrace:\n  #0: "), "missing formatted backtrace header/frame in Display: {rendered}");
  fiber.dispose().await.unwrap();

  let fuel_comp = loader.into_component(compile_bytes(&loader, "fuel-trap", common::build_infinite_loop_plugin_wasm(), CompileOptions::default()).await.unwrap(), ComponentOptions::default()).unwrap();
  let fuel_fiber = ctx.use_component_with(fuel_comp, Arc::new(WasmPluginConfig::empty()), Default::default()).unwrap();
  let snap = fuel_fiber.settle().await;
  assert!(
    matches!(snap, cordis_core::FiberSnapshot::Failed { ref reason } if reason.contains("out of fuel") && reason.contains("wasm backtrace:")),
    "expected backtrace in OutOfFuel failure: {snap:?}"
  );

  let synthetic = WasmHostError::GuestError("boom".into()).with_context(
    WasmErrorContext::new("demo", WasmLifecycleStage::Call).with_trap(WasmTrapKind::Unreachable).with_stderr_excerpt("panic: bad input").with_backtrace(vec![WasmBacktraceFrame {
      module_name: Some("mod_a".into()),
      func_name: Some("inner".into()),
      func_index: 7,
      module_offset: Some(0x42),
      source_file: Some("src/lib.rs".into()),
      source_line: Some(19),
    }]),
  );
  let text = synthetic.to_string();
  assert!(text.contains("(stderr: panic: bad input)"), "missing stderr excerpt: {text}");
  assert!(text.contains("\nwasm backtrace:\n  #0: 0x42 - mod_a!inner at src/lib.rs:19"), "unexpected backtrace formatting: {text}");
}

#[tokio::test]
async fn disabled_mode_omits_backtrace_and_preserves_single_line_display() {
  let ctx = Context::new();
  let loader = permissive_loader(WasmResourceLimits { backtrace_mode: WasmBacktraceMode::Disable, ..Default::default() });
  let (fiber, handle, _) = mount_active(&ctx, &loader, "disabled-trap", build_nested_trap_plugin_wasm(), Inject::empty(), None, None).await;
  let err = handle.call_service_bytes("svc", "boom", &[]).await.unwrap_err();
  assert_eq!(err.trap_kind(), Some(&WasmTrapKind::Unreachable));
  assert!(err.backtrace().is_empty(), "expected empty backtrace in Disable mode, got {:?}", err.backtrace());
  let rendered = err.to_string();
  assert!(!rendered.contains("wasm backtrace:"), "unexpected backtrace in Disable mode Display: {rendered}");
  assert!(!rendered.contains('\n'), "expected concise single-line output when disabled: {rendered}");
  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn backtrace_max_frames_strictly_caps_deep_recursive_traps() {
  let ctx = Context::new();
  let loader = permissive_loader(WasmResourceLimits { backtrace_mode: WasmBacktraceMode::Enable, backtrace_max_frames: Some(4), ..Default::default() });
  let (fiber, handle, _) = mount_active(&ctx, &loader, "deep-trap", build_deep_recursive_trap_plugin_wasm(24), Inject::empty(), None, None).await;
  let err = handle.call_service_bytes("svc", "dive", &[]).await.unwrap_err();
  assert_eq!(err.trap_kind(), Some(&WasmTrapKind::Unreachable));
  assert_eq!(err.backtrace().len(), 4, "expected backtrace capped at 4 frames, got {:?}", err.backtrace());
  fiber.dispose().await.unwrap();

  let zero_loader = permissive_loader(WasmResourceLimits { backtrace_mode: WasmBacktraceMode::Enable, backtrace_max_frames: Some(0), ..Default::default() });
  let (z_fiber, z_handle, _) = mount_active(&ctx, &zero_loader, "zero-cap-trap", build_nested_trap_plugin_wasm(), Inject::empty(), None, None).await;
  let z_err = z_handle.call_service_bytes("svc", "boom", &[]).await.unwrap_err();
  assert!(z_err.backtrace().is_empty(), "expected 0 frames when backtrace_max_frames = Some(0), got {:?}", z_err.backtrace());
  z_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn oversized_symbol_names_are_truncated_safely() {
  let ctx = Context::new();
  let loader = permissive_loader(WasmResourceLimits { backtrace_mode: WasmBacktraceMode::Enable, backtrace_max_frames: Some(8), ..Default::default() });
  let (fiber, handle, _) = mount_active(&ctx, &loader, "long-sym-trap", build_long_func_name_trap_plugin_wasm(), Inject::empty(), None, None).await;
  let err = handle.call_service_bytes("svc", "boom", &[]).await.unwrap_err();
  assert!(!err.backtrace().is_empty());
  for frame in err.backtrace() {
    if let Some(ref name) = frame.func_name {
      assert!(name.len() <= 259, "oversized func_name was not truncated: len={}", name.len());
    }
  }
  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn observer_receives_populated_backtrace_on_event_delivery_trap() {
  let ctx = Context::new();
  let captured = Arc::new(Mutex::new(Vec::<(Option<WasmTrapKind>, usize)>::new()));
  let notified = Arc::new(Notify::new());
  let (cap_c, not_c) = (Arc::clone(&captured), Arc::clone(&notified));
  let observer = WasmPluginObserver::new().with_on_error(move |err| {
    cap_c.lock().unwrap().push((err.trap_kind().cloned(), err.backtrace().len()));
    not_c.notify_one();
  });
  let loader = permissive_loader(WasmResourceLimits { backtrace_mode: WasmBacktraceMode::Enable, backtrace_max_frames: Some(8), ..Default::default() }).with_allowed_events(["boom.topic"]);
  let (fiber, _handle, _) = mount_active(&ctx, &loader, "event-trap", build_event_trap_plugin_wasm("boom.topic"), Inject::empty(), None, Some(observer.clone())).await;
  ctx.emit::<WasmEvent>(&WasmEventEnvelope { event_name: "boom.topic".into(), payload: Arc::from(*b"go"), hops: 0 }).unwrap();
  tokio::time::timeout(Duration::from_secs(5), notified.notified()).await.expect("observer error notification timed out");
  let recorded = captured.lock().unwrap().clone();
  assert_eq!(recorded.len(), 1);
  assert_eq!(recorded[0].0, Some(WasmTrapKind::Unreachable));
  assert!(recorded[0].1 >= 2, "expected observer to receive populated backtrace frames, got {}", recorded[0].1);
  assert_eq!(observer.error_count(), 1);
  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn environment_mode_respects_wasmtime_backtrace_details_env() {
  let exe = std::env::current_exe().expect("resolve current test binary");
  for (label, enabled) in [("unset", false), ("set", true)] {
    let mut cmd = Command::new(&exe);
    if enabled {
      cmd.env("WASMTIME_BACKTRACE_DETAILS", "1");
    } else {
      cmd.env_remove("WASMTIME_BACKTRACE_DETAILS");
    }
    let output = cmd.args(["--exact", "--nocapture", "backtraces::env_mode_child_probe"]).output().expect("spawn child test process for WASMTIME_BACKTRACE_DETAILS probe");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "child env probe ({label}) failed:\nstdout: {stdout}\nstderr: {stderr}");
    assert!(stdout.contains("1 passed"), "child env probe ({label}) did not execute test:\nstdout: {stdout}\nstderr: {stderr}");
  }
}

#[tokio::test]
async fn env_mode_child_probe() {
  let expect_enabled = std::env::var("WASMTIME_BACKTRACE_DETAILS").as_deref() == Ok("1");
  let ctx = Context::new();
  let loader = permissive_loader(WasmResourceLimits { backtrace_mode: WasmBacktraceMode::Environment, backtrace_max_frames: Some(12), ..Default::default() });
  let (fiber, handle, _) = mount_active(&ctx, &loader, "env-mode-probe-trap", build_nested_trap_plugin_wasm(), Inject::empty(), None, None).await;
  let err = handle.call_service_bytes("svc", "boom", &[]).await.unwrap_err();
  assert_eq!(err.trap_kind(), Some(&WasmTrapKind::Unreachable));
  if expect_enabled {
    assert!(!err.backtrace().is_empty(), "expected populated backtrace when WASMTIME_BACKTRACE_DETAILS=1 in Environment mode");
  } else {
    assert!(err.backtrace().is_empty(), "expected empty backtrace when WASMTIME_BACKTRACE_DETAILS is unset in Environment mode");
  }
  fiber.dispose().await.unwrap();
}

#[test]
fn limits_clamp_to_prevents_backtrace_and_debug_symbol_escalation() {
  assert_eq!(WasmBacktraceMode::parse("disable"), Some(WasmBacktraceMode::Disable));
  assert_eq!(WasmBacktraceMode::parse("ENVIRONMENT"), Some(WasmBacktraceMode::Environment));
  assert_eq!(WasmBacktraceMode::parse("enable"), Some(WasmBacktraceMode::Enable));
  assert_eq!(WasmBacktraceMode::parse("bogus"), None);
  assert_eq!(WasmBacktraceMode::Enable.to_string(), "enable");
  assert_eq!("disable".parse::<WasmBacktraceMode>().unwrap(), WasmBacktraceMode::Disable);
  assert!(
    matches!("bogus".parse::<WasmBacktraceMode>(), Err(WasmHostError::InvalidManifest(ref msg)) if msg.contains("unknown wasm backtrace mode") && msg.contains("bogus")),
    "expected InvalidManifest error for bogus WasmBacktraceMode"
  );

  let host_disabled = WasmResourceLimits { backtrace_mode: WasmBacktraceMode::Disable, backtrace_max_frames: Some(8), ..Default::default() };
  let host_env = WasmResourceLimits { backtrace_mode: WasmBacktraceMode::Environment, backtrace_max_frames: None, ..Default::default() };
  let aggressive = WasmResourceLimits {
    backtrace_mode: WasmBacktraceMode::Enable,
    backtrace_max_frames: Some(128),
    #[cfg(feature = "debug-symbols")]
    debug_info: true,
    #[cfg(feature = "debug-symbols")]
    coredump_on_trap: true,
    ..Default::default()
  };

  let clamped_disabled = aggressive.clamp_to(&host_disabled);
  assert_eq!(clamped_disabled.backtrace_mode, WasmBacktraceMode::Disable);
  assert_eq!(clamped_disabled.backtrace_max_frames, Some(8));
  #[cfg(feature = "debug-symbols")]
  {
    assert!(!clamped_disabled.debug_info);
    assert!(!clamped_disabled.coredump_on_trap);
  }

  let clamped_env = aggressive.clamp_to(&host_env);
  assert_eq!(clamped_env.backtrace_mode, WasmBacktraceMode::Environment);
  assert_eq!(clamped_env.backtrace_max_frames, Some(DEFAULT_BACKTRACE_MAX_FRAMES));
}

#[cfg(feature = "debug-symbols")]
#[tokio::test]
async fn debug_symbols_feature_enables_debug_info_and_coredump_on_trap() {
  let ctx = Context::new();
  let loader = permissive_loader(WasmResourceLimits { backtrace_mode: WasmBacktraceMode::Enable, backtrace_max_frames: Some(16), debug_info: true, coredump_on_trap: true, ..Default::default() });
  let (fiber, handle, _) = mount_active(&ctx, &loader, "dwarf-trap", build_nested_trap_plugin_wasm(), Inject::empty(), None, None).await;
  let err = handle.call_service_bytes("svc", "boom", &[]).await.unwrap_err();
  assert_eq!(err.trap_kind(), Some(&WasmTrapKind::Unreachable));
  assert!(!err.backtrace().is_empty(), "expected backtrace frames with debug_info + coredump_on_trap");
  assert!(err.to_string().contains("wasm backtrace:"));
  fiber.dispose().await.unwrap();
}
