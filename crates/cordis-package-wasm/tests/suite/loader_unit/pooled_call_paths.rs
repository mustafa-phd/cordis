use crate::common::{build_gated_loop_plugin_wasm, build_service_dispatch_plugin_wasm, build_static_plugin_wasm};
use cordis_core::{Context, FiberSnapshot, Inject};
use cordis_package_wasm::{WasmHostError, WasmPluginLoader, WasmPluginObserver, WasmResourceLimits, WasmRpcService, WasmTrapKind, WasmTrustPolicy};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Notify;

fn permissive_loader(limits: WasmResourceLimits) -> WasmPluginLoader {
  WasmPluginLoader::new(limits).expect("create loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned)
}

#[tokio::test]
async fn pooled_call_uncontended_fast_path_with_and_without_timeout_and_observer() {
  for (timeout, with_observer) in [(Some(Duration::from_secs(30)), false), (None, false), (Some(Duration::from_secs(30)), true), (None, true)] {
    let ctx = Context::new();
    let limits = WasmResourceLimits { max_call_duration: timeout, ..WasmResourceLimits::default() };
    let loader = permissive_loader(limits);
    let compiled = loader.compile_bytes_async("fast-path", build_static_plugin_wasm(b"fast-path", b"pong")).await.unwrap();
    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(compiled, Inject::default(), Some(observer.clone()));
    let fiber = ctx.components().use_component(comp).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().expect("handle recorded");

    // Also test a plugin without any observer attached (Instant::now skipped).
    let no_obs_ctx = Context::new();
    let no_obs_loader = permissive_loader(WasmResourceLimits { max_call_duration: timeout, ..WasmResourceLimits::default() });
    let no_obs_compiled = no_obs_loader.compile_bytes_async("fast-path-no-obs", build_static_plugin_wasm(b"no-obs", b"ok")).await.unwrap();
    let no_obs_comp = no_obs_loader.into_component(no_obs_compiled, Inject::default());
    let no_obs_fiber = no_obs_ctx.components().use_component(no_obs_comp).unwrap();
    assert_eq!(no_obs_fiber.settle().await, FiberSnapshot::Active);

    for _ in 0..4 {
      let res = handle.call_service_bytes("svc", "ping", b"req").await.unwrap();
      assert_eq!(res, b"pong");
    }

    if with_observer {
      assert_eq!(observer.invocation_count(), 4);
      assert!(observer.total_fuel_consumed() > 0);
      assert!(observer.last_fuel_consumed() > 0);
    }

    no_obs_fiber.dispose().await.unwrap();
    fiber.dispose().await.unwrap();
  }
}

#[tokio::test]
async fn pooled_call_contended_permit_wait_completes_when_first_call_releases() {
  let ctx = Context::new();
  let entered = Arc::new(Notify::new());
  let release = Arc::new(Notify::new());
  let calls = Arc::new(AtomicUsize::new(0));

  let (en, rel, cnt) = (Arc::clone(&entered), Arc::clone(&release), Arc::clone(&calls));
  let gate = Arc::new(WasmRpcService::new("gate", move |_method, _payload| {
    let n = cnt.fetch_add(1, Ordering::AcqRel);
    let (en, rel) = (Arc::clone(&en), Arc::clone(&rel));
    Box::pin(async move {
      if n == 0 {
        en.notify_one();
        rel.notified().await;
      }
      Ok(Vec::new())
    })
  }));
  let dispose_svc = Arc::new(WasmRpcService::new_sync("disp", |_m, _p| Ok(Vec::new())));
  ctx.provide_named("gate", gate).unwrap();
  ctx.provide_named("disp", dispose_svc).unwrap();

  let limits = WasmResourceLimits { max_concurrent_instances: 1, max_call_duration: Some(Duration::from_secs(5)), ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits);
  let compiled = loader.compile_bytes_async("contended", build_gated_loop_plugin_wasm("gate", "disp", 1, b"done")).await.unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(compiled, Inject::from_names(["gate", "disp"]), Some(observer.clone()));
  let fiber = ctx.components().use_component(comp).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle recorded");

  let h1 = handle.clone();
  let first = tokio::spawn(async move { h1.call_service_bytes("svc", "run", b"1").await });
  entered.notified().await;

  let h2 = handle.clone();
  let second = tokio::spawn(async move { h2.call_service_bytes("svc", "run", b"2").await });
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  assert!(!second.is_finished(), "second call must wait for the single pool permit");

  release.notify_one();
  assert_eq!(first.await.unwrap().unwrap(), b"done");
  assert_eq!(second.await.unwrap().unwrap(), b"done");
  assert_eq!(calls.load(Ordering::Acquire), 2);
  assert_eq!(observer.invocation_count(), 2);

  fiber.dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn pooled_call_timeout_during_permit_wait_and_shared_deadline_across_acquire_and_exec() {
  let ctx = Context::new();
  let entered_first = Arc::new(Notify::new());
  let entered_second = Arc::new(Notify::new());
  let release_first = Arc::new(Notify::new());
  let release_second = Arc::new(Notify::new());
  let gate_calls = Arc::new(AtomicUsize::new(0));

  let (ef, es, rf, rs, gc) = (Arc::clone(&entered_first), Arc::clone(&entered_second), Arc::clone(&release_first), Arc::clone(&release_second), Arc::clone(&gate_calls));
  let gate = Arc::new(WasmRpcService::new("gate", move |_method, _payload| {
    let idx = gc.fetch_add(1, Ordering::AcqRel);
    let (ef, es, rf, rs) = (Arc::clone(&ef), Arc::clone(&es), Arc::clone(&rf), Arc::clone(&rs));
    Box::pin(async move {
      match idx {
        0 => {
          ef.notify_one();
          rf.notified().await;
        }
        1 => {
          es.notify_one();
          rs.notified().await;
        }
        _ => {}
      }
      Ok(Vec::new())
    })
  }));
  let dispose_svc = Arc::new(WasmRpcService::new_sync("disp", |_m, _p| Ok(Vec::new())));
  ctx.provide_named("gate", gate).unwrap();
  ctx.provide_named("disp", dispose_svc).unwrap();

  let timeout = Duration::from_millis(100);
  let limits = WasmResourceLimits { max_concurrent_instances: 1, max_call_duration: Some(timeout), epoch_tick_interval: None, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits);
  let compiled = loader.compile_bytes_async("timeout-shared", build_gated_loop_plugin_wasm("gate", "disp", 1, b"ok")).await.unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(compiled, Inject::from_names(["gate", "disp"]), Some(observer.clone()));
  let fiber = ctx.components().use_component(comp).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle recorded");

  // Part A: Timeout while waiting for permit.
  let h1 = handle.clone();
  let holder = tokio::spawn(async move { h1.call_service_bytes("svc", "hold", b"").await });
  entered_first.notified().await;

  let h_wait = handle.clone();
  let waiter = tokio::spawn(async move { h_wait.call_service_bytes("svc", "wait", b"").await });
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  tokio::time::advance(Duration::from_millis(101)).await;
  let wait_err = waiter.await.unwrap().expect_err("contended permit wait must time out");
  assert!(matches!(wait_err.trap_kind(), Some(WasmTrapKind::CallTimedOut { timeout: t }) if *t == timeout), "unexpected error: {wait_err:?}");
  // Holder also timed out at 101ms.
  let _ = holder.await.unwrap();

  // Part B: Shared deadline across contended acquire (60ms) + execution (remaining 40ms).
  gate_calls.store(0, Ordering::Release);
  let h_a = handle.clone();
  let call_a = tokio::spawn(async move { h_a.call_service_bytes("svc", "a", b"").await });
  entered_first.notified().await;

  let h_b = handle.clone();
  let call_b = tokio::spawn(async move { h_b.call_service_bytes("svc", "b", b"").await });
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }

  // Consume 60ms of call_b's 100ms budget waiting for the permit, then release call_a.
  tokio::time::advance(Duration::from_millis(60)).await;
  release_first.notify_one();
  assert_eq!(call_a.await.unwrap().unwrap(), b"ok");

  // call_b now acquires the permit and enters the second gate with ~40ms left.
  entered_second.notified().await;
  assert!(!call_b.is_finished(), "call_b must still be within its remaining 40ms budget");

  // Advancing 45ms (total 105ms > 100ms, but only 45ms of execution) must time out call_b,
  // proving the deadline was shared across acquire and execution rather than reset.
  let invocations_before = observer.invocation_count();
  tokio::time::advance(Duration::from_millis(45)).await;
  let b_err = call_b.await.unwrap().expect_err("call_b must time out on shared deadline");
  assert!(matches!(b_err.trap_kind(), Some(WasmTrapKind::CallTimedOut { timeout: t }) if *t == timeout), "unexpected error: {b_err:?}");
  assert_eq!(observer.invocation_count(), invocations_before + 1, "observer must record timed-out invocation");

  release_second.notify_waiters();
  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn pooled_call_disposal_cancels_contended_permit_wait_and_inflight_call() {
  let ctx = Context::new();
  let entered = Arc::new(Notify::new());
  let gate_released = Arc::new(AtomicBool::new(false));
  let never = Arc::new(Notify::new());

  let (en, gr, nv) = (Arc::clone(&entered), Arc::clone(&gate_released), Arc::clone(&never));
  let gate = Arc::new(WasmRpcService::new("gate", move |_method, _payload| {
    let (en, gr, nv) = (Arc::clone(&en), Arc::clone(&gr), Arc::clone(&nv));
    Box::pin(async move {
      en.notify_one();
      if !gr.load(Ordering::Acquire) {
        nv.notified().await;
      }
      Ok(Vec::new())
    })
  }));
  let dispose_svc = Arc::new(WasmRpcService::new_sync("disp", |_m, _p| Ok(Vec::new())));
  ctx.provide_named("gate", gate).unwrap();
  ctx.provide_named("disp", dispose_svc).unwrap();

  let limits = WasmResourceLimits { max_concurrent_instances: 1, max_call_duration: None, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits);
  let compiled = loader.compile_bytes_async("dispose-cancel", build_gated_loop_plugin_wasm("gate", "disp", 1, b"ok")).await.unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(compiled, Inject::from_names(["gate", "disp"]), Some(observer.clone()));
  let fiber = ctx.components().use_component(comp).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle recorded");

  let h1 = handle.clone();
  let inflight = tokio::spawn(async move { h1.call_service_bytes("svc", "inflight", b"").await });
  entered.notified().await;

  let h2 = handle.clone();
  let waiting = tokio::spawn(async move { h2.call_service_bytes("svc", "waiting", b"").await });
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  assert!(!inflight.is_finished());
  assert!(!waiting.is_finished());

  fiber.dispose().await.unwrap();

  let inflight_err = inflight.await.unwrap().expect_err("in-flight call must fail on dispose");
  assert!(inflight_err.to_string().contains("disposed"), "unexpected inflight error: {inflight_err}");

  let waiting_err = waiting.await.unwrap().expect_err("permit-waiting call must fail on dispose");
  assert!(waiting_err.to_string().contains("disposed"), "unexpected waiting error: {waiting_err}");

  let post_dispose_err = handle.call_service_bytes("svc", "after", b"").await.expect_err("post-dispose call must fail");
  assert!(post_dispose_err.to_string().contains("disposed"), "unexpected post-dispose error: {post_dispose_err}");

  gate_released.store(true, Ordering::Release);
  never.notify_waiters();
}

#[tokio::test]
async fn pooled_call_nested_and_reentrant_fiber_stack_tracks_inline_and_spilled_depths() {
  // Part A: max_concurrent_instances = 1 rejects depth 1 -> 2 and cleans up on error.
  {
    let ctx = Context::new();
    let observer = WasmPluginObserver::new();
    let obs_for_svc = observer.clone();
    let reenter = Arc::new(WasmRpcService::new("reenter", move |_method, payload| {
      let obs = obs_for_svc.clone();
      Box::pin(async move {
        let remaining = payload.first().copied().unwrap_or(0);
        if remaining == 0 {
          return Ok(vec![0]);
        }
        let handle = obs.latest_handle().expect("handle available");
        let next = handle.call_service("reenter", "step", vec![remaining - 1]).await.map_err(|e| e.to_string())?;
        Ok(vec![next[0] + 1])
      })
    }));
    ctx.provide_named("reenter", reenter).unwrap();

    let limits = WasmResourceLimits { max_concurrent_instances: 1, ..WasmResourceLimits::default() };
    let loader = permissive_loader(limits);
    let compiled = loader.compile_bytes_async("reenter-1", build_service_dispatch_plugin_wasm("reenter")).await.unwrap();
    let comp = loader.into_component_with_observer(compiled, Inject::from_names(["reenter"]), Some(observer.clone()));
    let fiber = ctx.components().use_component(comp).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().expect("handle recorded");

    // Depth 1 succeeds (remaining = 0 does not re-enter).
    assert_eq!(handle.call_service("reenter", "step", vec![0]).await.unwrap(), vec![0]);

    // Depth 2 hits re-entrancy cycle detection.
    let err = handle.call_service("reenter", "step", vec![1]).await.expect_err("depth 2 must trigger cycle detection");
    assert!(matches!(err, WasmHostError::Plugin { .. }) && err.to_string().contains("re-entrant call cycle detected"), "unexpected error: {err:?}");

    // Stack must be unwound cleanly after error so subsequent calls succeed.
    assert_eq!(handle.call_service("reenter", "step", vec![0]).await.unwrap(), vec![0]);
    fiber.dispose().await.unwrap();
  }

  // Part B: max_concurrent_instances = 10 exercises both inline (<= 8) and spilled (> 8) fiber stack frames.
  {
    let ctx = Context::new();
    let observer = WasmPluginObserver::new();
    let obs_for_svc = observer.clone();
    let reenter = Arc::new(WasmRpcService::new("reenter_deep", move |_method, payload| {
      let obs = obs_for_svc.clone();
      Box::pin(async move {
        let remaining = payload.first().copied().unwrap_or(0);
        if remaining == 0 {
          return Ok(vec![0]);
        }
        let handle = obs.latest_handle().expect("handle available");
        let next = handle.call_service("reenter_deep", "step", vec![remaining - 1]).await.map_err(|e| e.to_string())?;
        Ok(vec![next[0] + 1])
      })
    }));
    ctx.provide_named("reenter_deep", reenter).unwrap();

    let limits = WasmResourceLimits { max_concurrent_instances: 10, ..WasmResourceLimits::default() };
    let loader = permissive_loader(limits);
    let compiled = loader.compile_bytes_async("reenter-deep", build_service_dispatch_plugin_wasm("reenter_deep")).await.unwrap();
    let comp = loader.into_component_with_observer(compiled, Inject::from_names(["reenter_deep"]), Some(observer.clone()));
    let fiber = ctx.components().use_component(comp).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().expect("handle recorded");

    // 9 nested re-entries = 10 active frames total (spills beyond inline capacity 8) -> succeeds.
    assert_eq!(handle.call_service("reenter_deep", "step", vec![9]).await.unwrap(), vec![9]);

    // 10 nested re-entries = 11th call sees active_depth 10 >= 10 -> rejected.
    let err = handle.call_service("reenter_deep", "step", vec![10]).await.expect_err("depth 11 must trigger cycle detection");
    assert!(err.to_string().contains("re-entrant call cycle detected"), "unexpected error: {err:?}");

    // Subsequent call after spilled unwind succeeds cleanly.
    assert_eq!(handle.call_service("reenter_deep", "step", vec![0]).await.unwrap(), vec![0]);
    fiber.dispose().await.unwrap();
  }
}
