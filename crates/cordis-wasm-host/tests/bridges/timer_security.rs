use super::common;
use cordis_core::{Context, CoreError, EventOptions, FiberOptions, FiberSnapshot, Inject};
use cordis_timer::CancellationScope;
use cordis_wasm_host::{
    CancelTimerRequest, CancelTimerResponse, SERVICE_TIMER, ScheduleTimerRequest,
    ScheduleTimerResponse, WasmEvent, WasmEventEnvelope, WasmPluginConfig, WasmPluginLoader,
    WasmPluginObserver, WasmResourceLimits, WasmRpcCallerContext, WasmTrustPolicy, decode_postcard,
    encode_postcard, timer_rpc_service, timer_rpc_service_with_global_limit,
};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[tokio::test]
async fn timer_bridge_enforces_event_allowlist_for_empty_and_restricted_plugins() {
    let ctx = Context::new();
    let scope = CancellationScope::new();
    let timer_svc = Arc::new(timer_rpc_service(scope.clone(), ctx.clone()));
    ctx.provide_named(SERVICE_TIMER, timer_svc).unwrap();

    let fired = Arc::new(Mutex::new(Vec::<WasmEventEnvelope>::new()));
    let fired_clone = Arc::clone(&fired);
    let _sub = ctx
        .events()
        .on::<WasmEvent, _>(
            move |env| {
                fired_clone.lock().unwrap().push(env.clone());
                Ok::<(), CoreError>(())
            },
            EventOptions::default(),
        )
        .unwrap();

    let wasm = common::build_service_dispatch_plugin_wasm(SERVICE_TIMER);

    // 1. Plugin with empty allowed_events cannot schedule any timer event.
    let empty_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled_empty = empty_loader.compile_bytes("timer-empty", &wasm).unwrap();
    let obs_empty = WasmPluginObserver::new();
    let comp_empty = empty_loader.into_component_with_observer(
        compiled_empty,
        Inject::from([SERVICE_TIMER]),
        Some(obs_empty.clone()),
    );
    let fiber_empty = ctx
        .components()
        .use_component_with(
            comp_empty,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_empty.settle().await, FiberSnapshot::Active);
    let err = obs_empty
        .latest_handle()
        .unwrap()
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule",
            &ScheduleTimerRequest {
                delay_ms: 5,
                event_name: "secret:admin".to_owned(),
                payload: Vec::new(),
                repeat: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("capability denied"),
        "expected event capability denial for empty allowlist, got: {err}"
    );
    fiber_empty.dispose().await.unwrap();

    // 2. Plugin with restricted allowlist can schedule allowed events only.
    let restricted_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["timer:allowed"]);
    let compiled_res = restricted_loader
        .compile_bytes("timer-restricted", &wasm)
        .unwrap();
    let obs_res = WasmPluginObserver::new();
    let comp_res = restricted_loader.into_component_with_observer(
        compiled_res,
        Inject::from([SERVICE_TIMER]),
        Some(obs_res.clone()),
    );
    let fiber_res = ctx
        .components()
        .use_component_with(
            comp_res,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_res.settle().await, FiberSnapshot::Active);
    let handle_res = obs_res.latest_handle().unwrap();

    let denied_err = handle_res
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule",
            &ScheduleTimerRequest {
                delay_ms: 5,
                event_name: "timer:forbidden".to_owned(),
                payload: Vec::new(),
                repeat: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        denied_err.to_string().contains("capability denied"),
        "expected event capability denial for disallowed event, got: {denied_err}"
    );

    handle_res
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule",
            &ScheduleTimerRequest {
                delay_ms: 10,
                event_name: "timer:allowed".to_owned(),
                payload: b"ok".to_vec(),
                repeat: false,
            },
        )
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(50)).await;
    {
        let events = fired.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_name, "timer:allowed");
        assert_eq!(events[0].hops, 1);
    }

    fiber_res.dispose().await.unwrap();
    scope.dispose();
}

#[tokio::test]
async fn timer_bridge_propagates_event_hops_and_terminates_recursive_timer_loop() {
    let ctx = Context::new();
    let scope = CancellationScope::new();
    let timer_svc = Arc::new(timer_rpc_service(scope.clone(), ctx.clone()));
    ctx.provide_named(SERVICE_TIMER, Arc::clone(&timer_svc))
        .unwrap();

    // 1. Unit check: hop limit enforced directly on timer_svc::call_with_context.
    let limits = WasmResourceLimits {
        max_event_hops: 3,
        ..WasmResourceLimits::default()
    };
    let allowed = Arc::new(HashSet::from(["timer:loop".to_owned()]));
    let at_limit_caller = WasmRpcCallerContext::for_plugin(77, Arc::clone(&allowed), &limits)
        .with_active_event_hops(3);
    let req_bytes = encode_postcard(&ScheduleTimerRequest {
        delay_ms: 5,
        event_name: "timer:loop".to_owned(),
        payload: Vec::new(),
        repeat: false,
    })
    .unwrap();
    let hop_err = timer_svc
        .call_with_context(&at_limit_caller, "schedule", req_bytes)
        .await
        .unwrap_err();
    assert!(
        hop_err.contains("event hop limit exceeded"),
        "expected hop limit error, got: {hop_err}"
    );

    // 2. Real WASM Component Model plugin running recursive timer -> event -> timer loop.
    let observed_hops = Arc::new(Mutex::new(Vec::<u8>::new()));
    let observed_hops_clone = Arc::clone(&observed_hops);
    let _sub = ctx
        .events()
        .on::<WasmEvent, _>(
            move |env| {
                if env.event_name == "timer:loop" {
                    observed_hops_clone.lock().unwrap().push(env.hops);
                }
                Ok::<(), CoreError>(())
            },
            EventOptions::default(),
        )
        .unwrap();

    let delivery_errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let delivery_errors_clone = Arc::clone(&delivery_errors);
    let observer = WasmPluginObserver::new().with_on_error(move |err| {
        delivery_errors_clone.lock().unwrap().push(err.to_string());
    });

    let wasm = common::build_timer_hop_loop_plugin_wasm("timer:loop");
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["timer:loop"]);
    let compiled = loader.compile_bytes("timer-hop-loop", &wasm).unwrap();
    let comp = loader.into_component_with_observer(
        compiled,
        Inject::from([SERVICE_TIMER]),
        Some(observer.clone()),
    );

    // Build nested payloads so each hop schedules the next timer with a valid ScheduleTimerRequest.
    let hop4_req = encode_postcard(&ScheduleTimerRequest {
        delay_ms: 5,
        event_name: "timer:loop".to_owned(),
        payload: Vec::new(),
        repeat: false,
    })
    .unwrap();
    let hop3_req = encode_postcard(&ScheduleTimerRequest {
        delay_ms: 5,
        event_name: "timer:loop".to_owned(),
        payload: hop4_req,
        repeat: false,
    })
    .unwrap();
    let hop2_req = encode_postcard(&ScheduleTimerRequest {
        delay_ms: 5,
        event_name: "timer:loop".to_owned(),
        payload: hop3_req,
        repeat: false,
    })
    .unwrap();
    let hop1_req = ScheduleTimerRequest {
        delay_ms: 5,
        event_name: "timer:loop".to_owned(),
        payload: hop2_req,
        repeat: false,
    };

    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::from_value(&hop1_req).unwrap()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    // Wait for the 3 hops to fire and the 4th attempt to be rejected.
    tokio::time::sleep(Duration::from_millis(120)).await;

    assert_eq!(
        *observed_hops.lock().unwrap(),
        vec![1, 2, 3],
        "emitted timer events must carry strictly incrementing hops (never 0)"
    );
    {
        let errs = delivery_errors.lock().unwrap();
        assert!(
            errs.iter().any(|e| e.contains("event hop limit exceeded")),
            "expected recursive timer loop to terminate with hop limit error, got: {errs:?}"
        );
    }

    fiber.dispose().await.unwrap();
    scope.dispose();
}

#[tokio::test]
async fn timer_bridge_enforces_quotas_min_interval_ownership_and_fiber_teardown() {
    let ctx = Context::new();
    let scope = CancellationScope::new();
    let timer_svc = Arc::new(timer_rpc_service_with_global_limit(
        scope.clone(),
        ctx.clone(),
        100,
    ));
    ctx.provide_named(SERVICE_TIMER, Arc::clone(&timer_svc))
        .unwrap();

    // 1. Unit test: scheduling 300 timers hits the default per-plugin cap (64).
    let default_limits = WasmResourceLimits::default();
    let allowed = Arc::new(HashSet::from(["timer:tick".to_owned()]));
    let caller_quota = WasmRpcCallerContext::for_plugin(501, Arc::clone(&allowed), &default_limits);
    let mut scheduled_ids = Vec::new();
    let mut hit_cap = false;
    for _ in 0..300 {
        let req = encode_postcard(&ScheduleTimerRequest {
            delay_ms: 60_000,
            event_name: "timer:tick".to_owned(),
            payload: Vec::new(),
            repeat: false,
        })
        .unwrap();
        match timer_svc
            .call_with_context(&caller_quota, "schedule", req)
            .await
        {
            Ok(bytes) => {
                let resp: ScheduleTimerResponse = decode_postcard(&bytes).unwrap();
                scheduled_ids.push(resp.timer_id);
            }
            Err(err) => {
                assert!(
                    err.contains("timer limit exceeded"),
                    "expected timer limit error, got: {err}"
                );
                hit_cap = true;
                break;
            }
        }
    }
    assert!(
        hit_cap,
        "expected scheduling 300 timers to hit active timer cap"
    );
    assert_eq!(scheduled_ids.len(), default_limits.max_active_timers);

    // 2. Unit test: 0ms repeating interval is rejected.
    let zero_interval = encode_postcard(&ScheduleTimerRequest {
        delay_ms: 0,
        event_name: "timer:tick".to_owned(),
        payload: Vec::new(),
        repeat: true,
    })
    .unwrap();
    let interval_err = timer_svc
        .call_with_context(&caller_quota, "schedule", zero_interval)
        .await
        .unwrap_err();
    assert!(
        interval_err.contains("below minimum allowed"),
        "expected 0ms interval rejection, got: {interval_err}"
    );

    // Cancel all 64 unit-test timers to free global quota.
    for timer_id in scheduled_ids {
        let cancel_bytes = timer_svc
            .call_with_context(
                &caller_quota,
                "cancel",
                encode_postcard(&CancelTimerRequest { timer_id }).unwrap(),
            )
            .await
            .unwrap();
        let resp: CancelTimerResponse = decode_postcard(&cancel_bytes).unwrap();
        assert!(resp.cancelled);
    }

    // 3. Real WASM Component Model plugins: cross-plugin cancel rejection + one-shot quota
    //    decrement + automatic cancellation on fiber disposal.
    let fired = Arc::new(Mutex::new(Vec::<String>::new()));
    let fired_clone = Arc::clone(&fired);
    let _sub = ctx
        .events()
        .on::<WasmEvent, _>(
            move |env| {
                fired_clone.lock().unwrap().push(env.event_name.clone());
                Ok::<(), CoreError>(())
            },
            EventOptions::default(),
        )
        .unwrap();

    let wasm = common::build_service_dispatch_plugin_wasm(SERVICE_TIMER);
    let loader = WasmPluginLoader::new(WasmResourceLimits {
        max_active_timers: 2,
        min_timer_interval_ms: 15,
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_events(["timer:a", "timer:leaked"]);

    let compiled_a = loader.compile_bytes("timer-plugin-a", &wasm).unwrap();
    let compiled_b = loader.compile_bytes("timer-plugin-b", &wasm).unwrap();
    let obs_a = WasmPluginObserver::new();
    let obs_b = WasmPluginObserver::new();
    let fiber_a = ctx
        .components()
        .use_component_with(
            loader.into_component_with_observer(
                compiled_a,
                Inject::from([SERVICE_TIMER]),
                Some(obs_a.clone()),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    let fiber_b = ctx
        .components()
        .use_component_with(
            loader.into_component_with_observer(
                compiled_b,
                Inject::from([SERVICE_TIMER]),
                Some(obs_b.clone()),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
    assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

    let handle_a = obs_a.latest_handle().unwrap();
    let handle_b = obs_b.latest_handle().unwrap();

    // plugin-a schedules a short one-shot timer (quota 1/2) and a longer timer (quota 2/2).
    let t1: ScheduleTimerResponse = handle_a
        .call_event_typed(
            "schedule",
            &ScheduleTimerRequest {
                delay_ms: 15,
                event_name: "timer:a".to_owned(),
                payload: Vec::new(),
                repeat: false,
            },
        )
        .await
        .unwrap();
    let t2: ScheduleTimerResponse = handle_a
        .call_event_typed(
            "schedule",
            &ScheduleTimerRequest {
                delay_ms: 60,
                event_name: "timer:leaked".to_owned(),
                payload: Vec::new(),
                repeat: true,
            },
        )
        .await
        .unwrap();

    // 3rd timer while 2 are active is rejected.
    let cap_err = handle_a
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule",
            &ScheduleTimerRequest {
                delay_ms: 50,
                event_name: "timer:a".to_owned(),
                payload: Vec::new(),
                repeat: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        cap_err.to_string().contains("timer limit exceeded"),
        "expected per-plugin timer cap, got: {cap_err}"
    );

    // Repeating interval below min_timer_interval_ms (15ms) is rejected from WASM plugin.
    let min_err = handle_b
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule",
            &ScheduleTimerRequest {
                delay_ms: 0,
                event_name: "timer:a".to_owned(),
                payload: Vec::new(),
                repeat: true,
            },
        )
        .await
        .unwrap_err();
    assert!(
        min_err.to_string().contains("below minimum allowed"),
        "expected min interval error, got: {min_err}"
    );

    // Cross-plugin cancel: plugin-b cannot cancel plugin-a's timer.
    let cancel_err = handle_b
        .call_event_typed::<_, CancelTimerResponse>(
            "cancel",
            &CancelTimerRequest {
                timer_id: t1.timer_id,
            },
        )
        .await
        .unwrap_err();
    assert!(
        cancel_err.to_string().contains("permission denied"),
        "expected cross-plugin timer cancel rejection, got: {cancel_err}"
    );

    // Wait for t1 (15ms one-shot) to fire and decrement plugin-a's quota.
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(*fired.lock().unwrap(), vec!["timer:a".to_owned()]);

    // Now plugin-a can schedule another timer because t1 freed its slot.
    let t3: ScheduleTimerResponse = handle_a
        .call_event_typed(
            "schedule",
            &ScheduleTimerRequest {
                delay_ms: 50,
                event_name: "timer:leaked".to_owned(),
                payload: Vec::new(),
                repeat: false,
            },
        )
        .await
        .unwrap();
    assert!(t3.timer_id > t2.timer_id);

    // Dispose plugin-a's fiber BEFORE t2 (60ms interval) and t3 (50ms timeout) fire.
    fiber_a.dispose().await.unwrap();

    // Wait past both deadlines: neither t2 nor t3 may fire after plugin-a's disposal.
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        *fired.lock().unwrap(),
        vec!["timer:a".to_owned()],
        "disposed plugin's timers must be cancelled and never fire"
    );

    fiber_b.dispose().await.unwrap();
    scope.dispose();
}
