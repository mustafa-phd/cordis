use super::common;
use cordis_core::{
    Component, Context, CoreError, EffectOutput, EventOptions, FiberOptions, FiberSnapshot, Inject,
};
use cordis_package_wasm::{
    CancelTimerRequest, CancelTimerResponse, SERVICE_TIMER, ScheduleTimerRequest,
    ScheduleTimerResponse, WasmEvent, WasmEventEnvelope, WasmPluginConfig, WasmPluginLoader,
    WasmPluginObserver, WasmResourceLimits, WasmRpcCallerContext, WasmTrustPolicy, decode_postcard,
    encode_postcard, timer_rpc_service, timer_rpc_service_with_global_limit,
};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

async fn advance_virtual_time(duration: Duration) {
    tokio::time::advance(duration).await;
    tokio::task::yield_now().await;
}

#[tokio::test(start_paused = true)]
async fn timer_bridge_enforces_event_allowlist_for_empty_and_restricted_plugins() {
    let ctx = Context::new();
    let timer_svc = Arc::new(timer_rpc_service(ctx.clone()));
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

    advance_virtual_time(Duration::from_millis(50)).await;
    {
        let events = fired.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_name, "timer:allowed");
        assert_eq!(events[0].hops, 1);
    }

    fiber_res.dispose().await.unwrap();
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn timer_bridge_propagates_event_hops_and_terminates_recursive_timer_loop() {
    let ctx = Context::new();
    let timer_svc = Arc::new(timer_rpc_service(ctx.clone()));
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

    let wasm = common::build_timer_hop_loop_plugin_wasm_with_payload(
        "timer:loop",
        &encode_postcard(&hop1_req).unwrap(),
    );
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

    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::from_value(&hop1_req).unwrap()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    // Advance virtual time in steps so each 5ms hop fires, runs its async guest handler,
    // and schedules the next hop until the 4th attempt is rejected.
    for _ in 0..20 {
        advance_virtual_time(Duration::from_millis(10)).await;
        if !delivery_errors.lock().unwrap().is_empty() {
            break;
        }
    }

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
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn timer_bridge_enforces_quotas_min_interval_ownership_and_fiber_teardown() {
    let ctx = Context::new();
    let timer_svc = Arc::new(timer_rpc_service_with_global_limit(ctx.clone(), 100));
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

    // Advance virtual time past t1 (15ms one-shot) to fire and decrement plugin-a's quota.
    advance_virtual_time(Duration::from_millis(40)).await;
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

    // Advance virtual time past both deadlines: neither t2 nor t3 may fire after plugin-a's disposal.
    advance_virtual_time(Duration::from_millis(120)).await;
    assert_eq!(
        *fired.lock().unwrap(),
        vec!["timer:a".to_owned()],
        "disposed plugin's timers must be cancelled and never fire"
    );

    fiber_b.dispose().await.unwrap();
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn timer_bridge_schedules_utc_and_offset_cron_and_enforces_security() {
    use cordis_package_wasm::abi::{
        ConflictPolicy, NamedTimerKind, ScheduleCronRequest, ScheduleNamedTimerRequest,
    };

    let ctx = Context::new();
    let timer_svc = Arc::new(timer_rpc_service(ctx.clone()));
    ctx.provide_named(SERVICE_TIMER, Arc::clone(&timer_svc))
        .unwrap();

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

    // 1. Security checks: hop limit exceeded on schedule_cron and schedule_named.
    let limits = WasmResourceLimits {
        max_event_hops: 2,
        ..WasmResourceLimits::default()
    };
    let allowed = Arc::new(HashSet::from(["cron:tick".to_owned()]));
    let at_hop_limit = WasmRpcCallerContext::for_plugin(901, Arc::clone(&allowed), &limits)
        .with_active_event_hops(2);

    let cron_hop_err = timer_svc
        .call_with_context(
            &at_hop_limit,
            "schedule_cron",
            encode_postcard(&ScheduleCronRequest {
                expression: "* * * * * *".to_owned(),
                utc_offset_secs: 0,
                event_name: "cron:tick".to_owned(),
                payload: Vec::new(),
            })
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert!(
        cron_hop_err.contains("event hop limit exceeded"),
        "expected hop limit error on schedule_cron, got: {cron_hop_err}"
    );

    let named_hop_err = timer_svc
        .call_with_context(
            &at_hop_limit,
            "schedule_named",
            encode_postcard(&ScheduleNamedTimerRequest {
                name: "job".to_owned(),
                kind: NamedTimerKind::Cron {
                    expression: "* * * * * *".to_owned(),
                    utc_offset_secs: 0,
                },
                policy: ConflictPolicy::Reject,
                event_name: "cron:tick".to_owned(),
                payload: Vec::new(),
            })
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert!(
        named_hop_err.contains("event hop limit exceeded"),
        "expected hop limit error on schedule_named, got: {named_hop_err}"
    );

    // 2. Real WASM plugin: capability denial, invalid cron/offset rejection, and live UTC + offset cron firing.
    let wasm = common::build_service_dispatch_plugin_wasm(SERVICE_TIMER);
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["cron:utc", "cron:offset"]);
    let compiled = loader.compile_bytes("cron-plugin", &wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let fiber = ctx
        .components()
        .use_component_with(
            loader.into_component_with_observer(
                compiled,
                Inject::from([SERVICE_TIMER]),
                Some(observer.clone()),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().unwrap();

    // Disallowed event name is denied on schedule_cron.
    let denied = handle
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule_cron",
            &ScheduleCronRequest {
                expression: "* * * * * *".to_owned(),
                utc_offset_secs: 0,
                event_name: "cron:forbidden".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        denied.to_string().contains("capability denied"),
        "expected capability denial on schedule_cron, got: {denied}"
    );

    // Invalid cron expression is rejected.
    let invalid_expr = handle
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule_cron",
            &ScheduleCronRequest {
                expression: "not a cron".to_owned(),
                utc_offset_secs: 0,
                event_name: "cron:utc".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        invalid_expr.to_string().contains("invalid cron expression"),
        "expected invalid cron error, got: {invalid_expr}"
    );

    // Out-of-range UTC offset is rejected.
    let invalid_offset = handle
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule_cron",
            &ScheduleCronRequest {
                expression: "* * * * * *".to_owned(),
                utc_offset_secs: 99_999,
                event_name: "cron:offset".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        invalid_offset
            .to_string()
            .contains("invalid cron expression"),
        "expected invalid UTC offset error, got: {invalid_offset}"
    );

    // Schedule both a UTC 6-field cron and a fixed-offset (+08:00) 6-field cron.
    let utc_resp: ScheduleTimerResponse = handle
        .call_event_typed(
            "schedule_cron",
            &ScheduleCronRequest {
                expression: "* * * * * *".to_owned(),
                utc_offset_secs: 0,
                event_name: "cron:utc".to_owned(),
                payload: encode_postcard(&1u32).unwrap(),
            },
        )
        .await
        .unwrap();
    let offset_resp: ScheduleTimerResponse = handle
        .call_event_typed(
            "schedule_cron",
            &ScheduleCronRequest {
                expression: "* * * * * *".to_owned(),
                utc_offset_secs: 28_800,
                event_name: "cron:offset".to_owned(),
                payload: encode_postcard(&2u32).unwrap(),
            },
        )
        .await
        .unwrap();
    assert!(offset_resp.timer_id > utc_resp.timer_id);

    // Advance virtual time up to 2.5s for both cron jobs to emit at least once.
    let mut saw_utc = false;
    let mut saw_offset = false;
    for _ in 0..10 {
        advance_virtual_time(Duration::from_millis(250)).await;
        let events = fired.lock().unwrap();
        saw_utc = events
            .iter()
            .any(|e| e.event_name == "cron:utc" && e.hops == 1);
        saw_offset = events
            .iter()
            .any(|e| e.event_name == "cron:offset" && e.hops == 1);
        if saw_utc && saw_offset {
            break;
        }
    }
    assert!(saw_utc, "expected UTC cron job to emit WasmEvent");
    assert!(
        saw_offset,
        "expected fixed-offset cron job to emit WasmEvent"
    );

    // Disposing the plugin fiber must cancel both cron timers so no further ticks fire.
    fiber.dispose().await.unwrap();
    advance_virtual_time(Duration::from_millis(50)).await;
    let count_after_dispose = fired.lock().unwrap().len();
    advance_virtual_time(Duration::from_millis(1_150)).await;
    assert_eq!(
        fired.lock().unwrap().len(),
        count_after_dispose,
        "disposed plugin cron timers must not fire after fiber teardown"
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn timer_bridge_named_controls_isolation_conflict_policy_and_teardown() {
    use cordis_package_wasm::abi::{
        ConflictPolicy, GetNamedTimerResponse, ListNamedTimersResponse, NamedTimerKind,
        NamedTimerRequest, PauseNamedTimerResponse, ResumeNamedTimerResponse,
        ScheduleNamedTimerRequest,
    };

    let ctx = Context::new();
    let timer_svc_slot = Arc::new(Mutex::new(None));
    let timer_svc_slot_clone = Arc::clone(&timer_svc_slot);
    let bridge_comp = Component::new(move |bridge_ctx| {
        let svc = Arc::new(timer_rpc_service_with_global_limit(bridge_ctx.clone(), 4));
        *timer_svc_slot_clone.lock().unwrap() = Some(svc);
        Ok(EffectOutput::None)
    });
    let bridge_fiber = ctx.use_component(bridge_comp).unwrap();
    assert_eq!(bridge_fiber.settle().await, FiberSnapshot::Active);
    let timer_svc = timer_svc_slot.lock().unwrap().clone().unwrap();
    ctx.provide_named(SERVICE_TIMER, Arc::clone(&timer_svc))
        .unwrap();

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
    let loader = WasmPluginLoader::new(WasmResourceLimits {
        max_active_timers: 2,
        min_timer_interval_ms: 15,
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_events(["named:sync", "named:sync_v2", "named:cron", "named:b"]);

    let compiled_a = loader.compile_bytes("named-plugin-a", &wasm).unwrap();
    let compiled_b = loader.compile_bytes("named-plugin-b", &wasm).unwrap();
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

    // Empty name is rejected.
    let empty_err = handle_a
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: String::new(),
                kind: NamedTimerKind::Timeout { delay_ms: 50 },
                policy: ConflictPolicy::Reject,
                event_name: "named:sync".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        empty_err.to_string().contains("must not be empty"),
        "expected empty name rejection, got: {empty_err}"
    );

    // Named interval below min_timer_interval_ms (15ms) is rejected.
    let min_err = handle_a
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: "fast".to_owned(),
                kind: NamedTimerKind::Interval { delay_ms: 5 },
                policy: ConflictPolicy::Reject,
                event_name: "named:sync".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        min_err.to_string().contains("below minimum allowed"),
        "expected min interval rejection on named interval, got: {min_err}"
    );

    // Plugin A schedules 2 named timers (quota 2/2): a 20ms interval "sync" and a cron "nightly".
    let sync_t1: ScheduleTimerResponse = handle_a
        .call_event_typed(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: "sync".to_owned(),
                kind: NamedTimerKind::Interval { delay_ms: 20 },
                policy: ConflictPolicy::Reject,
                event_name: "named:sync".to_owned(),
                payload: encode_postcard(&"v1").unwrap(),
            },
        )
        .await
        .unwrap();
    let cron_t: ScheduleTimerResponse = handle_a
        .call_event_typed(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: "nightly".to_owned(),
                kind: NamedTimerKind::Cron {
                    expression: "0 0 3 * * *".to_owned(),
                    utc_offset_secs: 28_800,
                },
                policy: ConflictPolicy::Reject,
                event_name: "named:cron".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap();

    // Advance virtual time for "sync" to fire at least once, then inspect via get_named and list_named.
    advance_virtual_time(Duration::from_millis(55)).await;
    let info_resp: GetNamedTimerResponse = handle_a
        .call_event_typed(
            "get_named",
            &NamedTimerRequest {
                name: "sync".to_owned(),
            },
        )
        .await
        .unwrap();
    let info = info_resp.info.expect("sync timer should exist");
    assert_eq!(info.name, "sync");
    assert_eq!(info.timer_id, sync_t1.timer_id);
    assert_eq!(info.kind, NamedTimerKind::Interval { delay_ms: 20 });
    assert!(!info.paused);
    assert!(info.next_run_utc_ms.is_some());
    assert!(info.run_count >= 1);

    let list_a: ListNamedTimersResponse =
        handle_a.call_event_typed("list_named", &()).await.unwrap();
    let names_a: Vec<&str> = list_a.timers.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names_a, vec!["nightly", "sync"]);
    assert_eq!(list_a.timers[0].timer_id, cron_t.timer_id);
    assert_eq!(
        list_a.timers[0].kind,
        NamedTimerKind::Cron {
            expression: "0 0 3 * * *".to_owned(),
            utc_offset_secs: 28_800,
        }
    );

    // Pause "sync" and verify ticks stop firing.
    let paused: PauseNamedTimerResponse = handle_a
        .call_event_typed(
            "pause_named",
            &NamedTimerRequest {
                name: "sync".to_owned(),
            },
        )
        .await
        .unwrap();
    assert!(paused.paused);
    let paused_info: GetNamedTimerResponse = handle_a
        .call_event_typed(
            "get_named",
            &NamedTimerRequest {
                name: "sync".to_owned(),
            },
        )
        .await
        .unwrap();
    assert!(paused_info.info.unwrap().paused);

    advance_virtual_time(Duration::from_millis(25)).await;
    let count_while_paused = fired
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.event_name == "named:sync")
        .count();
    advance_virtual_time(Duration::from_millis(60)).await;
    assert_eq!(
        fired
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.event_name == "named:sync")
            .count(),
        count_while_paused,
        "paused named timer must not fire"
    );

    // Resume "sync" and verify ticks resume firing.
    let resumed: ResumeNamedTimerResponse = handle_a
        .call_event_typed(
            "resume_named",
            &NamedTimerRequest {
                name: "sync".to_owned(),
            },
        )
        .await
        .unwrap();
    assert!(resumed.resumed);
    advance_virtual_time(Duration::from_millis(55)).await;
    assert!(
        fired
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.event_name == "named:sync")
            .count()
            > count_while_paused,
        "resumed named timer must fire again"
    );

    // Cross-plugin isolation: Plugin B cannot inspect, pause, resume, or cancel Plugin A's "sync".
    let b_get: GetNamedTimerResponse = handle_b
        .call_event_typed(
            "get_named",
            &NamedTimerRequest {
                name: "sync".to_owned(),
            },
        )
        .await
        .unwrap();
    assert!(b_get.info.is_none());

    let b_pause: PauseNamedTimerResponse = handle_b
        .call_event_typed(
            "pause_named",
            &NamedTimerRequest {
                name: "sync".to_owned(),
            },
        )
        .await
        .unwrap();
    assert!(!b_pause.paused);

    let b_resume: ResumeNamedTimerResponse = handle_b
        .call_event_typed(
            "resume_named",
            &NamedTimerRequest {
                name: "sync".to_owned(),
            },
        )
        .await
        .unwrap();
    assert!(!b_resume.resumed);

    let b_cancel: CancelTimerResponse = handle_b
        .call_event_typed(
            "cancel_named",
            &NamedTimerRequest {
                name: "sync".to_owned(),
            },
        )
        .await
        .unwrap();
    assert!(!b_cancel.cancelled);

    let b_list_empty: ListNamedTimersResponse =
        handle_b.call_event_typed("list_named", &()).await.unwrap();
    assert!(b_list_empty.timers.is_empty());

    // Plugin B can register its own "sync" timer without colliding with Plugin A.
    let b_sync: ScheduleTimerResponse = handle_b
        .call_event_typed(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: "sync".to_owned(),
                kind: NamedTimerKind::Timeout { delay_ms: 60_000 },
                policy: ConflictPolicy::Reject,
                event_name: "named:b".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert!(b_sync.timer_id > cron_t.timer_id);

    // ConflictPolicy::Reject rejects duplicate name for Plugin A.
    let dup_err = handle_a
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: "sync".to_owned(),
                kind: NamedTimerKind::Interval { delay_ms: 25 },
                policy: ConflictPolicy::Reject,
                event_name: "named:sync_v2".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        dup_err.to_string().contains("already exists"),
        "expected duplicate name rejection, got: {dup_err}"
    );

    // ConflictPolicy::Replace replaces Plugin A's "sync" even while at 2/2 quota, disposing the old handle.
    let sync_t2: ScheduleTimerResponse = handle_a
        .call_event_typed(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: "sync".to_owned(),
                kind: NamedTimerKind::Interval { delay_ms: 20 },
                policy: ConflictPolicy::Replace,
                event_name: "named:sync_v2".to_owned(),
                payload: encode_postcard(&"v2").unwrap(),
            },
        )
        .await
        .unwrap();
    assert!(sync_t2.timer_id > sync_t1.timer_id);

    // Verify old "named:sync" stops firing and new "named:sync_v2" fires, while quota remains 2/2.
    advance_virtual_time(Duration::from_millis(25)).await;
    let v1_after_replace = fired
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.event_name == "named:sync")
        .count();
    advance_virtual_time(Duration::from_millis(55)).await;
    assert_eq!(
        fired
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.event_name == "named:sync")
            .count(),
        v1_after_replace,
        "replaced timer handle must be disposed and never fire again"
    );
    assert!(
        fired
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.event_name == "named:sync_v2"),
        "replacement timer must fire"
    );

    // Per-plugin quota (2/2) still blocks adding a 3rd distinct named timer.
    let quota_err = handle_a
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: "third".to_owned(),
                kind: NamedTimerKind::Timeout { delay_ms: 500 },
                policy: ConflictPolicy::Reject,
                event_name: "named:sync_v2".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        quota_err.to_string().contains("timer limit exceeded"),
        "expected per-plugin quota rejection, got: {quota_err}"
    );

    // Cancelling "nightly" via cancel_named frees a quota slot.
    let cancel_nightly: CancelTimerResponse = handle_a
        .call_event_typed(
            "cancel_named",
            &NamedTimerRequest {
                name: "nightly".to_owned(),
            },
        )
        .await
        .unwrap();
    assert!(cancel_nightly.cancelled);

    // Now Plugin A can schedule a new named timer in the freed slot.
    let third: ScheduleTimerResponse = handle_a
        .call_event_typed(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: "third".to_owned(),
                kind: NamedTimerKind::Timeout { delay_ms: 80 },
                policy: ConflictPolicy::Reject,
                event_name: "named:cron".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert!(third.timer_id > sync_t2.timer_id);

    // Disposing fiber_a cancels both remaining named timers ("sync" and "third") and frees global quota.
    fiber_a.dispose().await.unwrap();
    advance_virtual_time(Duration::from_millis(25)).await;
    let v2_after_dispose = fired
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.event_name == "named:sync_v2")
        .count();
    advance_virtual_time(Duration::from_millis(100)).await;
    assert_eq!(
        fired
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.event_name == "named:sync_v2")
            .count(),
        v2_after_dispose,
        "disposed plugin named interval must not fire"
    );
    assert!(
        !fired
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.event_name == "named:cron"),
        "disposed plugin named timeout must not fire"
    );

    // Plugin B's own "sync" timer is still intact after Plugin A's disposal.
    let b_get_after: GetNamedTimerResponse = handle_b
        .call_event_typed(
            "get_named",
            &NamedTimerRequest {
                name: "sync".to_owned(),
            },
        )
        .await
        .unwrap();
    assert_eq!(b_get_after.info.unwrap().timer_id, b_sync.timer_id);

    // Cancelling a named timer by timer_id via "cancel" also removes it from named registry.
    let cancel_by_id: CancelTimerResponse = handle_b
        .call_event_typed(
            "cancel",
            &CancelTimerRequest {
                timer_id: b_sync.timer_id,
            },
        )
        .await
        .unwrap();
    assert!(cancel_by_id.cancelled);
    let b_list_final: ListNamedTimersResponse =
        handle_b.call_event_typed("list_named", &()).await.unwrap();
    assert!(b_list_final.timers.is_empty());

    // Disposing the timer bridge fiber rejects subsequent schedule_cron / schedule_named calls.
    bridge_fiber.dispose().await.unwrap();
    let disposed_err = handle_b
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: "after-dispose".to_owned(),
                kind: NamedTimerKind::Timeout { delay_ms: 50 },
                policy: ConflictPolicy::Reject,
                event_name: "named:b".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        disposed_err
            .to_string()
            .contains("timer scope has been disposed"),
        "expected disposed scope error, got: {disposed_err}"
    );

    fiber_b.dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn timer_bridge_paused_named_timeout_expiry_frees_name_and_quotas() {
    use cordis_package_wasm::abi::{
        ConflictPolicy, NamedTimerKind, NamedTimerRequest, PauseNamedTimerResponse,
        ScheduleNamedTimerRequest,
    };

    let ctx = Context::new();
    let timer_svc = Arc::new(timer_rpc_service_with_global_limit(ctx.clone(), 2));
    ctx.provide_named(SERVICE_TIMER, Arc::clone(&timer_svc))
        .unwrap();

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
    let loader = WasmPluginLoader::new(WasmResourceLimits {
        max_active_timers: 1,
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_events(["named:paused", "named:reused", "named:hold", "named:global"]);

    let compiled_a = loader.compile_bytes("paused-plugin-a", &wasm).unwrap();
    let compiled_b = loader.compile_bytes("paused-plugin-b", &wasm).unwrap();
    let compiled_c = loader.compile_bytes("paused-plugin-c", &wasm).unwrap();
    let obs_a = WasmPluginObserver::new();
    let obs_b = WasmPluginObserver::new();
    let obs_c = WasmPluginObserver::new();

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
    let fiber_c = ctx
        .components()
        .use_component_with(
            loader.into_component_with_observer(
                compiled_c,
                Inject::from([SERVICE_TIMER]),
                Some(obs_c.clone()),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();

    assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
    assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);
    assert_eq!(fiber_c.settle().await, FiberSnapshot::Active);

    let handle_a = obs_a.latest_handle().unwrap();
    let handle_b = obs_b.latest_handle().unwrap();
    let handle_c = obs_c.latest_handle().unwrap();

    // Plugin A schedules a named one-shot timeout (A: 1/1, global: 1/2) and immediately pauses it.
    let first: ScheduleTimerResponse = handle_a
        .call_event_typed(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: "once".to_owned(),
                kind: NamedTimerKind::Timeout { delay_ms: 40 },
                policy: ConflictPolicy::Reject,
                event_name: "named:paused".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap();
    let pause_resp: PauseNamedTimerResponse = handle_a
        .call_event_typed(
            "pause_named",
            &NamedTimerRequest {
                name: "once".to_owned(),
            },
        )
        .await
        .unwrap();
    assert!(pause_resp.paused);

    // Plugin B fills the remaining global slot (B: 1/1, global: 2/2).
    let _hold: ScheduleTimerResponse = handle_b
        .call_event_typed(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: "hold".to_owned(),
                kind: NamedTimerKind::Timeout { delay_ms: 60_000 },
                policy: ConflictPolicy::Reject,
                event_name: "named:hold".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap();

    // While "once" is still pending, duplicate name, per-plugin quota, and global quota are enforced.
    let dup_err = handle_a
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: "once".to_owned(),
                kind: NamedTimerKind::Timeout { delay_ms: 40 },
                policy: ConflictPolicy::Reject,
                event_name: "named:paused".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        dup_err.to_string().contains("already exists"),
        "expected duplicate name rejection while pending, got: {dup_err}"
    );

    let per_plugin_err = handle_a
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: "other".to_owned(),
                kind: NamedTimerKind::Timeout { delay_ms: 40 },
                policy: ConflictPolicy::Reject,
                event_name: "named:paused".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        per_plugin_err.to_string().contains("timer limit exceeded"),
        "expected per-plugin quota rejection while pending, got: {per_plugin_err}"
    );

    let global_err = handle_c
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: "blocked".to_owned(),
                kind: NamedTimerKind::Timeout { delay_ms: 60_000 },
                policy: ConflictPolicy::Reject,
                event_name: "named:global".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        global_err
            .to_string()
            .contains("global max 2 active timers reached"),
        "expected global quota rejection while pending, got: {global_err}"
    );

    // Advance virtual time past "once"'s deadline while paused: it must not fire, and must free its slots
    // automatically without calling get_named or list_named.
    advance_virtual_time(Duration::from_millis(100)).await;
    assert!(
        fired.lock().unwrap().is_empty(),
        "expired paused named timeout must not emit WasmEvent"
    );

    // 1. Global quota slot was freed automatically: Plugin C can now schedule without any pruning RPC.
    let c_timer: ScheduleTimerResponse = handle_c
        .call_event_typed(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: "global-slot".to_owned(),
                kind: NamedTimerKind::Timeout { delay_ms: 60_000 },
                policy: ConflictPolicy::Reject,
                event_name: "named:global".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap();
    let cancel_c: CancelTimerResponse = handle_c
        .call_event_typed(
            "cancel_named",
            &NamedTimerRequest {
                name: "global-slot".to_owned(),
            },
        )
        .await
        .unwrap();
    assert!(cancel_c.cancelled);
    assert!(c_timer.timer_id > first.timer_id);

    // 2. ConflictPolicy::Reject name reservation and per-plugin quota were freed automatically:
    //    Plugin A can re-schedule the same name "once" with ConflictPolicy::Reject.
    let second: ScheduleTimerResponse = handle_a
        .call_event_typed(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: "once".to_owned(),
                kind: NamedTimerKind::Timeout { delay_ms: 40 },
                policy: ConflictPolicy::Reject,
                event_name: "named:paused".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert!(second.timer_id > c_timer.timer_id);

    // Pause "once" a second time and let it expire, then verify Plugin A can schedule a distinct name
    // without calling get_named or list_named (proving per-plugin quota is freed independently).
    let pause_second: PauseNamedTimerResponse = handle_a
        .call_event_typed(
            "pause_named",
            &NamedTimerRequest {
                name: "once".to_owned(),
            },
        )
        .await
        .unwrap();
    assert!(pause_second.paused);

    advance_virtual_time(Duration::from_millis(100)).await;
    assert!(
        fired.lock().unwrap().is_empty(),
        "second expired paused named timeout must not emit WasmEvent"
    );

    let reused: ScheduleTimerResponse = handle_a
        .call_event_typed(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: "fresh".to_owned(),
                kind: NamedTimerKind::Timeout { delay_ms: 30 },
                policy: ConflictPolicy::Reject,
                event_name: "named:reused".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert!(reused.timer_id > second.timer_id);

    // Unpaused named one-shot timeout fires normally and frees its name and quota.
    advance_virtual_time(Duration::from_millis(80)).await;
    {
        let events = fired.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_name, "named:reused");
    }

    let after_fire: ScheduleTimerResponse = handle_a
        .call_event_typed(
            "schedule_named",
            &ScheduleNamedTimerRequest {
                name: "fresh".to_owned(),
                kind: NamedTimerKind::Timeout { delay_ms: 60_000 },
                policy: ConflictPolicy::Reject,
                event_name: "named:reused".to_owned(),
                payload: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert!(after_fire.timer_id > reused.timer_id);

    fiber_a.dispose().await.unwrap();
    fiber_b.dispose().await.unwrap();
    fiber_c.dispose().await.unwrap();
    ctx.fiber().dispose().await.unwrap();
}
