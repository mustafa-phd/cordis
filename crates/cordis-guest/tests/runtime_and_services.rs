#![cfg(feature = "runtime")]

use cordis_guest::codec::encode;
use cordis_guest::services::kv::{
    KvDeleteRequest, KvDeleteRequestRef, KvExistsRequest, KvExistsRequestRef, KvGetRequest,
    KvGetRequestRef, KvListKeysPrefixRequest, KvListKeysPrefixRequestRef, KvListKeysRequest,
    KvListKeysRequestRef, KvSetRequest, KvSetRequestRef,
};
use cordis_guest::services::server::{RegisterRouteRequest, RegisterRouteRequestRef};
use cordis_guest::services::ssr::{
    RegisterHeadHookRequest, RegisterHeadHookRequestRef, RegisterSlotProviderRequest,
    RegisterSlotProviderRequestRef, RenderFragmentRequest, RenderFragmentRequestRef,
    RenderTemplateRequest, RenderTemplateRequestRef, SlotProviderSource, SlotProviderSourceRef,
};

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn encode_scratch_shrinks_when_growing_above_4_kib() {
    use cordis_guest::runtime::{
        ENCODE_SCRATCH_INITIAL_CAPACITY, ENCODE_SCRATCH_MAX_RETAINED_CAPACITY, call_service, emit,
        encode_scratch_capacity,
    };
    use cordis_guest::testing::TestHarness;

    let harness = TestHarness::new();

    // Initial small emit allocates and retains the scratch buffer.
    emit("small:event", &42u32).unwrap();
    let small_cap = encode_scratch_capacity().expect("scratch buffer retained");
    assert!(small_cap >= ENCODE_SCRATCH_INITIAL_CAPACITY);
    assert!(small_cap <= ENCODE_SCRATCH_MAX_RETAINED_CAPACITY);

    // Oversized (> 4 KiB) emit succeeds and shrinks the retained scratch buffer back <= 4 KiB.
    let large_payload = vec![0xABu8; 16 * 1024];
    emit("large:event", &large_payload).unwrap();
    let shrunk_cap = encode_scratch_capacity().expect("scratch buffer retained");
    assert!(
        shrunk_cap <= ENCODE_SCRATCH_MAX_RETAINED_CAPACITY,
        "expected scratch capacity <= {ENCODE_SCRATCH_MAX_RETAINED_CAPACITY}, got {shrunk_cap}"
    );
    let emitted: Vec<Vec<u8>> = harness.emitted_events_typed("large:event").unwrap();
    assert_eq!(emitted, vec![large_payload.clone()]);

    // Same shrinkage guarantee holds for call_service.
    harness.mock_service_typed::<Vec<u8>, usize, _>("blob", "len", |bytes| Ok(bytes.len()));
    let len: usize = call_service("blob", "len", &large_payload).unwrap();
    assert_eq!(len, 16 * 1024);
    let shrunk_after_rpc = encode_scratch_capacity().expect("scratch buffer retained");
    assert!(
        shrunk_after_rpc <= ENCODE_SCRATCH_MAX_RETAINED_CAPACITY,
        "expected scratch capacity <= {ENCODE_SCRATCH_MAX_RETAINED_CAPACITY}, got {shrunk_after_rpc}"
    );

    // Subsequent small emit continues to work cleanly.
    emit("small:after", &"ok").unwrap();
    let after: Vec<String> = harness.emitted_events_typed("small:after").unwrap();
    assert_eq!(after, vec!["ok".to_string()]);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn dispatch_ids_scratch_restores_after_multi_handler_and_error() {
    use cordis_guest::runtime::{dispatch_ids_scratch_capacity, on, on_reply};
    use cordis_guest::testing::TestHarness;

    let harness = TestHarness::new();

    on("multi", |_: ()| {}).unwrap();
    on("multi", |_: ()| {}).unwrap();
    harness.dispatch_event_typed("multi", &()).unwrap();
    let cap = dispatch_ids_scratch_capacity();
    assert!(cap >= 2);

    on_reply::<(), (), _>("failing", |_| Err("boom".to_string())).unwrap();
    on("failing", |_: ()| {}).unwrap();
    let err = harness.dispatch_event_typed("failing", &()).unwrap_err();
    assert_eq!(err, "boom");
    let cap_after_err = dispatch_ids_scratch_capacity();
    assert!(cap_after_err >= 2);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn ssr_template_and_slot_provider_postcard_helpers_round_trip() {
    use cordis_guest::services::{SERVICE_SSR, ssr};
    use cordis_guest::testing::TestHarness;

    let harness = TestHarness::new();

    harness.mock_service_typed::<ssr::RenderTemplateRequest, ssr::RenderTemplateResponse, _>(
        SERVICE_SSR,
        "render_template",
        |req| {
            let title: String = cordis_guest::codec::decode(&req.props).unwrap();
            Ok(ssr::RenderTemplateResponse {
                html: format!("<h1>{}:{title}</h1>", req.template_id),
            })
        },
    );
    let rendered = ssr::render_template("pages/home.astro", &"Cordis").unwrap();
    assert_eq!(rendered.html, "<h1>pages/home.astro:Cordis</h1>");

    harness.mock_service_typed::<
        ssr::RegisterSlotProviderRequest,
        ssr::RegisterSlotProviderResponse,
        _,
    >(SERVICE_SSR, "register_slot_provider", |req| {
        match req.source {
            ssr::SlotProviderSource::Text(ref t) => {
                assert_eq!(req.slot_name, "sidebar");
                assert_eq!(t, "widget");
                assert_eq!(req.priority, 5);
                Ok(ssr::RegisterSlotProviderResponse { slot_id: 11 })
            }
            ssr::SlotProviderSource::Event(ref ev) => {
                assert_eq!(req.slot_name, "footer");
                assert_eq!(ev, "slot:footer");
                assert_eq!(req.priority, 10);
                Ok(ssr::RegisterSlotProviderResponse { slot_id: 12 })
            }
        }
    });
    assert_eq!(ssr::register_slot_text("sidebar", "widget", 5).unwrap(), 11);
    assert_eq!(
        ssr::register_slot_event("footer", "slot:footer", 10).unwrap(),
        12
    );

    harness.mock_service_typed::<
        ssr::UnregisterSlotProviderRequest,
        ssr::UnregisterSlotProviderResponse,
        _,
    >(SERVICE_SSR, "unregister_slot_provider", |req| {
        Ok(ssr::UnregisterSlotProviderResponse {
            removed: req.slot_id == 11,
        })
    });
    assert!(ssr::unregister_slot_provider(11).unwrap());
    assert!(!ssr::unregister_slot_provider(99).unwrap());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn prelude_reexports_kv_and_variables_modules_and_service_constants() {
    use cordis_guest::prelude::*;
    use cordis_guest::testing::TestHarness;

    assert_eq!(SERVICE_KV, "kv");
    assert_eq!(SERVICE_VARIABLES, "variables");

    let harness = TestHarness::new();
    harness.mock_service_typed::<variables::VariableGetRequest, variables::VariableGetResponse, _>(
        SERVICE_VARIABLES,
        "get",
        |req| {
            assert_eq!(req.key, "api_token");
            Ok(variables::VariableGetResponse {
                value: Some("tok-123".to_string()),
            })
        },
    );
    harness.mock_service_typed::<kv::KvListKeysPrefixRequest, kv::KvListKeysResponse, _>(
        SERVICE_KV,
        "list_keys_prefix",
        |req| {
            assert_eq!(req.store, "default");
            assert_eq!(req.prefix, "session:");
            Ok(kv::KvListKeysResponse {
                keys: vec!["session:a".to_string()],
            })
        },
    );

    assert_eq!(
        variables::get("api_token").unwrap().as_deref(),
        Some("tok-123")
    );
    assert_eq!(
        kv::list_keys_with_prefix("default", "session:").unwrap(),
        vec!["session:a".to_string()]
    );
}

#[test]
fn borrowed_kv_requests_match_owned_postcard_bytes() {
    assert_eq!(
        encode(&KvGetRequest {
            store: "default".to_string(),
            key: "session:42".to_string(),
        })
        .unwrap(),
        encode(&KvGetRequestRef {
            store: "default",
            key: "session:42",
        })
        .unwrap(),
    );

    assert_eq!(
        encode(&KvSetRequest {
            store: "cache".to_string(),
            key: "item:1".to_string(),
            value: vec![1, 2, 3, 255],
        })
        .unwrap(),
        encode(&KvSetRequestRef {
            store: "cache",
            key: "item:1",
            value: &[1, 2, 3, 255],
        })
        .unwrap(),
    );

    assert_eq!(
        encode(&KvSetRequest {
            store: "cache".to_string(),
            key: "empty".to_string(),
            value: Vec::new(),
        })
        .unwrap(),
        encode(&KvSetRequestRef {
            store: "cache",
            key: "empty",
            value: &[],
        })
        .unwrap(),
    );

    assert_eq!(
        encode(&KvDeleteRequest {
            store: "default".to_string(),
            key: "stale".to_string(),
        })
        .unwrap(),
        encode(&KvDeleteRequestRef {
            store: "default",
            key: "stale",
        })
        .unwrap(),
    );

    assert_eq!(
        encode(&KvExistsRequest {
            store: "default".to_string(),
            key: "probe".to_string(),
        })
        .unwrap(),
        encode(&KvExistsRequestRef {
            store: "default",
            key: "probe",
        })
        .unwrap(),
    );

    assert_eq!(
        encode(&KvListKeysRequest {
            store: "sessions".to_string(),
        })
        .unwrap(),
        encode(&KvListKeysRequestRef { store: "sessions" }).unwrap(),
    );

    assert_eq!(
        encode(&KvListKeysPrefixRequest {
            store: "sessions".to_string(),
            prefix: "session:".to_string(),
        })
        .unwrap(),
        encode(&KvListKeysPrefixRequestRef {
            store: "sessions",
            prefix: "session:",
        })
        .unwrap(),
    );

    assert_eq!(
        encode(&KvListKeysPrefixRequest {
            store: "sessions".to_string(),
            prefix: String::new(),
        })
        .unwrap(),
        encode(&KvListKeysPrefixRequestRef {
            store: "sessions",
            prefix: "",
        })
        .unwrap(),
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn list_keys_with_prefix_calls_list_keys_prefix_rpc() {
    use cordis_guest::services::SERVICE_KV;
    use cordis_guest::services::kv::{KvListKeysResponse, list_keys_with_prefix};
    use cordis_guest::testing::TestHarness;

    let harness = TestHarness::new();
    harness.mock_service_typed::<KvListKeysPrefixRequest, KvListKeysResponse, _>(
        SERVICE_KV,
        "list_keys_prefix",
        |req| {
            assert_eq!(req.store, "default");
            assert_eq!(req.prefix, "session:");
            Ok(KvListKeysResponse {
                keys: vec!["session:1".to_string(), "session:2".to_string()],
            })
        },
    );

    let keys = list_keys_with_prefix("default", "session:").unwrap();
    assert_eq!(keys, vec!["session:1".to_string(), "session:2".to_string()]);
}

#[test]
fn borrowed_server_requests_match_owned_postcard_bytes() {
    assert_eq!(
        encode(&RegisterRouteRequest {
            method: "POST".to_string(),
            path: "/api/v1/items".to_string(),
            event_name: "route:items:create".to_string(),
        })
        .unwrap(),
        encode(&RegisterRouteRequestRef {
            method: "POST",
            path: "/api/v1/items",
            event_name: "route:items:create",
        })
        .unwrap(),
    );
}

#[test]
fn borrowed_ssr_requests_match_owned_postcard_bytes() {
    assert_eq!(
        encode(&RenderFragmentRequest {
            fragment: "hero".to_string(),
            path: "/docs/intro".to_string(),
            props: vec![10, 20, 30],
        })
        .unwrap(),
        encode(&RenderFragmentRequestRef {
            fragment: "hero",
            path: "/docs/intro",
            props: &[10, 20, 30],
        })
        .unwrap(),
    );

    assert_eq!(
        encode(&RegisterHeadHookRequest {
            event_name: "ssr:head".to_string(),
            priority: -5,
        })
        .unwrap(),
        encode(&RegisterHeadHookRequestRef {
            event_name: "ssr:head",
            priority: -5,
        })
        .unwrap(),
    );

    assert_eq!(
        encode(&RenderTemplateRequest {
            template_id: "layout/main".to_string(),
            props: vec![0, 1, 2, 3],
        })
        .unwrap(),
        encode(&RenderTemplateRequestRef {
            template_id: "layout/main",
            props: &[0, 1, 2, 3],
        })
        .unwrap(),
    );

    assert_eq!(
        encode(&RegisterSlotProviderRequest {
            slot_name: "sidebar".to_string(),
            source: SlotProviderSource::Text("Hello <world>".to_string()),
            priority: 10,
        })
        .unwrap(),
        encode(&RegisterSlotProviderRequestRef {
            slot_name: "sidebar",
            source: SlotProviderSourceRef::Text("Hello <world>"),
            priority: 10,
        })
        .unwrap(),
    );

    assert_eq!(
        encode(&RegisterSlotProviderRequest {
            slot_name: "footer".to_string(),
            source: SlotProviderSource::Event("slot:footer".to_string()),
            priority: 25,
        })
        .unwrap(),
        encode(&RegisterSlotProviderRequestRef {
            slot_name: "footer",
            source: SlotProviderSourceRef::Event("slot:footer"),
            priority: 25,
        })
        .unwrap(),
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn kv_ttl_increment_and_cas_request_ref_wire_parity_and_client_helpers() {
    use cordis_guest::services::SERVICE_KV;
    use cordis_guest::services::kv::{
        self, KvCompareAndSwapRequest, KvCompareAndSwapRequestRef, KvCompareAndSwapResponse,
        KvGetWithVersionRequest, KvGetWithVersionRequestRef, KvGetWithVersionResponse,
        KvIncrementRequest, KvIncrementRequestRef, KvIncrementResponse, KvSetWithTtlRequest,
        KvSetWithTtlRequestRef, KvVersionedValue,
    };
    use cordis_guest::testing::TestHarness;

    assert_eq!(
        encode(&KvSetWithTtlRequest {
            store: "default".to_string(),
            key: "k".to_string(),
            value: b"v".to_vec(),
            ttl_ms: 500,
        })
        .unwrap(),
        encode(&KvSetWithTtlRequestRef {
            store: "default",
            key: "k",
            value: b"v",
            ttl_ms: 500,
        })
        .unwrap(),
    );
    assert_eq!(
        encode(&KvIncrementRequest {
            store: "default".to_string(),
            key: "cnt".to_string(),
            delta: -2,
            ttl_ms: Some(1000),
        })
        .unwrap(),
        encode(&KvIncrementRequestRef {
            store: "default",
            key: "cnt",
            delta: -2,
            ttl_ms: Some(1000),
        })
        .unwrap(),
    );
    assert_eq!(
        encode(&KvGetWithVersionRequest {
            store: "default".to_string(),
            key: "k".to_string(),
        })
        .unwrap(),
        encode(&KvGetWithVersionRequestRef {
            store: "default",
            key: "k",
        })
        .unwrap(),
    );
    assert_eq!(
        encode(&KvCompareAndSwapRequest {
            store: "default".to_string(),
            key: "k".to_string(),
            expected_version: Some(7),
            value: b"next".to_vec(),
            ttl_ms: None,
        })
        .unwrap(),
        encode(&KvCompareAndSwapRequestRef {
            store: "default",
            key: "k",
            expected_version: Some(7),
            value: b"next",
            ttl_ms: None,
        })
        .unwrap(),
    );

    let harness = TestHarness::new();
    harness.mock_service_typed::<KvSetWithTtlRequest, (), _>(SERVICE_KV, "set_with_ttl", |req| {
        assert_eq!(req.store, "cache");
        assert_eq!(req.key, "tok");
        assert_eq!(req.value, b"abc");
        assert_eq!(req.ttl_ms, 250);
        Ok(())
    });
    harness.mock_service_typed::<KvIncrementRequest, KvIncrementResponse, _>(
        SERVICE_KV,
        "increment",
        |req| {
            Ok(KvIncrementResponse {
                value: req.delta + 10,
            })
        },
    );
    harness.mock_service_typed::<KvGetWithVersionRequest, KvGetWithVersionResponse, _>(
        SERVICE_KV,
        "get_with_version",
        |_req| {
            Ok(KvGetWithVersionResponse {
                entry: Some(KvVersionedValue {
                    value: b"abc".to_vec(),
                    version: 3,
                }),
            })
        },
    );
    harness.mock_service_typed::<KvCompareAndSwapRequest, KvCompareAndSwapResponse, _>(
        SERVICE_KV,
        "compare_and_swap",
        |req| {
            Ok(KvCompareAndSwapResponse {
                swapped: req.expected_version == Some(3),
                version: 4,
            })
        },
    );

    kv::set_with_ttl("cache", "tok", b"abc".to_vec(), 250).unwrap();
    assert_eq!(kv::increment("cache", "hits", 5, Some(60_000)).unwrap(), 15);
    let entry = kv::get_with_version("cache", "tok").unwrap().unwrap();
    assert_eq!(entry.version, 3);
    let cas = kv::compare_and_swap("cache", "tok", Some(3), b"def".to_vec(), None).unwrap();
    assert!(cas.swapped);
    assert_eq!(cas.version, 4);
}
