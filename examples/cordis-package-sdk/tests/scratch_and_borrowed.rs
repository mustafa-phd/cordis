use cordis_package_sdk::prelude::*;
use cordis_package_sdk::services::{SERVICE_KV, kv};
use cordis_package_sdk::testing::TestHarness;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

#[test]
fn single_handler_fast_path_supports_reentrant_dispatch_and_self_unsubscribe() {
    let harness = TestHarness::new();
    let log = Arc::new(Mutex::new(Vec::<String>::new()));

    // Secondary single-handler event invoked re-entrantly from the primary handler.
    let log_nested = Arc::clone(&log);
    on("nested:single", move |tag: String| {
        log_nested.lock().unwrap().push(format!("nested:{tag}"));
    })
    .unwrap();

    // Primary single-handler event invokes itself re-entrantly (must not panic and must
    // skip the already-borrowed handler), calls `nested:single`, unsubscribes itself,
    // and registers a replacement.
    let self_id = Arc::new(Mutex::new(Option::<u64>::None));
    let self_id_clone = Arc::clone(&self_id);
    let log_primary = Arc::clone(&log);
    let log_replacement = Arc::clone(&log);
    let primary_id = on("primary:single", move |step: u32| {
        log_primary.lock().unwrap().push(format!("primary:{step}"));

        // Re-entrant dispatch to the same single-handler event returns Ok(empty).
        let payload = encode(&99u32).unwrap();
        let reentrant_out = cordis_package_sdk::runtime::dispatch_event("primary:single", &payload)
            .expect("re-entrant same-event dispatch must succeed");
        assert!(reentrant_out.is_empty());

        // Re-entrant dispatch to a different single-handler event executes normally.
        let nested_payload = encode(&"from-primary").unwrap();
        cordis_package_sdk::runtime::dispatch_event("nested:single", &nested_payload)
            .expect("re-entrant other-event dispatch must succeed");

        if let Some(id) = *self_id_clone.lock().unwrap() {
            unsubscribe(id).unwrap();
        }
        let log_rep = Arc::clone(&log_replacement);
        on("primary:single", move |next_step: u32| {
            log_rep
                .lock()
                .unwrap()
                .push(format!("replaced:{next_step}"));
        })
        .unwrap();
    })
    .unwrap();
    *self_id.lock().unwrap() = Some(primary_id);

    harness
        .dispatch_event_typed("primary:single", &1u32)
        .unwrap();
    harness
        .dispatch_event_typed("primary:single", &2u32)
        .unwrap();

    assert_eq!(
        *log.lock().unwrap(),
        vec![
            "primary:1".to_string(),
            "nested:from-primary".to_string(),
            "replaced:2".to_string(),
        ]
    );
}

#[test]
fn multi_handler_dispatch_supports_reentrant_subscribe_unsubscribe_and_nested_dispatch() {
    let harness = TestHarness::new();
    let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    // Inner multi-handler event dispatched while outer multi-handler dispatch is active.
    let log_i1 = Arc::clone(&log);
    on("inner:multi", move |_: ()| {
        log_i1.lock().unwrap().push("inner:1");
    })
    .unwrap();
    let log_i2 = Arc::clone(&log);
    on("inner:multi", move |_: ()| {
        log_i2.lock().unwrap().push("inner:2");
    })
    .unwrap();

    let sub2_slot = Arc::new(Mutex::new(Option::<u64>::None));
    let sub2_clone = Arc::clone(&sub2_slot);
    let log_o1 = Arc::clone(&log);
    let log_o4 = Arc::clone(&log);

    on("outer:multi", move |_: ()| {
        log_o1.lock().unwrap().push("outer:1");
        // Unsubscribe handler 2 before it runs in this dispatch.
        if let Some(id) = *sub2_clone.lock().unwrap() {
            unsubscribe(id).unwrap();
        }
        // Subscribe handler 4 dynamically (should run on next dispatch, not current snapshot).
        let log_dyn = Arc::clone(&log_o4);
        on("outer:multi", move |_: ()| {
            log_dyn.lock().unwrap().push("outer:4");
        })
        .unwrap();
        // Trigger nested multi-handler dispatch to exercise dispatch_ids_scratch re-entrancy.
        cordis_package_sdk::runtime::dispatch_event("inner:multi", &[])
            .expect("nested multi-handler dispatch must succeed");
    })
    .unwrap();

    let log_o2 = Arc::clone(&log);
    let sub2 = on("outer:multi", move |_: ()| {
        log_o2.lock().unwrap().push("outer:2");
    })
    .unwrap();
    *sub2_slot.lock().unwrap() = Some(sub2);

    let log_o3 = Arc::clone(&log);
    on("outer:multi", move |_: ()| {
        log_o3.lock().unwrap().push("outer:3");
    })
    .unwrap();

    harness.dispatch_event_typed("outer:multi", &()).unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        vec!["outer:1", "inner:1", "inner:2", "outer:3"]
    );

    // Clear sub2_slot so second dispatch does not try to unsubscribe an already-removed ID.
    *sub2_slot.lock().unwrap() = None;
    log.lock().unwrap().clear();

    harness.dispatch_event_typed("outer:multi", &()).unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        vec!["outer:1", "inner:1", "inner:2", "outer:3", "outer:4"]
    );
}

#[test]
fn nested_emit_and_call_service_do_not_panic_on_scratch_buffer() {
    let harness = TestHarness::new();

    harness
        .mock_service_typed::<String, String, _>("svc", "inner", |req| {
            emit("nested:from-inner", &req).map_err(String::from)?;
            Ok(format!("inner:{req}"))
        })
        .mock_service_typed::<String, String, _>("svc", "outer", |req| {
            emit("nested:from-outer", &req).map_err(String::from)?;
            let inner_res: String =
                call_service("svc", "inner", &format!("{req}+child")).map_err(String::from)?;
            Ok(format!("outer({inner_res})"))
        });

    let res: String = call_service("svc", "outer", &"root").unwrap();
    assert_eq!(res, "outer(inner:root+child)");

    let outer_events: Vec<String> = harness.emitted_events_typed("nested:from-outer").unwrap();
    let inner_events: Vec<String> = harness.emitted_events_typed("nested:from-inner").unwrap();
    assert_eq!(outer_events, vec!["root".to_string()]);
    assert_eq!(inner_events, vec!["root+child".to_string()]);
}

#[test]
fn kv_and_ssr_borrowed_service_wrappers_round_trip_with_typed_mocks() {
    let harness = TestHarness::new();

    // KV store backed by an in-memory map, decoding into public owned request structs.
    let store = Arc::new(Mutex::new(BTreeMap::<(String, String), Vec<u8>>::new()));
    let store_get = Arc::clone(&store);
    let store_set = Arc::clone(&store);
    let store_del = Arc::clone(&store);
    let store_exists = Arc::clone(&store);
    let store_list = Arc::clone(&store);

    harness
        .mock_service_typed::<kv::KvGetRequest, kv::KvGetResponse, _>(SERVICE_KV, "get", move |r| {
            let value = store_get.lock().unwrap().get(&(r.store, r.key)).cloned();
            Ok(kv::KvGetResponse { value })
        })
        .mock_service_typed::<kv::KvSetRequest, (), _>(SERVICE_KV, "set", move |r| {
            store_set.lock().unwrap().insert((r.store, r.key), r.value);
            Ok(())
        })
        .mock_service_typed::<kv::KvDeleteRequest, kv::KvDeleteResponse, _>(
            SERVICE_KV,
            "delete",
            move |r| {
                let deleted = store_del
                    .lock()
                    .unwrap()
                    .remove(&(r.store, r.key))
                    .is_some();
                Ok(kv::KvDeleteResponse { deleted })
            },
        )
        .mock_service_typed::<kv::KvExistsRequest, kv::KvExistsResponse, _>(
            SERVICE_KV,
            "exists",
            move |r| {
                let exists = store_exists.lock().unwrap().contains_key(&(r.store, r.key));
                Ok(kv::KvExistsResponse { exists })
            },
        )
        .mock_service_typed::<kv::KvListKeysRequest, kv::KvListKeysResponse, _>(
            SERVICE_KV,
            "list_keys",
            move |r| {
                let keys = store_list
                    .lock()
                    .unwrap()
                    .keys()
                    .filter(|(s, _)| s == &r.store)
                    .map(|(_, k)| k.clone())
                    .collect();
                Ok(kv::KvListKeysResponse { keys })
            },
        );

    assert!(!kv::exists("main", "k1").unwrap());
    kv::set("main", "k1", b"val1".to_vec()).unwrap();
    kv::set_typed("main", "k2", &1234u32).unwrap();
    assert!(kv::exists("main", "k1").unwrap());
    assert_eq!(kv::get("main", "k1").unwrap(), Some(b"val1".to_vec()));
    assert_eq!(kv::get_typed::<u32>("main", "k2").unwrap(), Some(1234u32));
    assert_eq!(
        kv::list_keys("main").unwrap(),
        vec!["k1".to_string(), "k2".to_string()]
    );
    assert!(kv::delete("main", "k1").unwrap());
    assert!(!kv::delete("main", "k1").unwrap());

    // SSR template and slot providers decoding into public owned request structs.
    let registered_slots = Arc::new(Mutex::new(Vec::<ssr::RegisterSlotProviderRequest>::new()));
    let slots_clone = Arc::clone(&registered_slots);

    harness
        .mock_service_typed::<ssr::RenderTemplateRequest, ssr::RenderTemplateResponse, _>(
            SERVICE_SSR,
            "render_template",
            |req| {
                let name: String = decode(&req.props).map_err(String::from)?;
                Ok(ssr::RenderTemplateResponse {
                    html: format!("<tpl id=\"{}\">{name}</tpl>", req.template_id),
                })
            },
        )
        .mock_service_typed::<ssr::RegisterSlotProviderRequest, ssr::RegisterSlotProviderResponse, _>(
            SERVICE_SSR,
            "register_slot_provider",
            move |req| {
                let mut slots = slots_clone.lock().unwrap();
                slots.push(req);
                Ok(ssr::RegisterSlotProviderResponse {
                    slot_id: slots.len() as u64,
                })
            },
        )
        .mock_service_typed::<
            ssr::UnregisterSlotProviderRequest,
            ssr::UnregisterSlotProviderResponse,
            _,
        >(SERVICE_SSR, "unregister_slot_provider", |req| {
            Ok(ssr::UnregisterSlotProviderResponse {
                removed: req.slot_id == 1,
            })
        });

    let rendered = ssr::render_template("page/home", &"Cordis").unwrap();
    assert_eq!(rendered.html, "<tpl id=\"page/home\">Cordis</tpl>");

    let s1 = ssr::register_slot_text("sidebar", "hello", 1).unwrap();
    let s2 = ssr::register_slot_event("footer", "slot:footer", 2).unwrap();
    let s3 = ssr::register_slot_provider(
        "header",
        ssr::SlotProviderSource::Text("banner".to_string()),
        0,
    )
    .unwrap();
    assert_eq!((s1, s2, s3), (1, 2, 3));
    assert!(ssr::unregister_slot_provider(1).unwrap());

    let slots = registered_slots.lock().unwrap();
    assert_eq!(
        *slots,
        vec![
            ssr::RegisterSlotProviderRequest {
                slot_name: "sidebar".to_string(),
                source: ssr::SlotProviderSource::Text("hello".to_string()),
                priority: 1,
            },
            ssr::RegisterSlotProviderRequest {
                slot_name: "footer".to_string(),
                source: ssr::SlotProviderSource::Event("slot:footer".to_string()),
                priority: 2,
            },
            ssr::RegisterSlotProviderRequest {
                slot_name: "header".to_string(),
                source: ssr::SlotProviderSource::Text("banner".to_string()),
                priority: 0,
            },
        ]
    );
}
