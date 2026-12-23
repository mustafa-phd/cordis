#![cfg(all(feature = "runtime", not(target_arch = "wasm32")))]

use std::cell::Cell;
use std::sync::{Arc, Mutex};

use cordis_package_sdk::POSTCARD_CONTENT_TYPE;
use cordis_package_sdk::prelude::*;
use cordis_package_sdk::testing::TestHarness;

fn empty_request(method: &str, path: &str) -> v2::types::HttpRequestEnvelope {
    v2::types::HttpRequestEnvelope {
        method: String::from(method),
        url: String::from(path),
        path: String::from(path),
        query: Vec::new(),
        headers: Vec::new(),
        params: Vec::new(),
        body: Vec::new(),
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ItemPayload {
    id: u32,
    name: String,
}

// ── 1. `plugin_v2!` HTTP route dispatch, 404 fallback, and `dispose()` ─────

mod fn_http_plugin {
    use cordis_package_sdk::prelude::*;

    #[derive(Debug, Deserialize)]
    pub struct Config {
        pub banner: String,
    }

    fn apply(config: Config) -> Result<(), String> {
        let banner = config.banner;
        v2::get("/hello/:name", move |req| {
            let name = req.param("name").unwrap_or("world");
            let loud = req.query_param("loud").unwrap_or("false") == "true";
            let trace = req.header("x-trace-id").unwrap_or("none");
            let mut msg = format!("{banner}:{name}");
            if loud {
                msg = msg.to_uppercase();
            }
            Ok(v2::types::HttpResponseEnvelope::text(msg)
                .with_status_text("OK")
                .header("x-trace-id", trace))
        })
        .map_err(String::from)?;

        v2::post("/items", |req| {
            let item: super::ItemPayload = req.body_postcard().map_err(String::from)?;
            let reply = super::ItemPayload {
                id: item.id + 1,
                name: format!("created:{}", item.name),
            };
            v2::types::HttpResponseEnvelope::empty(201)
                .with_status_text("Created")
                .postcard_body(&reply)
                .map_err(String::from)
        })
        .map_err(String::from)?;

        Ok(())
    }

    plugin_v2!(Config, apply);
}

#[test]
fn plugin_v2_dispatches_registered_http_routes_falls_back_to_404_and_cleans_up_on_dispose() {
    let harness = TestHarness::new();

    fn_http_plugin::__cordis_plugin_v2_native::init(vec![v2::types::ConfigEntry {
        key: String::from("banner"),
        value: v2::types::ConfigValue::StringVal(String::from("hi")),
        nodes: Vec::new(),
    }])
    .unwrap();
    assert_eq!(harness.routes().len(), 2);

    // GET /hello/:name dispatches via O(1) route table with header/query/param helpers.
    let mut get_req = empty_request("GET", "/hello/cordis");
    get_req.params.push(v2::types::KeyValue {
        key: String::from("name"),
        value: String::from("cordis"),
    });
    get_req.query.push(v2::types::KeyValue {
        key: String::from("loud"),
        value: String::from("true"),
    });
    get_req.headers.push(v2::types::Header {
        name: String::from("X-Trace-ID"),
        value: String::from("tr-99"),
    });

    let get_resp = fn_http_plugin::__cordis_plugin_v2_native::on_http_request(
        &v2::route_event_name("GET", "/hello/:name"),
        get_req,
    )
    .unwrap();
    assert_eq!(get_resp.status, 200);
    assert_eq!(get_resp.status_text, "OK");
    assert_eq!(get_resp.body, b"HI:CORDIS");
    assert!(
        get_resp
            .headers
            .iter()
            .any(|h| h.name == "x-trace-id" && h.value == "tr-99")
    );

    // POST /items round-trips postcard request and response bodies.
    let mut post_req = empty_request("POST", "/items");
    post_req.body = encode(&ItemPayload {
        id: 41,
        name: String::from("widget"),
    })
    .unwrap();

    let post_resp = fn_http_plugin::__cordis_plugin_v2_native::on_http_request(
        &v2::route_event_name("POST", "/items"),
        post_req,
    )
    .unwrap();
    assert_eq!(post_resp.status, 201);
    assert_eq!(post_resp.status_text, "Created");
    assert!(
        post_resp
            .headers
            .iter()
            .any(|h| h.name == "content-type" && h.value == POSTCARD_CONTENT_TYPE)
    );
    let decoded: ItemPayload = decode(&post_resp.body).unwrap();
    assert_eq!(
        decoded,
        ItemPayload {
            id: 42,
            name: String::from("created:widget"),
        }
    );

    // Unregistered route returns 404 Not Found.
    let missing = fn_http_plugin::__cordis_plugin_v2_native::on_http_request(
        "http:route:GET /unknown",
        empty_request("GET", "/unknown"),
    )
    .unwrap();
    assert_eq!(missing.status, 404);
    assert_eq!(missing.status_text, "Not Found");
    assert!(missing.body.is_empty());

    // dispose() unregisters all active routes on host and clears local guest table.
    fn_http_plugin::__cordis_plugin_v2_native::dispose().unwrap();
    assert!(harness.routes().is_empty());

    let after_dispose = fn_http_plugin::__cordis_plugin_v2_native::on_http_request(
        &v2::route_event_name("GET", "/hello/:name"),
        empty_request("GET", "/hello/cordis"),
    )
    .unwrap();
    assert_eq!(after_dispose.status, 404);
}

// ── 2. `CordisPluginV2` default `on_http_request` & `v2::HttpRouter` ───────

mod trait_router_plugin {
    use cordis_package_sdk::prelude::*;

    pub struct RouterPlugin;

    // Deliberately does NOT override `on_http_request` or `dispose`.
    impl CordisPluginV2 for RouterPlugin {
        type Config = ();

        fn init(_config: ()) -> Result<Vec<u8>, String> {
            let mut router = v2::HttpRouter::with_prefix("/api/v1/");
            router
                .get("/status", |_req| {
                    Ok(v2::types::HttpResponseEnvelope::text("ok"))
                })
                .map_err(String::from)?;
            router
                .post("items", |req| {
                    let body = req.body_str().map_err(|e| format!("utf8: {e}"))?;
                    Ok(v2::types::HttpResponseEnvelope::text(format!(
                        "post:{body}"
                    )))
                })
                .map_err(String::from)?;
            router
                .put("/items/:id", |req| {
                    Ok(v2::types::HttpResponseEnvelope::text(format!(
                        "put:{}",
                        req.param("id").unwrap_or("-")
                    )))
                })
                .map_err(String::from)?;
            router
                .patch("/items/:id", |req| {
                    Ok(v2::types::HttpResponseEnvelope::text(format!(
                        "patch:{}",
                        req.param("id").unwrap_or("-")
                    )))
                })
                .map_err(String::from)?;
            router
                .delete("/items/:id", |req| {
                    Ok(v2::types::HttpResponseEnvelope::empty(204)
                        .header("x-deleted", req.param("id").unwrap_or("-")))
                })
                .map_err(String::from)?;
            router
                .route_with_event("GET", "/", "http:custom_root", |_req| {
                    Ok(v2::types::HttpResponseEnvelope::text("root"))
                })
                .map_err(String::from)?;
            assert_eq!(router.route_ids().len(), 6);
            Ok(Vec::new())
        }
    }

    export_plugin_v2!(RouterPlugin);
}

#[test]
fn cordis_plugin_v2_default_on_http_request_and_http_router_shorthands() {
    let harness = TestHarness::new();
    harness
        .init_v2::<trait_router_plugin::RouterPlugin>(Vec::new())
        .unwrap();
    assert_eq!(harness.routes().len(), 6);

    let cases = [
        (
            "http:route:GET /api/v1/status",
            "GET",
            "/api/v1/status",
            "ok",
        ),
        (
            "http:route:PUT /api/v1/items/:id",
            "PUT",
            "/api/v1/items/7",
            "put:7",
        ),
        (
            "http:route:PATCH /api/v1/items/:id",
            "PATCH",
            "/api/v1/items/7",
            "patch:7",
        ),
        ("http:custom_root", "GET", "/api/v1", "root"),
    ];

    for (event_name, method, path, expected_body) in cases {
        let mut req = empty_request(method, path);
        req.params.push(v2::types::KeyValue {
            key: String::from("id"),
            value: String::from("7"),
        });
        let resp = harness
            .on_http_request_v2::<trait_router_plugin::RouterPlugin>(event_name, req)
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, expected_body.as_bytes());
    }

    let mut post_req = empty_request("POST", "/api/v1/items");
    post_req.body = b"hello".to_vec();
    let post_resp = harness
        .on_http_request_v2::<trait_router_plugin::RouterPlugin>(
            "http:route:POST /api/v1/items",
            post_req,
        )
        .unwrap();
    assert_eq!(post_resp.body, b"post:hello");

    let mut del_req = empty_request("DELETE", "/api/v1/items/9");
    del_req.params.push(v2::types::KeyValue {
        key: String::from("id"),
        value: String::from("9"),
    });
    let del_resp = harness
        .on_http_request_v2::<trait_router_plugin::RouterPlugin>(
            "http:route:DELETE /api/v1/items/:id",
            del_req,
        )
        .unwrap();
    assert_eq!(del_resp.status, 204);
    assert!(del_resp.body.is_empty());
    assert!(
        del_resp
            .headers
            .iter()
            .any(|h| h.name == "x-deleted" && h.value == "9")
    );

    harness
        .dispose_v2::<trait_router_plugin::RouterPlugin>()
        .unwrap();
    assert!(harness.routes().is_empty());
}

// ── 3. Envelope helper methods & bounded postcard validation ───────────────

#[test]
fn request_and_response_envelope_helpers_and_bounded_postcard_errors() {
    // Request helpers: ASCII case-insensitive headers, query_param, param, body_str, body_postcard.
    let mut req = empty_request("POST", "/users/42");
    req.headers = vec![
        v2::types::Header {
            name: String::from("Content-Type"),
            value: String::from(POSTCARD_CONTENT_TYPE),
        },
        v2::types::Header {
            name: String::from("X-API-Key"),
            value: String::from("secret-1"),
        },
    ];
    req.query = vec![
        v2::types::KeyValue {
            key: String::from("page"),
            value: String::from("2"),
        },
        v2::types::KeyValue {
            key: String::from("page"),
            value: String::from("99"),
        },
    ];
    req.params = vec![v2::types::KeyValue {
        key: String::from("id"),
        value: String::from("42"),
    }];

    assert_eq!(req.header("content-type"), Some(POSTCARD_CONTENT_TYPE));
    assert_eq!(req.header("CONTENT-TYPE"), Some(POSTCARD_CONTENT_TYPE));
    assert_eq!(req.header("x-api-key"), Some("secret-1"));
    assert_eq!(req.header("x-missing"), None);
    assert_eq!(req.query_param("page"), Some("2"));
    assert_eq!(req.query_param("absent"), None);
    assert_eq!(req.param("id"), Some("42"));
    assert_eq!(req.param("other"), None);

    // Valid & invalid UTF-8 body_str.
    req.body = b"plain text".to_vec();
    assert_eq!(req.body_str().unwrap(), "plain text");
    req.body = vec![0xFF, 0xFE];
    assert!(req.body_str().is_err());

    // Valid postcard round-trip.
    let item = ItemPayload {
        id: 7,
        name: String::from("alpha"),
    };
    let encoded = encode(&item).unwrap();
    req.body = encoded.clone();
    assert_eq!(req.body_postcard::<ItemPayload>().unwrap(), item);

    // Trailing bytes rejected.
    let mut with_trailing = encoded.clone();
    with_trailing.push(0xAA);
    req.body = with_trailing;
    assert!(matches!(
        req.body_postcard::<ItemPayload>(),
        Err(GuestError::TrailingBytes { remaining: 1 })
    ));

    // Bounded decode rejects oversized body.
    req.body = encoded;
    assert!(matches!(
        req.body_postcard_bounded::<ItemPayload>(2),
        Err(GuestError::PayloadTooLarge { limit: 2, .. })
    ));

    // Default body_postcard rejects payloads exceeding DEFAULT_MAX_WIRE_PAYLOAD_BYTES.
    req.body = vec![0u8; DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 1];
    assert!(matches!(
        req.body_postcard::<ItemPayload>(),
        Err(GuestError::PayloadTooLarge {
            limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES,
            ..
        })
    ));

    // Response helpers.
    let r_new = v2::types::HttpResponseEnvelope::new(202, b"raw".to_vec());
    assert_eq!(r_new.status, 202);
    assert_eq!(r_new.body, b"raw");
    assert_eq!(r_new.headers.len(), 1);
    assert_eq!(r_new.headers[0].name, "content-type");
    assert_eq!(r_new.headers[0].value, POSTCARD_CONTENT_TYPE);

    let r_ok_pc = v2::types::HttpResponseEnvelope::ok_postcard(&item).unwrap();
    assert_eq!(r_ok_pc.status, 200);
    assert_eq!(r_ok_pc.headers[0].value, POSTCARD_CONTENT_TYPE);
    assert_eq!(decode::<ItemPayload>(&r_ok_pc.body).unwrap(), item);

    let r_text = v2::types::HttpResponseEnvelope::text("hello")
        .content_type("text/html;charset=UTF-8")
        .header("cache-control", "no-store")
        .with_status_text("OK");
    assert_eq!(r_text.status, 200);
    assert_eq!(r_text.status_text, "OK");
    assert_eq!(r_text.body, b"hello");
    // content_type replaced in place rather than duplicated.
    assert_eq!(
        r_text
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("content-type"))
            .count(),
        1
    );
    assert_eq!(r_text.headers[0].value, "text/html;charset=UTF-8");
    assert_eq!(r_text.headers[1].name, "cache-control");

    let r_bytes = v2::types::HttpResponseEnvelope::bytes(vec![1, 2, 3]);
    assert_eq!(r_bytes.status, 200);
    assert_eq!(r_bytes.headers[0].value, "application/octet-stream");
    assert_eq!(r_bytes.body, vec![1, 2, 3]);

    let r_with_status = v2::types::HttpResponseEnvelope::with_status(418, b"teapot".to_vec())
        .with_status_text("I'm a teapot");
    assert_eq!(r_with_status.status, 418);
    assert_eq!(r_with_status.status_text, "I'm a teapot");
    assert!(r_with_status.headers.is_empty());
    assert_eq!(r_with_status.body, b"teapot");

    let r_nf = v2::types::HttpResponseEnvelope::not_found();
    assert_eq!(r_nf.status, 404);
    assert_eq!(r_nf.status_text, "Not Found");
    assert!(r_nf.headers.is_empty());
    assert!(r_nf.body.is_empty());

    // postcard_body sets content-type and rejects oversized values.
    let r_pc = v2::types::HttpResponseEnvelope::empty(200)
        .header("Content-Type", "text/plain")
        .postcard_body(&item)
        .unwrap();
    assert_eq!(r_pc.headers.len(), 1);
    assert_eq!(r_pc.headers[0].value, POSTCARD_CONTENT_TYPE);
    assert_eq!(decode::<ItemPayload>(&r_pc.body).unwrap(), item);

    let too_big = vec![0u8; DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 1];
    assert!(matches!(
        v2::types::HttpResponseEnvelope::ok_postcard(&too_big),
        Err(GuestError::PayloadTooLarge { .. })
    ));
}

// ── 4. Unregister, duplicate registration replacement, and HttpRouter cleanup ─

#[test]
fn unregister_route_duplicate_replacement_and_router_unregister_all() {
    let harness = TestHarness::new();

    // Register initial route, then replace the same event_name with a second registration.
    let first_id = v2::get("/dup", |_req| {
        Ok(v2::types::HttpResponseEnvelope::text("first"))
    })
    .unwrap();
    let second_id = v2::get("/dup", |_req| {
        Ok(v2::types::HttpResponseEnvelope::text("second"))
    })
    .unwrap();
    assert_ne!(first_id, second_id);

    let event = v2::route_event_name("GET", "/dup");
    let resp =
        cordis_package_sdk::runtime::dispatch_http_request(&event, empty_request("GET", "/dup"))
            .unwrap();
    assert_eq!(resp.body, b"second");

    // Unregistering the superseded first_id must NOT unlink the active second handler.
    assert!(v2::unregister_route(first_id).unwrap());
    let resp_after_old_unreg =
        cordis_package_sdk::runtime::dispatch_http_request(&event, empty_request("GET", "/dup"))
            .unwrap();
    assert_eq!(resp_after_old_unreg.body, b"second");

    // Unregistering second_id removes the active handler and returns 404 afterwards.
    assert!(v2::unregister_route(second_id).unwrap());
    assert!(!v2::unregister_route(second_id).unwrap());
    let resp_404 =
        cordis_package_sdk::runtime::dispatch_http_request(&event, empty_request("GET", "/dup"))
            .unwrap();
    assert_eq!(resp_404.status, 404);
    assert!(harness.routes().is_empty());

    // HttpRouter::unregister_route and unregister_all.
    let mut router = v2::HttpRouter::new();
    let r1 = router
        .get("/a", |_| Ok(v2::types::HttpResponseEnvelope::text("a")))
        .unwrap();
    let _r2 = router
        .delete("/b", |_| Ok(v2::types::HttpResponseEnvelope::empty(204)))
        .unwrap();
    let _r3 = router
        .put("/c", |_| Ok(v2::types::HttpResponseEnvelope::text("c")))
        .unwrap();
    let _r4 = router
        .patch("/d", |_| Ok(v2::types::HttpResponseEnvelope::text("d")))
        .unwrap();
    assert_eq!(router.route_ids().len(), 4);
    assert_eq!(harness.routes().len(), 4);

    assert!(router.unregister_route(r1).unwrap());
    assert_eq!(router.route_ids().len(), 3);
    assert_eq!(harness.routes().len(), 3);

    router.unregister_all().unwrap();
    assert!(router.route_ids().is_empty());
    assert!(harness.routes().is_empty());
}

// ── 5. Re-entrant unregistration, registration, replacement, and errors ────

#[test]
fn reentrant_route_unregistration_registration_and_replacement_are_safe() {
    let _harness = TestHarness::new();

    // 1. Self-unregistering inside a running handler must NOT restore the removed closure.
    let self_id = Arc::new(Mutex::new(0u64));
    let self_id_clone = Arc::clone(&self_id);
    let rid = v2::get("/oneshot", move |_req| {
        let id = *self_id_clone.lock().unwrap();
        v2::unregister_route(id).map_err(String::from)?;
        Ok(v2::types::HttpResponseEnvelope::text("fired-once"))
    })
    .unwrap();
    *self_id.lock().unwrap() = rid;

    let oneshot_event = v2::route_event_name("GET", "/oneshot");
    let first = cordis_package_sdk::runtime::dispatch_http_request(
        &oneshot_event,
        empty_request("GET", "/oneshot"),
    )
    .unwrap();
    assert_eq!(first.status, 200);
    assert_eq!(first.body, b"fired-once");

    let second = cordis_package_sdk::runtime::dispatch_http_request(
        &oneshot_event,
        empty_request("GET", "/oneshot"),
    )
    .unwrap();
    assert_eq!(second.status, 404);

    // 2. Re-entrant registration of a new route and replacement of the same event_name.
    let _swap_id = v2::get("/swap", |_req| {
        v2::get("/dynamic", |_req| {
            Ok(v2::types::HttpResponseEnvelope::text("born-reentrantly"))
        })
        .map_err(String::from)?;
        v2::get("/swap", |_req| {
            Ok(v2::types::HttpResponseEnvelope::text("v2-handler"))
        })
        .map_err(String::from)?;
        Ok(v2::types::HttpResponseEnvelope::text("v1-handler"))
    })
    .unwrap();

    let swap_event = v2::route_event_name("GET", "/swap");
    let r1 = cordis_package_sdk::runtime::dispatch_http_request(
        &swap_event,
        empty_request("GET", "/swap"),
    )
    .unwrap();
    assert_eq!(r1.body, b"v1-handler");

    // Next call to /swap must hit v2-handler (old closure did NOT overwrite the replacement).
    let r2 = cordis_package_sdk::runtime::dispatch_http_request(
        &swap_event,
        empty_request("GET", "/swap"),
    )
    .unwrap();
    assert_eq!(r2.body, b"v2-handler");

    // Dynamically registered route is immediately callable.
    let dyn_resp = cordis_package_sdk::runtime::dispatch_http_request(
        &v2::route_event_name("GET", "/dynamic"),
        empty_request("GET", "/dynamic"),
    )
    .unwrap();
    assert_eq!(dyn_resp.body, b"born-reentrantly");

    // 3. Handler returning Err still gets restored for subsequent requests.
    let attempts = Cell::new(0u32);
    v2::post("/flaky", move |_req| {
        let n = attempts.get() + 1;
        attempts.set(n);
        if n == 1 {
            Err(String::from("transient failure"))
        } else {
            Ok(v2::types::HttpResponseEnvelope::text(format!(
                "recovered:{n}"
            )))
        }
    })
    .unwrap();

    let flaky_event = v2::route_event_name("POST", "/flaky");
    let err = cordis_package_sdk::runtime::dispatch_http_request(
        &flaky_event,
        empty_request("POST", "/flaky"),
    )
    .unwrap_err();
    assert_eq!(err, "transient failure");

    let ok = cordis_package_sdk::runtime::dispatch_http_request(
        &flaky_event,
        empty_request("POST", "/flaky"),
    )
    .unwrap();
    assert_eq!(ok.status, 200);
    assert_eq!(ok.body, b"recovered:2");
}
