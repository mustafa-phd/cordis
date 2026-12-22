use cordis_package_sdk::fs::{DirEntry, EntryType, Stats};
use cordis_package_sdk::prelude::*;
use cordis_package_sdk::testing::TestHarness;
use std::sync::{Arc, Mutex};

// ── Concise <40-line typed plugin using `plugin!` ──────────────────────────

mod hello_plugin {
    use cordis_package_sdk::prelude::*;

    #[derive(Serialize, Deserialize)]
    pub struct Config {
        pub greeting: String,
    }

    #[derive(Serialize, Deserialize)]
    pub struct Ping {
        pub from: String,
        pub seq: u32,
    }

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Pong {
        pub text: String,
        pub seq: u32,
    }

    fn apply(config: Config) -> Result<(), String> {
        if config.greeting.is_empty() {
            return Err("greeting must not be empty".to_string());
        }
        let greeting = config.greeting;
        on("ping", move |ping: Ping| {
            let text = format!("{greeting}, {}!", ping.from);
            let _ = emit(
                "pong",
                &Pong {
                    text,
                    seq: ping.seq,
                },
            );
        })?;
        on_dispose(|| {
            let _ = emit("lifecycle:disposed", &"hello_plugin");
        });
        Ok(())
    }

    plugin!(Config, apply);
}

// ── Trait-based plugin using `CordisPlugin` + `export_plugin!` ─────────────

mod trait_plugin {
    use cordis_package_sdk::prelude::*;

    #[derive(Serialize, Deserialize)]
    pub struct Config {
        pub prefix: String,
    }

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct InitMeta {
        pub ready: bool,
    }

    #[derive(Serialize, Deserialize)]
    pub struct EchoReq {
        pub message: String,
    }

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct EchoRes {
        pub reply: String,
    }

    pub struct EchoPlugin;

    impl CordisPlugin for EchoPlugin {
        type Config = Config;

        fn init(config: Config) -> Result<Vec<u8>, String> {
            let prefix = config.prefix;
            on_reply("echo", move |req: EchoReq| {
                Ok(EchoRes {
                    reply: format!("{prefix}: {}", req.message),
                })
            })?;
            encode(&InitMeta { ready: true }).map_err(String::from)
        }
    }

    export_plugin!(EchoPlugin);
}

#[test]
fn hello_plugin_macro_round_trips_config_events_and_dispose() {
    let harness = TestHarness::new();

    let cfg_bytes = encode(&hello_plugin::Config {
        greeting: "Hello".to_string(),
    })
    .unwrap();
    hello_plugin::__cordis_plugin_native::init(&cfg_bytes).unwrap();
    assert_eq!(harness.subscriptions().len(), 1);

    let ping_bytes = encode(&hello_plugin::Ping {
        from: "Cordis".to_string(),
        seq: 7,
    })
    .unwrap();
    hello_plugin::__cordis_plugin_native::on_event("ping", &ping_bytes).unwrap();

    let pongs: Vec<hello_plugin::Pong> = harness.emitted_events_typed("pong").unwrap();
    assert_eq!(
        pongs,
        vec![hello_plugin::Pong {
            text: "Hello, Cordis!".to_string(),
            seq: 7,
        }]
    );

    hello_plugin::__cordis_plugin_native::dispose().unwrap();
    let disposed: Vec<String> = harness.emitted_events_typed("lifecycle:disposed").unwrap();
    assert_eq!(disposed, vec!["hello_plugin".to_string()]);
}

#[test]
fn cordis_plugin_trait_and_on_reply_round_trip() {
    let _harness = TestHarness::new();

    let cfg = encode(&trait_plugin::Config {
        prefix: "echo".to_string(),
    })
    .unwrap();
    let init_out = trait_plugin::__cordis_plugin_native::init(&cfg).unwrap();
    let meta: trait_plugin::InitMeta = decode(&init_out).unwrap();
    assert_eq!(meta, trait_plugin::InitMeta { ready: true });

    let req = encode(&trait_plugin::EchoReq {
        message: "wasm".to_string(),
    })
    .unwrap();
    let res_bytes = trait_plugin::__cordis_plugin_native::on_event("echo", &req).unwrap();
    let res: trait_plugin::EchoRes = decode(&res_bytes).unwrap();
    assert_eq!(
        res,
        trait_plugin::EchoRes {
            reply: "echo: wasm".to_string(),
        }
    );

    trait_plugin::__cordis_plugin_native::dispose().unwrap();
}

#[test]
fn unsubscribe_and_reentrant_handler_management_work() {
    let harness = TestHarness::new();
    let hits = Arc::new(Mutex::new(Vec::<(u8, u32)>::new()));

    // Register 3 handlers on the same event to exercise O(1) head, middle, and tail unlinks.
    let h1 = Arc::clone(&hits);
    let sub1 = on("tick", move |n: u32| {
        h1.lock().unwrap().push((1, n));
    })
    .unwrap();
    let h2 = Arc::clone(&hits);
    let sub2 = on("tick", move |n: u32| {
        h2.lock().unwrap().push((2, n));
    })
    .unwrap();
    let h3 = Arc::clone(&hits);
    let sub3 = on("tick", move |n: u32| {
        h3.lock().unwrap().push((3, n));
    })
    .unwrap();
    assert_eq!(harness.subscriptions().len(), 3);

    harness.dispatch_event_typed("tick", &1u32).unwrap();
    assert_eq!(*hits.lock().unwrap(), vec![(1, 1), (2, 1), (3, 1)]);

    // Unsubscribe middle node in O(1).
    unsubscribe(sub2).unwrap();
    assert_eq!(harness.subscriptions().len(), 2);
    harness.dispatch_event_typed("tick", &2u32).unwrap();
    assert_eq!(
        *hits.lock().unwrap(),
        vec![(1, 1), (2, 1), (3, 1), (1, 2), (3, 2)]
    );

    // Unsubscribe head and tail nodes in O(1).
    unsubscribe(sub1).unwrap();
    unsubscribe(sub3).unwrap();
    assert!(harness.subscriptions().is_empty());

    // Dispatching after the last handler is removed returns HandlerNotFound.
    let err = harness.dispatch_event_typed("tick", &3u32).unwrap_err();
    assert_eq!(
        err,
        String::from(GuestError::HandlerNotFound("tick".to_string()))
    );

    // Re-entrant self-unsubscribe and dynamic subscription during dispatch must not panic.
    let self_sub_slot = Arc::new(Mutex::new(Option::<u64>::None));
    let self_sub_clone = Arc::clone(&self_sub_slot);
    let reentrant_hits = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let rh1 = Arc::clone(&reentrant_hits);
    let rh2 = Arc::clone(&reentrant_hits);

    let sub_a = on("reentrant", move |_: ()| {
        rh1.lock().unwrap().push("a");
        if let Some(id) = *self_sub_clone.lock().unwrap() {
            unsubscribe(id).unwrap();
        }
        let rh_new = Arc::clone(&rh2);
        on("reentrant", move |_: ()| {
            rh_new.lock().unwrap().push("dynamic");
        })
        .unwrap();
    })
    .unwrap();
    *self_sub_slot.lock().unwrap() = Some(sub_a);

    harness.dispatch_event_typed("reentrant", &()).unwrap();
    assert_eq!(*reentrant_hits.lock().unwrap(), vec!["a"]);

    // Second dispatch invokes only the dynamically registered handler; `sub_a` was unsubscribed.
    harness.dispatch_event_typed("reentrant", &()).unwrap();
    assert_eq!(*reentrant_hits.lock().unwrap(), vec!["a", "dynamic"]);
}

#[test]
fn dispatch_unregistered_event_returns_handler_not_found() {
    let harness = TestHarness::new();
    let err = harness
        .dispatch_event_typed("missing:event", &42u32)
        .unwrap_err();
    assert_eq!(
        err,
        String::from(GuestError::HandlerNotFound("missing:event".to_string()))
    );
}

#[test]
fn on_dispose_runs_in_lifo_order_and_unsubscribes_host_subscriptions() {
    let harness = TestHarness::new();
    let order = Arc::new(Mutex::new(Vec::<u32>::new()));
    let o1 = Arc::clone(&order);
    let o2 = Arc::clone(&order);

    on("noop:a", |_: ()| {}).unwrap();
    on("noop:b", |_: ()| {}).unwrap();
    assert_eq!(harness.subscriptions().len(), 2);

    on_dispose(move || o1.lock().unwrap().push(1));
    on_dispose(move || o2.lock().unwrap().push(2));

    harness.dispose_plugin().unwrap();
    assert_eq!(*order.lock().unwrap(), vec![2, 1]);
    assert!(
        harness.subscriptions().is_empty(),
        "dispose_plugin must unsubscribe all active host subscriptions"
    );
    assert!(harness.dispatch_event_typed("noop:a", &()).is_err());
}

#[test]
fn strict_postcard_decode_rejects_trailing_bytes() {
    let mut bytes = encode(&42u32).unwrap();
    assert_eq!(decode::<u32>(&bytes).unwrap(), 42);

    bytes.push(0xFF);
    let err = decode::<u32>(&bytes).unwrap_err();
    assert_eq!(err, GuestError::TrailingBytes { remaining: 1 });

    // Unit payload with trailing byte must also be rejected.
    let unit = encode(&()).unwrap();
    assert!(unit.is_empty());
    decode::<()>(&unit).unwrap();
    assert_eq!(
        decode::<()>(&[0x01]).unwrap_err(),
        GuestError::TrailingBytes { remaining: 1 }
    );
}

#[test]
fn bounded_wire_codec_rejects_oversized_payloads() {
    assert_eq!(DEFAULT_MAX_WIRE_PAYLOAD_BYTES, 1024 * 1024);
    assert_eq!(MAX_WIRE_PAYLOAD_BYTES, DEFAULT_MAX_WIRE_PAYLOAD_BYTES);

    let small = vec![7u8; 8];
    let encoded = encode_bounded(&small, 16).unwrap();
    assert_eq!(decode_bounded::<Vec<u8>>(&encoded, 16).unwrap(), small);

    // Encode exceeding limit fails deterministically with PayloadTooLarge.
    let err = encode_bounded(&vec![1u8; 64], 16).unwrap_err();
    assert!(
        matches!(err, GuestError::PayloadTooLarge { size, limit: 16 } if size > 16),
        "expected PayloadTooLarge on encode_bounded, got {err:?}"
    );

    // Decode exceeding limit fails deterministically with PayloadTooLarge before deserializing.
    let err = decode_bounded::<Vec<u8>>(&encoded, 4).unwrap_err();
    assert_eq!(
        err,
        GuestError::PayloadTooLarge {
            size: encoded.len(),
            limit: 4,
        }
    );

    // Default encode/decode also enforce DEFAULT_MAX_WIRE_PAYLOAD_BYTES.
    let oversized = vec![0u8; DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 1];
    assert!(matches!(
        encode(&oversized),
        Err(GuestError::PayloadTooLarge {
            limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES,
            ..
        })
    ));
    assert!(matches!(
        decode::<Vec<u8>>(&oversized),
        Err(GuestError::PayloadTooLarge {
            limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES,
            ..
        })
    ));
}

#[test]
fn virtual_fs_helpers_round_trip_with_mock_host() {
    let harness = TestHarness::new();
    harness.seed_file("config.bin", b"initial".to_vec());
    harness.seed_dir(
        ".",
        vec![
            DirEntry {
                name: "config.bin".to_string(),
                entry_type: EntryType::File,
            },
            DirEntry {
                name: "sub".to_string(),
                entry_type: EntryType::Directory,
            },
        ],
    );

    assert_eq!(fs::read_file("config.bin").unwrap(), b"initial");

    fs::write_file("output.bin", b"updated-payload").unwrap();
    assert_eq!(harness.read_file("output.bin").unwrap(), b"updated-payload");

    let st: Stats = fs::stat("output.bin").unwrap();
    assert_eq!(st.entry_type, EntryType::File);
    assert_eq!(st.size, 15);

    let entries = fs::read_dir(".").unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].name, "config.bin");
    assert_eq!(entries[1].entry_type, EntryType::Directory);
}

#[test]
fn call_service_and_all_five_typed_service_clients_round_trip() {
    let harness = TestHarness::new();

    assert!(!has_service(SERVICE_HTTP));

    // 1. http
    harness.mock_service_typed::<http::HttpRequest, http::HttpResponse, _>(
        SERVICE_HTTP,
        "request",
        |req| {
            Ok(http::HttpResponse {
                status: 200,
                headers: vec![("x-echo-method".to_string(), req.method)],
                body: req.url.into_bytes(),
            })
        },
    );
    assert!(has_service(SERVICE_HTTP));
    let resp = http::get("https://example.invalid/ping").unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"https://example.invalid/ping");

    // 2. timer (chained mock_service_typed for schedule + cancel)
    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct TimerTick {
        job: String,
        attempt: u32,
    }
    let scheduled = Arc::new(Mutex::new(Vec::<timer::ScheduleTimerRequest>::new()));
    let scheduled_clone = Arc::clone(&scheduled);
    harness
        .mock_service_typed::<timer::ScheduleTimerRequest, timer::ScheduleTimerResponse, _>(
            SERVICE_TIMER,
            "schedule",
            move |req| {
                let id = if req.repeat { 100 } else { 99 };
                scheduled_clone.lock().unwrap().push(req);
                Ok(timer::ScheduleTimerResponse { timer_id: id })
            },
        )
        .mock_service_typed::<timer::CancelTimerRequest, timer::CancelTimerResponse, _>(
            SERVICE_TIMER,
            "cancel",
            |req| {
                Ok(timer::CancelTimerResponse {
                    cancelled: req.timer_id == 99 || req.timer_id == 100,
                })
            },
        );

    let tick_payload = TimerTick {
        job: "sync".to_string(),
        attempt: 1,
    };
    let tid = timer::set_timeout(50, "timer:fired", &tick_payload).unwrap();
    assert_eq!(tid, 99);
    let interval_id = timer::set_interval(250, "timer:heartbeat", &42u32).unwrap();
    assert_eq!(interval_id, 100);
    let raw_tid = timer::set_timeout_raw(10, "timer:raw", vec![1, 2, 3]).unwrap();
    assert_eq!(raw_tid, 99);
    let raw_interval_id = timer::set_interval_raw(20, "timer:raw-loop", vec![4, 5]).unwrap();
    assert_eq!(raw_interval_id, 100);

    {
        let calls = scheduled.lock().unwrap();
        assert_eq!(calls.len(), 4);
        assert!(!calls[0].repeat);
        assert_eq!(
            decode::<TimerTick>(&calls[0].payload).unwrap(),
            tick_payload
        );
        assert!(calls[1].repeat);
        assert_eq!(decode::<u32>(&calls[1].payload).unwrap(), 42);
        assert_eq!(calls[2].payload, vec![1, 2, 3]);
        assert_eq!(calls[3].payload, vec![4, 5]);
    }
    assert!(timer::cancel(99).unwrap());
    assert!(timer::cancel(100).unwrap());

    // 3. logger
    let logged = Arc::new(Mutex::new(Vec::<logger::LogEntry>::new()));
    let logged_clone = Arc::clone(&logged);
    harness.mock_service_typed::<logger::LogEntry, (), _>(SERVICE_LOGGER, "log", move |entry| {
        logged_clone.lock().unwrap().push(entry);
        Ok(())
    });
    logger::info("my-plugin", "started").unwrap();
    assert_eq!(logged.lock().unwrap().len(), 1);
    assert_eq!(logged.lock().unwrap()[0].level, logger::LogLevel::Info);
    assert_eq!(logged.lock().unwrap()[0].message, "started");

    // 4. env (chained mock_service_typed for get + list)
    harness
        .mock_service_typed::<env::EnvGetRequest, env::EnvGetResponse, _>(
            SERVICE_ENV,
            "get",
            |req| {
                if req.key == "PUBLIC_MODE" {
                    Ok(env::EnvGetResponse {
                        value: Some("production".to_string()),
                    })
                } else {
                    Err(format!(
                        "capability denied: env key \"{}\" not allowed",
                        req.key
                    ))
                }
            },
        )
        .mock_service_typed::<(), env::EnvListResponse, _>(SERVICE_ENV, "list", |()| {
            Ok(env::EnvListResponse {
                keys: vec!["PUBLIC_MODE".to_string()],
            })
        });
    assert_eq!(
        env::get("PUBLIC_MODE").unwrap(),
        Some("production".to_string())
    );
    assert!(env::get("SECRET_TOKEN").is_err());
    assert_eq!(
        env::list_allowed_keys().unwrap(),
        vec!["PUBLIC_MODE".to_string()]
    );

    // 5. server (chained mock_service_typed for register_route + unregister_route)
    harness
        .mock_service_typed::<server::RegisterRouteRequest, server::RegisterRouteResponse, _>(
            SERVICE_SERVER,
            "register_route",
            |req| {
                assert_eq!(req.method, "GET");
                assert_eq!(req.path, "/health");
                Ok(server::RegisterRouteResponse { route_id: 11 })
            },
        )
        .mock_service_typed::<server::UnregisterRouteRequest, server::UnregisterRouteResponse, _>(
            SERVICE_SERVER,
            "unregister_route",
            |req| {
                Ok(server::UnregisterRouteResponse {
                    removed: req.route_id == 11,
                })
            },
        );
    let route_id = server::register_route("GET", "/health", "route:health").unwrap();
    assert_eq!(route_id, 11);
    assert!(server::unregister_route(11).unwrap());
}

#[test]
fn server_response_ergonomic_constructors_work() {
    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Greeting {
        hello: String,
    }

    let raw = HttpResponseEnvelope::new(201, vec![9, 8, 7]);
    assert_eq!(raw.status, 201);
    assert_eq!(raw.status_text, "");
    assert_eq!(
        raw.headers,
        vec![(
            "content-type".to_string(),
            cordis_package_sdk::POSTCARD_CONTENT_TYPE.to_string(),
        )]
    );
    assert_eq!(raw.body, vec![9, 8, 7]);

    let ok_bin = HttpResponseEnvelope::ok_postcard(&Greeting {
        hello: "cordis".to_string(),
    })
    .unwrap();
    assert_eq!(ok_bin.status, 200);
    assert_eq!(
        decode::<Greeting>(&ok_bin.body).unwrap(),
        Greeting {
            hello: "cordis".to_string(),
        }
    );

    let txt = HttpResponseEnvelope::text("plain text").with_status_text("OK");
    assert_eq!(txt.status, 200);
    assert_eq!(txt.status_text, "OK");
    assert_eq!(
        txt.headers,
        vec![(
            "content-type".to_string(),
            "text/plain;charset=UTF-8".to_string(),
        )]
    );
    assert_eq!(txt.body, b"plain text");

    let custom =
        HttpResponseEnvelope::with_status(404, b"missing".to_vec()).with_status_text("Not Found");
    assert_eq!(custom.status, 404);
    assert_eq!(custom.status_text, "Not Found");
    assert!(custom.headers.is_empty());
    assert_eq!(custom.body, b"missing");
}

#[test]
fn ssr_package_manager_and_fs_ext_clients_round_trip_with_chained_mocks() {
    let harness = TestHarness::new();

    // 1. ssr
    harness
        .mock_service_typed::<ssr::RenderFragmentRequest, ssr::RenderFragmentResponse, _>(
            SERVICE_SSR,
            "render_fragment",
            |req| {
                let title: String = decode(&req.props).map_err(String::from)?;
                Ok(ssr::RenderFragmentResponse {
                    head: vec![ssr::HeadElement::Meta {
                        name: "title".to_string(),
                        content: title.clone(),
                    }],
                    body: ssr::FragmentBody::Markup(format!(
                        "<section data-fragment=\"{}\">{title}</section>",
                        req.fragment
                    )),
                })
            },
        )
        .mock_service_typed::<ssr::RegisterHeadHookRequest, ssr::RegisterHeadHookResponse, _>(
            SERVICE_SSR,
            "register_head_hook",
            |req| {
                assert_eq!(req.event_name, "ssr:head");
                assert_eq!(req.priority, 10);
                Ok(ssr::RegisterHeadHookResponse { hook_id: 5 })
            },
        )
        .mock_service_typed::<ssr::UnregisterHeadHookRequest, ssr::UnregisterHeadHookResponse, _>(
            SERVICE_SSR,
            "unregister_head_hook",
            |req| {
                Ok(ssr::UnregisterHeadHookResponse {
                    removed: req.hook_id == 5,
                })
            },
        );

    let frag = ssr::render_fragment("hero", "/home", &"Welcome").unwrap();
    assert_eq!(
        frag.head,
        vec![ssr::HeadElement::Meta {
            name: "title".to_string(),
            content: "Welcome".to_string(),
        }]
    );
    assert_eq!(
        frag.body,
        ssr::FragmentBody::Markup("<section data-fragment=\"hero\">Welcome</section>".to_string())
    );
    let hook_id = ssr::register_head_hook("ssr:head", 10).unwrap();
    assert_eq!(hook_id, 5);
    assert!(ssr::unregister_head_hook(5).unwrap());

    // 2. package_manager
    let pkg = package_manager::PackageInfo {
        name: "cordis".to_string(),
        version: Some("0.1.0".to_string()),
        resolution: "workspace:*".to_string(),
        local: true,
        realpath: "/workspace/packages/cordis".to_string(),
    };
    let pkg_for_get = pkg.clone();
    let pkg_for_list = pkg.clone();
    harness
        .mock_service_typed::<
            package_manager::GetPackageRequest,
            package_manager::GetPackageResponse,
            _,
        >(SERVICE_PACKAGE_MANAGER, "get", move |req| {
            Ok(package_manager::GetPackageResponse {
                package: (req.name == "cordis").then(|| pkg_for_get.clone()),
            })
        })
        .mock_service_typed::<(), package_manager::ListPackagesResponse, _>(
            SERVICE_PACKAGE_MANAGER,
            "list",
            move |()| {
                Ok(package_manager::ListPackagesResponse {
                    packages: vec![pkg_for_list.clone()],
                })
            },
        )
        .mock_service_typed::<
            package_manager::ResolvePackageRequest,
            package_manager::ResolvePackageResponse,
            _,
        >(SERVICE_PACKAGE_MANAGER, "resolve", |req| {
            assert_eq!(req.specifier, "cordis");
            assert_eq!(req.from_dir.as_deref(), Some("/workspace"));
            Ok(package_manager::ResolvePackageResponse {
                resolved_path: Some("/workspace/packages/cordis/index.js".to_string()),
            })
        })
        .mock_service_typed::<(), package_manager::AgentInfoResponse, _>(
            SERVICE_PACKAGE_MANAGER,
            "agent",
            |()| {
                Ok(package_manager::AgentInfoResponse {
                    name: "pnpm".to_string(),
                    version: Some("10.0.0".to_string()),
                })
            },
        );

    assert_eq!(package_manager::get("cordis").unwrap(), Some(pkg.clone()));
    assert_eq!(package_manager::get("unknown").unwrap(), None);
    assert_eq!(package_manager::list().unwrap(), vec![pkg]);
    assert_eq!(
        package_manager::resolve("cordis", Some("/workspace")).unwrap(),
        Some("/workspace/packages/cordis/index.js".to_string())
    );
    let agent = package_manager::agent().unwrap();
    assert_eq!(agent.name, "pnpm");
    assert_eq!(agent.version.as_deref(), Some("10.0.0"));

    // 3. Extended WIT fs operations (mkdir, rename, remove, watch, unwatch)
    fs::mkdir("cache/nested", true).unwrap();
    assert_eq!(
        fs::stat("cache/nested").unwrap().entry_type,
        EntryType::Directory
    );
    fs::write_file("cache/a.bin", b"data").unwrap();
    fs::rename("cache/a.bin", "cache/b.bin").unwrap();
    assert_eq!(fs::read_file("cache/b.bin").unwrap(), b"data");
    fs::remove("cache/b.bin", false, false).unwrap();
    assert!(fs::read_file("cache/b.bin").is_err());
    fs::remove("cache/missing.bin", false, true).unwrap();

    let watch_id = fs::watch("cache", "fs:changed").unwrap();
    assert_eq!(
        harness.watches(),
        vec![(watch_id, "cache".to_string(), "fs:changed".to_string())]
    );
    fs::unwatch(watch_id).unwrap();
    assert!(harness.watches().is_empty());
    assert!(fs::unwatch(watch_id).is_err());

    // Raw service fallback still works alongside per-method typed handlers.
    harness.mock_service(SERVICE_SSR, |method, _payload| {
        encode(&format!("fallback:{method}")).map_err(String::from)
    });
    let fallback: String = call_service(SERVICE_SSR, "custom_op", &()).unwrap();
    assert_eq!(fallback, "fallback:custom_op");
    // Existing typed handler still takes precedence over raw fallback.
    let hook_id = ssr::register_head_hook("ssr:head", 10).unwrap();
    assert_eq!(hook_id, 5);
}

#[test]
fn cordis_plugin_schema_round_trips_via_postcard() {
    use cordis_package_sdk::{ConfigFieldType, ConfigSchema, CordisPlugin};

    struct DefaultSchemaPlugin;
    impl CordisPlugin for DefaultSchemaPlugin {
        type Config = ();
        fn init(_config: Self::Config) -> Result<Vec<u8>, String> {
            Ok(Vec::new())
        }
    }
    assert!(DefaultSchemaPlugin::schema().is_none());

    struct RichSchemaPlugin;
    impl CordisPlugin for RichSchemaPlugin {
        type Config = ();
        fn init(_config: Self::Config) -> Result<Vec<u8>, String> {
            Ok(Vec::new())
        }
        fn schema() -> Option<ConfigSchema> {
            Some(
                ConfigSchema::new()
                    .with_field("endpoint", ConfigFieldType::String, true)
                    .with_field("retries", ConfigFieldType::Int, false)
                    .with_field("tags", ConfigFieldType::Array, false)
                    .with_strict(true),
            )
        }
    }

    let schema = RichSchemaPlugin::schema().expect("schema must be present");
    let encoded = encode(&schema).expect("postcard encode schema");
    let decoded: ConfigSchema = decode(&encoded).expect("postcard decode schema");
    assert_eq!(decoded, schema);
    assert!(decoded.strict);
    assert_eq!(decoded.fields.len(), 3);
    assert!(decoded.fields["endpoint"].required);
    assert_eq!(
        decoded.fields["endpoint"].field_type,
        ConfigFieldType::String
    );
    assert!(!decoded.fields["retries"].required);
    assert_eq!(decoded.fields["tags"].field_type, ConfigFieldType::Array);
}
