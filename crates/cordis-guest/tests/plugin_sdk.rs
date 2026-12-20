use cordis_guest::fs::{DirEntry, EntryType, Stats};
use cordis_guest::prelude::*;
use cordis_guest::testing::TestHarness;
use std::sync::{Arc, Mutex};

// ── Concise <40-line typed plugin using `plugin!` ──────────────────────────

mod hello_plugin {
    use cordis_guest::prelude::*;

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
    use cordis_guest::prelude::*;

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
    let hits = Arc::new(Mutex::new(Vec::<u32>::new()));
    let hits_clone = Arc::clone(&hits);

    let sub_id = on("tick", move |n: u32| {
        hits_clone.lock().unwrap().push(n);
    })
    .unwrap();
    assert_eq!(harness.subscriptions().len(), 1);

    harness.dispatch_event_typed("tick", &1u32).unwrap();
    assert_eq!(*hits.lock().unwrap(), vec![1]);

    unsubscribe(sub_id).unwrap();
    assert!(harness.subscriptions().is_empty());

    harness.dispatch_event_typed("tick", &2u32).unwrap();
    assert_eq!(*hits.lock().unwrap(), vec![1]);
}

#[test]
fn on_dispose_runs_in_lifo_order_and_clears_handlers() {
    let harness = TestHarness::new();
    let order = Arc::new(Mutex::new(Vec::<u32>::new()));
    let o1 = Arc::clone(&order);
    let o2 = Arc::clone(&order);

    on("noop", |_: ()| {}).unwrap();
    on_dispose(move || o1.lock().unwrap().push(1));
    on_dispose(move || o2.lock().unwrap().push(2));

    harness.dispose_plugin().unwrap();
    assert_eq!(*order.lock().unwrap(), vec![2, 1]);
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

    // 2. timer
    harness.mock_service(SERVICE_TIMER, |method, payload| match method {
        "schedule" => {
            let req: timer::ScheduleTimerRequest = decode(payload).map_err(String::from)?;
            assert_eq!(req.delay_ms, 50);
            encode(&timer::ScheduleTimerResponse { timer_id: 99 }).map_err(String::from)
        }
        "cancel" => {
            let req: timer::CancelTimerRequest = decode(payload).map_err(String::from)?;
            encode(&timer::CancelTimerResponse {
                cancelled: req.timer_id == 99,
            })
            .map_err(String::from)
        }
        other => Err(format!("unknown method {other}")),
    });
    let tid = timer::set_timeout(50, "timer:fired", vec![1, 2, 3]).unwrap();
    assert_eq!(tid, 99);
    assert!(timer::cancel(99).unwrap());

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

    // 4. env
    harness.mock_service(SERVICE_ENV, |method, payload| match method {
        "get" => {
            let req: env::EnvGetRequest = decode(payload).map_err(String::from)?;
            if req.key == "PUBLIC_MODE" {
                encode(&env::EnvGetResponse {
                    value: Some("production".to_string()),
                })
                .map_err(String::from)
            } else {
                Err(format!(
                    "capability denied: env key \"{}\" not allowed",
                    req.key
                ))
            }
        }
        "list" => {
            decode::<()>(payload).map_err(String::from)?;
            encode(&env::EnvListResponse {
                keys: vec!["PUBLIC_MODE".to_string()],
            })
            .map_err(String::from)
        }
        other => Err(format!("unknown method {other}")),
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

    // 5. server
    harness.mock_service(SERVICE_SERVER, |method, payload| match method {
        "register_route" => {
            let req: server::RegisterRouteRequest = decode(payload).map_err(String::from)?;
            assert_eq!(req.method, "GET");
            assert_eq!(req.path, "/health");
            encode(&server::RegisterRouteResponse { route_id: 11 }).map_err(String::from)
        }
        "unregister_route" => {
            let req: server::UnregisterRouteRequest = decode(payload).map_err(String::from)?;
            encode(&server::UnregisterRouteResponse {
                removed: req.route_id == 11,
            })
            .map_err(String::from)
        }
        other => Err(format!("unknown method {other}")),
    });
    let route_id = server::register_route("GET", "/health", "route:health").unwrap();
    assert_eq!(route_id, 11);
    assert!(server::unregister_route(11).unwrap());
}
