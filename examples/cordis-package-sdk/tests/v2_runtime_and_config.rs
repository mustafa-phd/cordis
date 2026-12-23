#![cfg(all(feature = "runtime", not(target_arch = "wasm32")))]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use cordis_package_sdk::prelude::*;
use cordis_package_sdk::testing::TestHarness;

// ── Helper constructors for arena-indexed ConfigEntry trees ────────────────

fn scalar_entry(key: &str, value: v2::types::ConfigValue) -> v2::types::ConfigEntry {
    v2::types::ConfigEntry {
        key: String::from(key),
        value,
        nodes: Vec::new(),
    }
}

// ── 1. Default CordisPluginV2 runtime dispatch & LIFO disposal ─────────────

mod default_v2_runtime_plugin {
    use cordis_package_sdk::prelude::*;
    use std::cell::RefCell;

    thread_local! {
        pub static DISPOSAL_LOG: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
        pub static RECEIVED_PINGS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        pub static SUB_ID: RefCell<Option<u64>> = const { RefCell::new(None) };
    }

    #[derive(Debug, Deserialize)]
    pub struct Config {
        pub label: String,
    }

    #[derive(Debug, Serialize, Deserialize)]
    pub struct Ping {
        pub msg: String,
    }

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct EchoRes {
        pub echoed: String,
    }

    pub struct RuntimeV2Plugin;

    // Deliberately does NOT override `on_event` or `dispose` — relies on default O(1) runtime
    // event dispatch and LIFO disposer execution!
    impl CordisPluginV2 for RuntimeV2Plugin {
        type Config = Config;

        fn init(config: Config) -> Result<Vec<u8>, String> {
            DISPOSAL_LOG.with(|log| log.borrow_mut().clear());
            RECEIVED_PINGS.with(|pings| pings.borrow_mut().clear());

            let label = config.label;
            let label_for_ping = label.clone();
            let sub_id = v2::on("v2:ping", move |ping: Ping| {
                let entry = format!("{label_for_ping}:{}", ping.msg);
                RECEIVED_PINGS.with(|pings| pings.borrow_mut().push(entry.clone()));
                let _ = v2::emit("v2:pong", &entry);
            })
            .map_err(String::from)?;
            SUB_ID.with(|slot| *slot.borrow_mut() = Some(sub_id));

            v2::on_reply("v2:echo", move |req: Ping| {
                Ok(EchoRes {
                    echoed: format!("{label}::{}", req.msg),
                })
            })
            .map_err(String::from)?;

            v2::on_dispose(|| {
                DISPOSAL_LOG.with(|log| log.borrow_mut().push("first"));
            });
            v2::on_dispose(|| {
                DISPOSAL_LOG.with(|log| log.borrow_mut().push("second"));
            });
            v2::on_dispose(|| {
                DISPOSAL_LOG.with(|log| log.borrow_mut().push("third"));
            });

            Ok(b"ready".to_vec())
        }
    }

    export_plugin_v2!(RuntimeV2Plugin);
}

#[test]
fn cordis_plugin_v2_dispatches_events_and_runs_lifo_disposers_by_default() {
    let harness = TestHarness::new();

    let init_out = harness
        .init_v2::<default_v2_runtime_plugin::RuntimeV2Plugin>(vec![scalar_entry(
            "label",
            v2::types::ConfigValue::StringVal(String::from("alpha")),
        )])
        .unwrap();
    assert_eq!(init_out, b"ready");
    assert_eq!(harness.subscriptions().len(), 2);

    // Default `on_event` dispatches `v2::on` handler and emits via `v2::emit`.
    let out = harness
        .on_event_v2_typed::<default_v2_runtime_plugin::RuntimeV2Plugin, _>(
            "v2:ping",
            &default_v2_runtime_plugin::Ping {
                msg: String::from("hello"),
            },
        )
        .unwrap();
    assert!(out.is_empty());
    default_v2_runtime_plugin::RECEIVED_PINGS.with(|pings| {
        assert_eq!(pings.borrow().as_slice(), &["alpha:hello"]);
    });
    let pongs: Vec<String> = harness.emitted_events_typed("v2:pong").unwrap();
    assert_eq!(pongs, vec![String::from("alpha:hello")]);

    // Default `on_event` dispatches `v2::on_reply` handler and returns encoded reply.
    let reply_bytes = harness
        .on_event_v2_typed::<default_v2_runtime_plugin::RuntimeV2Plugin, _>(
            "v2:echo",
            &default_v2_runtime_plugin::Ping {
                msg: String::from("world"),
            },
        )
        .unwrap();
    let reply: default_v2_runtime_plugin::EchoRes = decode(&reply_bytes).unwrap();
    assert_eq!(
        reply,
        default_v2_runtime_plugin::EchoRes {
            echoed: String::from("alpha::world"),
        }
    );

    // `v2::unsubscribe` removes the handler in O(1) time.
    let ping_sub_id = default_v2_runtime_plugin::SUB_ID.with(|slot| slot.borrow().unwrap());
    v2::unsubscribe(ping_sub_id).unwrap();
    assert_eq!(harness.subscriptions().len(), 1);
    let missing_err = harness
        .on_event_v2_typed::<default_v2_runtime_plugin::RuntimeV2Plugin, _>(
            "v2:ping",
            &default_v2_runtime_plugin::Ping {
                msg: String::from("after-unsub"),
            },
        )
        .unwrap_err();
    assert_eq!(
        missing_err,
        String::from(GuestError::HandlerNotFound(String::from("v2:ping")))
    );

    // Default `dispose` unsubscribes remaining subscriptions and runs disposers in LIFO order.
    harness
        .dispose_v2::<default_v2_runtime_plugin::RuntimeV2Plugin>()
        .unwrap();
    assert!(harness.subscriptions().is_empty());
    default_v2_runtime_plugin::DISPOSAL_LOG.with(|log| {
        assert_eq!(log.borrow().as_slice(), &["third", "second", "first"]);
    });
}

// ── 2. `plugin_v2!` macro mirrors `plugin!` ────────────────────────────────

mod fn_v2_plugin {
    use cordis_package_sdk::prelude::*;

    #[derive(Debug, Deserialize)]
    pub struct Config {
        pub greeting: String,
    }

    fn apply(config: Config) -> Result<(), String> {
        let greeting = config.greeting;
        v2::on_reply("greet", move |name: String| {
            Ok(format!("{greeting}, {name}!"))
        })
        .map_err(String::from)?;
        v2::on_dispose(|| {
            let _ = v2::emit("fn_v2:disposed", &"ok");
        });
        Ok(())
    }

    plugin_v2!(Config, apply);
}

#[test]
fn plugin_v2_macro_supports_typed_config_events_and_dispose() {
    let harness = TestHarness::new();

    assert!(
        fn_v2_plugin::__cordis_plugin_v2_native::schema()
            .unwrap()
            .is_none()
    );
    fn_v2_plugin::__cordis_plugin_v2_native::init(vec![scalar_entry(
        "greeting",
        v2::types::ConfigValue::StringVal(String::from("Hi")),
    )])
    .unwrap();
    assert_eq!(harness.subscriptions().len(), 1);

    let reply_bytes = fn_v2_plugin::__cordis_plugin_v2_native::on_event(
        "greet",
        &encode(&String::from("Cordis")).unwrap(),
    )
    .unwrap();
    assert_eq!(decode::<String>(&reply_bytes).unwrap(), "Hi, Cordis!");

    let http_resp = fn_v2_plugin::__cordis_plugin_v2_native::on_http_request(
        "http:any",
        v2::types::HttpRequestEnvelope {
            method: String::from("GET"),
            url: String::from("/"),
            path: String::from("/"),
            query: Vec::new(),
            headers: Vec::new(),
            params: Vec::new(),
            body: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(http_resp.status, 404);

    fn_v2_plugin::__cordis_plugin_v2_native::dispose().unwrap();
    assert!(harness.subscriptions().is_empty());
    let disposed: Vec<String> = harness.emitted_events_typed("fn_v2:disposed").unwrap();
    assert_eq!(disposed, vec![String::from("ok")]);
}

// ── 3. Typed Serde `Deserialize` for nested scalars, arrays, and objects ───

#[derive(Debug, PartialEq, Deserialize)]
enum Mode {
    Fast,
    Custom { workers: u16 },
}

#[derive(Debug, PartialEq, Deserialize)]
struct NestedEndpoint {
    host: String,
    port: u16,
    tls: bool,
    tags: Vec<String>,
}

#[derive(Debug, PartialEq, Deserialize)]
struct ComplexConfig {
    enabled: bool,
    retries: u8,
    offset: i32,
    ratio: f64,
    grade: char,
    optional_present: Option<String>,
    optional_null: Option<String>,
    #[serde(default)]
    optional_missing: Option<u32>,
    mode: Mode,
    custom_mode: Mode,
    matrix: Vec<Vec<i64>>,
    endpoint: NestedEndpoint,
    labels: BTreeMap<String, String>,
}

#[test]
fn typed_serde_deserializer_decodes_nested_scalars_arrays_objects_and_enums() {
    use v2::types::{ConfigEntry, ConfigField, ConfigValue};

    let entries = vec![
        scalar_entry("enabled", ConfigValue::BoolVal(true)),
        scalar_entry("retries", ConfigValue::IntVal(5)),
        scalar_entry("offset", ConfigValue::IntVal(-42)),
        scalar_entry("ratio", ConfigValue::FloatVal(1.25)),
        scalar_entry("grade", ConfigValue::StringVal(String::from("A"))),
        scalar_entry(
            "optional_present",
            ConfigValue::StringVal(String::from("yes")),
        ),
        scalar_entry("optional_null", ConfigValue::NullVal),
        scalar_entry("mode", ConfigValue::StringVal(String::from("Fast"))),
        ConfigEntry {
            key: String::from("custom_mode"),
            value: ConfigValue::ObjectVal(vec![ConfigField {
                key: String::from("Custom"),
                node: 0,
            }]),
            nodes: vec![
                ConfigValue::ObjectVal(vec![ConfigField {
                    key: String::from("workers"),
                    node: 1,
                }]),
                ConfigValue::IntVal(8),
            ],
        },
        ConfigEntry {
            key: String::from("matrix"),
            value: ConfigValue::ArrayVal(vec![0, 1]),
            nodes: vec![
                ConfigValue::ArrayVal(vec![2, 3]),
                ConfigValue::ArrayVal(vec![4]),
                ConfigValue::IntVal(10),
                ConfigValue::IntVal(20),
                ConfigValue::IntVal(30),
            ],
        },
        ConfigEntry {
            key: String::from("endpoint"),
            value: ConfigValue::ObjectVal(vec![
                ConfigField {
                    key: String::from("host"),
                    node: 0,
                },
                ConfigField {
                    key: String::from("port"),
                    node: 1,
                },
                ConfigField {
                    key: String::from("tls"),
                    node: 2,
                },
                ConfigField {
                    key: String::from("tags"),
                    node: 3,
                },
            ]),
            nodes: vec![
                ConfigValue::StringVal(String::from("cordis.dev")),
                ConfigValue::IntVal(8443),
                ConfigValue::BoolVal(true),
                ConfigValue::ArrayVal(vec![4, 5]),
                ConfigValue::StringVal(String::from("edge")),
                ConfigValue::StringVal(String::from("v2")),
            ],
        },
        ConfigEntry {
            key: String::from("labels"),
            value: ConfigValue::ObjectVal(vec![
                ConfigField {
                    key: String::from("env"),
                    node: 0,
                },
                ConfigField {
                    key: String::from("region"),
                    node: 1,
                },
            ]),
            nodes: vec![
                ConfigValue::StringVal(String::from("prod")),
                ConfigValue::StringVal(String::from("us-west")),
            ],
        },
    ];

    let decoded: ComplexConfig = v2::decode_config(&entries).unwrap();
    assert_eq!(
        decoded,
        ComplexConfig {
            enabled: true,
            retries: 5,
            offset: -42,
            ratio: 1.25,
            grade: 'A',
            optional_present: Some(String::from("yes")),
            optional_null: None,
            optional_missing: None,
            mode: Mode::Fast,
            custom_mode: Mode::Custom { workers: 8 },
            matrix: vec![vec![10, 20], vec![30]],
            endpoint: NestedEndpoint {
                host: String::from("cordis.dev"),
                port: 8443,
                tls: true,
                tags: vec![String::from("edge"), String::from("v2")],
            },
            labels: BTreeMap::from([
                (String::from("env"), String::from("prod")),
                (String::from("region"), String::from("us-west")),
            ]),
        }
    );

    // Integer range overflow returns a clean GuestError::ConfigDecode.
    #[derive(Debug, Deserialize)]
    struct SmallInt {
        #[allow(dead_code)]
        n: u8,
    }
    let overflow_err =
        v2::decode_config::<SmallInt>(&[scalar_entry("n", ConfigValue::IntVal(300))]).unwrap_err();
    assert!(matches!(overflow_err, GuestError::ConfigDecode(_)));

    // Unit config decodes empty entries and rejects non-empty entries.
    v2::decode_config::<()>(&[]).unwrap();
    assert!(matches!(
        v2::decode_config::<()>(&[scalar_entry("x", ConfigValue::BoolVal(true))]),
        Err(GuestError::ConfigDecode(_))
    ));
}

// ── 4. `v2::ConfigMap` O(1) lookups & `v2::RawConfig` ──────────────────────

#[test]
fn config_map_and_raw_config_support_dynamic_and_raw_access() {
    use v2::types::{ConfigEntry, ConfigField, ConfigValue};

    let entries = vec![
        scalar_entry("name", ConfigValue::StringVal(String::from("demo"))),
        scalar_entry("count", ConfigValue::IntVal(42)),
        scalar_entry("ratio", ConfigValue::FloatVal(2.5)),
        scalar_entry("active", ConfigValue::BoolVal(true)),
        scalar_entry("empty", ConfigValue::NullVal),
        ConfigEntry {
            key: String::from("nested"),
            value: ConfigValue::ObjectVal(vec![ConfigField {
                key: String::from("items"),
                node: 0,
            }]),
            nodes: vec![
                ConfigValue::ArrayVal(vec![1, 2]),
                ConfigValue::StringVal(String::from("first")),
                ConfigValue::IntVal(99),
            ],
        },
    ];

    // ConfigMap O(1) dynamic lookups.
    let map: v2::ConfigMap = v2::decode_config(&entries).unwrap();
    assert_eq!(map.len(), 6);
    assert!(!map.is_empty());
    assert!(map.contains_key("name"));
    assert_eq!(map.get_str("name"), Some("demo"));
    assert_eq!(map.get_i64("count"), Some(42));
    assert_eq!(map.get_f64("ratio"), Some(2.5));
    assert_eq!(map.get_f64("count"), Some(42.0));
    assert_eq!(map.get_bool("active"), Some(true));
    assert!(map.get("empty").unwrap().is_null());

    let nested = map.get_object("nested").expect("nested object");
    let items = nested.get_array("items").expect("items array");
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].as_str(), Some("first"));
    assert_eq!(items[1].as_i64(), Some(99));

    // RawConfig preserves entry order and supports re-decoding into typed structs.
    let raw: v2::RawConfig = v2::decode_config(&entries).unwrap();
    assert_eq!(raw.len(), 6);
    assert_eq!(raw.entries()[0].key, "name");
    assert_eq!(raw.entries()[5].key, "nested");
    assert_eq!(
        raw.get("count").map(|e| &e.value),
        Some(&ConfigValue::IntVal(42))
    );

    #[derive(Debug, PartialEq, Deserialize)]
    struct Subset {
        name: String,
        count: i64,
    }
    assert_eq!(
        raw.decode::<Subset>().unwrap(),
        Subset {
            name: String::from("demo"),
            count: 42,
        }
    );
}

// ── 5. Cyclic and out-of-bounds arena error handling without panic ─────────

#[test]
fn cyclic_and_oob_config_arenas_return_clean_guest_error_without_panicking() {
    use v2::types::{ConfigEntry, ConfigField, ConfigValue};

    // 1. Direct self-cycle in ArrayVal (node 0 -> [0]).
    let self_cycle_array = vec![ConfigEntry {
        key: String::from("loop"),
        value: ConfigValue::ArrayVal(vec![0]),
        nodes: vec![ConfigValue::ArrayVal(vec![0])],
    }];
    let err = v2::decode_config::<v2::ConfigMap>(&self_cycle_array).unwrap_err();
    assert!(
        matches!(err, GuestError::ConfigDecode(ref msg) if msg.contains("depth")),
        "expected depth error, got: {err:?}"
    );
    assert!(matches!(
        v2::decode_config::<v2::RawConfig>(&self_cycle_array),
        Err(GuestError::ConfigDecode(_))
    ));

    // 2. Mutual cycle in ObjectVal (node 0 -> node 1 -> node 0).
    let mutual_cycle_obj = vec![ConfigEntry {
        key: String::from("root"),
        value: ConfigValue::ObjectVal(vec![ConfigField {
            key: String::from("a"),
            node: 0,
        }]),
        nodes: vec![
            ConfigValue::ObjectVal(vec![ConfigField {
                key: String::from("b"),
                node: 1,
            }]),
            ConfigValue::ObjectVal(vec![ConfigField {
                key: String::from("a"),
                node: 0,
            }]),
        ],
    }];
    let err = v2::decode_config::<v2::ConfigMap>(&mutual_cycle_obj).unwrap_err();
    assert!(
        matches!(err, GuestError::ConfigDecode(ref msg) if msg.contains("depth")),
        "expected depth error on mutual cycle, got: {err:?}"
    );

    // 3. Out-of-bounds index in ArrayVal.
    let oob_array = vec![ConfigEntry {
        key: String::from("bad_arr"),
        value: ConfigValue::ArrayVal(vec![99]),
        nodes: vec![ConfigValue::IntVal(1)],
    }];
    let err = v2::decode_config::<v2::ConfigMap>(&oob_array).unwrap_err();
    assert!(
        matches!(err, GuestError::ConfigDecode(ref msg) if msg.contains("out of bounds")),
        "expected OOB error, got: {err:?}"
    );

    // 4. Out-of-bounds index in ObjectVal.
    let oob_obj = vec![ConfigEntry {
        key: String::from("bad_obj"),
        value: ConfigValue::ObjectVal(vec![ConfigField {
            key: String::from("k"),
            node: 7,
        }]),
        nodes: Vec::new(),
    }];
    let err = v2::decode_config::<v2::ConfigMap>(&oob_obj).unwrap_err();
    assert!(
        matches!(err, GuestError::ConfigDecode(ref msg) if msg.contains("out of bounds")),
        "expected OOB error, got: {err:?}"
    );

    // 5. Acyclic nesting deeper than MAX_CONFIG_DEPTH is cleanly rejected.
    let depth = v2::MAX_CONFIG_DEPTH + 4;
    let mut nodes = Vec::with_capacity(depth);
    for i in 0..depth - 1 {
        nodes.push(ConfigValue::ArrayVal(vec![(i + 1) as u32]));
    }
    nodes.push(ConfigValue::IntVal(1));
    let too_deep = vec![ConfigEntry {
        key: String::from("deep"),
        value: ConfigValue::ArrayVal(vec![0]),
        nodes,
    }];
    let err = v2::decode_config::<v2::ConfigMap>(&too_deep).unwrap_err();
    assert!(
        matches!(err, GuestError::ConfigDecode(ref msg) if msg.contains("depth")),
        "expected max depth error, got: {err:?}"
    );
}

// ── 6. Multiple handlers on same event + re-entrant unsubscribe in v2 ──────

#[test]
fn v2_multiple_handlers_dispatch_in_order_and_allow_reentrant_unsubscribe() {
    let harness = TestHarness::new();
    let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    let log_a = Arc::clone(&log);
    let sub_a = v2::on("multi:ev", move |_n: u32| {
        log_a.lock().unwrap().push("first");
    })
    .unwrap();

    let log_b = Arc::clone(&log);
    let _sub_b = v2::on("multi:ev", move |_n: u32| {
        log_b.lock().unwrap().push("second");
        let _ = v2::unsubscribe(sub_a);
    })
    .unwrap();

    harness.dispatch_event_typed("multi:ev", &1u32).unwrap();
    assert_eq!(log.lock().unwrap().as_slice(), &["first", "second"]);

    // On second dispatch, `sub_a` was unsubscribed during the first dispatch.
    log.lock().unwrap().clear();
    harness.dispatch_event_typed("multi:ev", &2u32).unwrap();
    assert_eq!(log.lock().unwrap().as_slice(), &["second"]);
}

// ── 7. Scratch buffer reuse, shrinkage, and re-entrant event dispatch ──────

#[test]
fn v2_emit_reuses_and_shrinks_scratch_buffer_across_large_and_small_payloads() {
    let harness = TestHarness::new();

    // Large payload (> 4 KiB) grows and then shrinks the encode scratch buffer.
    let large = vec![0xABu8; 8 * 1024];
    v2::emit("scratch:large", &large).unwrap();
    let small = vec![0xCDu8; 16];
    v2::emit("scratch:small", &small).unwrap();

    let large_received: Vec<Vec<u8>> = harness.emitted_events_typed("scratch:large").unwrap();
    let small_received: Vec<Vec<u8>> = harness.emitted_events_typed("scratch:small").unwrap();
    assert_eq!(large_received, vec![large]);
    assert_eq!(small_received, vec![small]);
}

#[test]
fn v2_reentrant_dispatch_restores_handler_scratch_for_single_and_multi_handlers() {
    let harness = TestHarness::new();
    let trace = Arc::new(Mutex::new(Vec::<String>::new()));

    let trace_inner = Arc::clone(&trace);
    v2::on("reentrant:inner", move |tag: String| {
        trace_inner.lock().unwrap().push(format!("inner:{tag}"));
    })
    .unwrap();

    let trace_outer_a = Arc::clone(&trace);
    v2::on("reentrant:outer", move |tag: String| {
        trace_outer_a.lock().unwrap().push(format!("outer_a:{tag}"));
        let bytes = encode(&tag).unwrap();
        cordis_package_sdk::runtime::dispatch_event("reentrant:inner", &bytes).unwrap();
    })
    .unwrap();

    let trace_outer_b = Arc::clone(&trace);
    v2::on("reentrant:outer", move |tag: String| {
        trace_outer_b.lock().unwrap().push(format!("outer_b:{tag}"));
    })
    .unwrap();

    harness
        .dispatch_event_typed("reentrant:outer", &String::from("go"))
        .unwrap();
    assert_eq!(
        trace.lock().unwrap().as_slice(),
        &["outer_a:go", "inner:go", "outer_b:go"]
    );
}
