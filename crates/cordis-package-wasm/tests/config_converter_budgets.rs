use cordis_core::{Context, Inject};
use cordis_package_wasm::abi::{
    RenderFragmentRequest, RenderFragmentResponse, RenderTemplateRequest, RenderTemplateResponse,
    SERVICE_SSR, SsrFragmentBody, decode_postcard, encode_postcard,
};
use cordis_package_wasm::host::wit_v2::ssr::Host as _;
use cordis_package_wasm::host::{
    PluginResourceRegistry, WasmRpcService, WasmStoreState, estimate_wit_config_schema_bytes,
    from_wit_config_schema, wit_config_entries_to_template_props_bytes, wit_v2, wit_v2_schema,
};
use cordis_package_wasm::limits::WasmResourceLimits;
use cordis_package_wasm::manifest::{WasmConfigFieldType, WasmWasiPolicy};
#[cfg(feature = "template-bridge")]
use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::mpsc;

#[cfg(feature = "template-bridge")]
use cordis_package_wasm::{
    WasmConfigEntry, WasmConfigField, WasmConfigValue, config_entries_to_template_map,
    config_entries_to_template_map_bounded,
};

fn build_wit_diamond_dag(levels: usize, leaf: &str) -> Vec<wit_v2::types::ConfigEntry> {
    let mut nodes = Vec::with_capacity(levels + 1);
    for i in 0..levels {
        let next = (i + 1) as u32;
        nodes.push(wit_v2::types::ConfigValue::ArrayVal(vec![next, next]));
    }
    nodes.push(wit_v2::types::ConfigValue::StringVal(leaf.to_owned()));
    vec![wit_v2::types::ConfigEntry {
        key: "dag".to_owned(),
        value: wit_v2::types::ConfigValue::ArrayVal(vec![0]),
        nodes,
    }]
}

#[test]
fn wit_config_converter_rejects_self_cycle_and_mutual_cycle_immediately() {
    // Self-referential node: nodes[0] = ArrayVal([0, 0]).
    let self_cycle = vec![wit_v2::types::ConfigEntry {
        key: "loop".to_owned(),
        value: wit_v2::types::ConfigValue::ArrayVal(vec![0]),
        nodes: vec![wit_v2::types::ConfigValue::ArrayVal(vec![0, 0])],
    }];
    let err = wit_config_entries_to_template_props_bytes(&self_cycle, 1024 * 1024)
        .expect_err("self-cycle must fail immediately");
    assert!(
        err.contains("cycle"),
        "expected cycle error for self-cycle, got: {err}"
    );

    // Mutual cycle through an object field: nodes[0] = Object({next: 1}), nodes[1] = Array([0]).
    let mutual_cycle = vec![wit_v2::types::ConfigEntry {
        key: "mutual".to_owned(),
        value: wit_v2::types::ConfigValue::ArrayVal(vec![0]),
        nodes: vec![
            wit_v2::types::ConfigValue::ObjectVal(vec![wit_v2::types::ConfigField {
                key: "next".to_owned(),
                node: 1,
            }]),
            wit_v2::types::ConfigValue::ArrayVal(vec![0]),
        ],
    }];
    let err = wit_config_entries_to_template_props_bytes(&mutual_cycle, 1024 * 1024)
        .expect_err("mutual cycle must fail immediately");
    assert!(
        err.contains("cycle"),
        "expected cycle error for mutual cycle, got: {err}"
    );
}

#[test]
fn wit_config_converter_fails_fast_on_63_level_diamond_dag() {
    let dag = build_wit_diamond_dag(63, "x");
    let err = wit_config_entries_to_template_props_bytes(&dag, 1024 * 1024)
        .expect_err("63-level diamond DAG must fail fast on node/byte budget");
    assert!(
        err.contains("node count") || err.contains("payload"),
        "expected node or byte budget error, got: {err}"
    );
}

#[test]
fn wit_config_converter_enforces_shared_budget_across_entries() {
    // 10 entries each with a 128-byte string -> individually under 256 bytes, collectively > 256.
    let entries: Vec<wit_v2::types::ConfigEntry> = (0..10)
        .map(|i| wit_v2::types::ConfigEntry {
            key: format!("k{i}"),
            value: wit_v2::types::ConfigValue::StringVal("a".repeat(128)),
            nodes: Vec::new(),
        })
        .collect();
    let err = wit_config_entries_to_template_props_bytes(&entries, 256)
        .expect_err("shared byte budget across entries must be enforced");
    assert!(
        err.contains("exceeds maximum allowed"),
        "expected byte budget error, got: {err}"
    );
}

#[test]
fn wit_config_converter_accepts_valid_nested_acyclic_props() {
    let entries = vec![
        wit_v2::types::ConfigEntry {
            key: "title".to_owned(),
            value: wit_v2::types::ConfigValue::StringVal("Hello".to_owned()),
            nodes: Vec::new(),
        },
        wit_v2::types::ConfigEntry {
            key: "nested".to_owned(),
            value: wit_v2::types::ConfigValue::ObjectVal(vec![
                wit_v2::types::ConfigField {
                    key: "items".to_owned(),
                    node: 0,
                },
                wit_v2::types::ConfigField {
                    key: "count".to_owned(),
                    node: 2,
                },
            ]),
            nodes: vec![
                // Shared acyclic reference to node 1 is valid when within budget.
                wit_v2::types::ConfigValue::ArrayVal(vec![1, 1]),
                wit_v2::types::ConfigValue::StringVal("tag".to_owned()),
                wit_v2::types::ConfigValue::IntVal(2),
            ],
        },
    ];
    let encoded = wit_config_entries_to_template_props_bytes(&entries, 4096)
        .expect("valid nested acyclic props must succeed");
    assert!(!encoded.is_empty());
    assert!(encoded.len() <= 4096);
}

#[test]
fn wit_config_schema_estimator_and_converter_guard_empty_and_whitespace_fields() {
    let empty_count = 10_000usize;
    let empty_fields: Vec<wit_v2_schema::ConfigFieldSchema> = (0..empty_count)
        .map(|_| wit_v2_schema::ConfigFieldSchema {
            name: String::new(),
            field_type: wit_v2_schema::ConfigFieldType::StringType,
            required: false,
        })
        .collect();
    let empty_schema = wit_v2_schema::ConfigSchema {
        fields: empty_fields,
        strict: true,
    };

    let estimated = estimate_wit_config_schema_bytes(&empty_schema);
    assert!(
        estimated >= empty_count * 2,
        "empty-named ConfigFieldSchema items must incur non-zero per-field overhead, got {estimated}"
    );

    // Even if passed directly to from_wit_config_schema, empty-field floods short-circuit
    // before HashMap::with_capacity(schema.fields.len()) and fail validate().
    let converted_empty = from_wit_config_schema(empty_schema);
    assert_eq!(converted_empty.fields.len(), 1);
    let err = converted_empty
        .validate()
        .expect_err("empty field name must fail schema validation");
    assert!(
        err.to_string().contains("cannot be empty"),
        "unexpected error: {err}"
    );

    // Whitespace-only field names are also guarded.
    let ws_schema = wit_v2_schema::ConfigSchema {
        fields: vec![
            wit_v2_schema::ConfigFieldSchema {
                name: "valid".to_owned(),
                field_type: wit_v2_schema::ConfigFieldType::IntType,
                required: true,
            },
            wit_v2_schema::ConfigFieldSchema {
                name: "   \t ".to_owned(),
                field_type: wit_v2_schema::ConfigFieldType::BoolType,
                required: false,
            },
        ],
        strict: false,
    };
    let converted_ws = from_wit_config_schema(ws_schema);
    assert_eq!(converted_ws.fields.len(), 1);
    assert!(converted_ws.validate().is_err());

    // Valid schema still converts and validates normally.
    let valid_schema = wit_v2_schema::ConfigSchema {
        fields: vec![
            wit_v2_schema::ConfigFieldSchema {
                name: "endpoint".to_owned(),
                field_type: wit_v2_schema::ConfigFieldType::StringType,
                required: true,
            },
            wit_v2_schema::ConfigFieldSchema {
                name: "retries".to_owned(),
                field_type: wit_v2_schema::ConfigFieldType::IntType,
                required: false,
            },
        ],
        strict: true,
    };
    assert!(
        estimate_wit_config_schema_bytes(&valid_schema) >= 4 + "endpoint".len() + "retries".len()
    );
    let converted_valid = from_wit_config_schema(valid_schema);
    converted_valid.validate().expect("valid schema must pass");
    assert_eq!(converted_valid.fields.len(), 2);
    assert_eq!(
        converted_valid.fields["endpoint"].field_type,
        WasmConfigFieldType::String
    );
    assert!(converted_valid.fields["endpoint"].required);
    assert!(converted_valid.strict);
}

#[tokio::test]
async fn ssr_host_render_fragment_and_template_enforce_post_expansion_payload_limits() {
    let bridge_calls = Arc::new(AtomicUsize::new(0));
    let bridge_calls_handler = Arc::clone(&bridge_calls);

    let ssr_service = Arc::new(WasmRpcService::new(
        SERVICE_SSR,
        move |method: &str, payload: Vec<u8>| {
            let calls = Arc::clone(&bridge_calls_handler);
            let method = method.to_owned();
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                match method.as_str() {
                    "render_fragment" => {
                        let req: RenderFragmentRequest =
                            decode_postcard(&payload).map_err(|e| e.to_string())?;
                        encode_postcard(&RenderFragmentResponse {
                            head: Vec::new(),
                            body: SsrFragmentBody::Markup(format!(
                                "<section data-frag=\"{}\" data-props=\"{}\"/>",
                                req.fragment,
                                req.props.len()
                            )),
                        })
                        .map_err(|e| e.to_string())
                    }
                    "render_template" => {
                        let req: RenderTemplateRequest =
                            decode_postcard(&payload).map_err(|e| e.to_string())?;
                        encode_postcard(&RenderTemplateResponse {
                            html: format!(
                                "<div data-tpl=\"{}\" data-props=\"{}\"/>",
                                req.template_id,
                                req.props.len()
                            ),
                        })
                        .map_err(|e| e.to_string())
                    }
                    other => Err(format!("unexpected SSR method: {other}")),
                }
            })
        },
    ));

    let make_state = |max_payload_bytes: usize| {
        let ctx = Context::new();
        ctx.provide_named(SERVICE_SSR, ssr_service.clone()).unwrap();
        let limits = WasmResourceLimits {
            max_payload_bytes,
            ..WasmResourceLimits::default()
        };
        let (event_tx, _event_rx) = mpsc::channel(8);
        let resources = PluginResourceRegistry::new(&ctx, limits.max_subscriptions);
        WasmStoreState::new(
            Arc::from("ssr-budget-plugin"),
            ctx,
            Inject::from([SERVICE_SSR]),
            &limits,
            &WasmWasiPolicy::default(),
            None,
            Arc::new(HashSet::new()),
            None,
            None,
            None,
            None,
            event_tx,
            None,
            None,
            resources,
            None,
            None,
        )
    };

    // 5-level diamond DAG with a 16-byte leaf:
    // Flat wire size is small (~120 bytes), but expanded payload has 32 copies of the 16-byte leaf
    // (> 512 bytes), exceeding max_payload_bytes = 256.
    let expanding_props = build_wit_diamond_dag(5, "0123456789abcdef");

    let mut tight = make_state(256);
    let frag_err = tight
        .render_fragment(wit_v2::ssr::RenderFragmentRequest {
            fragment: "hero".to_owned(),
            path: "/".to_owned(),
            props: expanding_props.clone(),
        })
        .await
        .expect_err("render_fragment must reject expanded props exceeding max_payload_bytes");
    assert!(
        frag_err.contains("exceeds maximum allowed"),
        "unexpected render_fragment error: {frag_err}"
    );

    let tpl_err = tight
        .render_template(wit_v2::ssr::RenderTemplateRequest {
            template_id: "card".to_owned(),
            props: expanding_props.clone(),
        })
        .await
        .expect_err("render_template must reject expanded props exceeding max_payload_bytes");
    assert!(
        tpl_err.contains("exceeds maximum allowed"),
        "unexpected render_template error: {tpl_err}"
    );
    assert_eq!(
        bridge_calls.load(Ordering::SeqCst),
        0,
        "oversized expanded props must be rejected before calling SERVICE_SSR"
    );

    // Also test post_estimated = fragment + path + props_bytes.len() > max_payload_bytes even when
    // props_bytes.len() itself <= max_payload_bytes.
    let medium_props = build_wit_diamond_dag(3, "0123456789abcdef"); // 8 * 16 = 128B leaf bytes
    let encoded_medium =
        wit_config_entries_to_template_props_bytes(&medium_props, 4096).expect("encode medium");
    let boundary_limit = encoded_medium.len() + 20;
    let mut boundary_state = make_state(boundary_limit);
    let combined_frag_err = boundary_state
        .render_fragment(wit_v2::ssr::RenderFragmentRequest {
            fragment: "f".repeat(16),
            path: "/".repeat(16),
            props: medium_props.clone(),
        })
        .await
        .expect_err("combined fragment + path + props_bytes.len() must be enforced");
    assert!(
        combined_frag_err.contains("payload size")
            && combined_frag_err.contains("exceeds maximum allowed"),
        "unexpected combined render_fragment error: {combined_frag_err}"
    );
    let combined_tpl_err = boundary_state
        .render_template(wit_v2::ssr::RenderTemplateRequest {
            template_id: "t".repeat(25),
            props: medium_props.clone(),
        })
        .await
        .expect_err("combined template_id + props_bytes.len() must be enforced");
    assert!(
        combined_tpl_err.contains("payload size")
            && combined_tpl_err.contains("exceeds maximum allowed"),
        "unexpected combined render_template error: {combined_tpl_err}"
    );
    assert_eq!(bridge_calls.load(Ordering::SeqCst), 0);

    // Valid nested props within max_payload_bytes succeed for both render_fragment & render_template.
    let mut generous = make_state(4096);
    let frag_ok = generous
        .render_fragment(wit_v2::ssr::RenderFragmentRequest {
            fragment: "hero".to_owned(),
            path: "/home".to_owned(),
            props: medium_props.clone(),
        })
        .await
        .expect("valid render_fragment must succeed");
    match frag_ok.body {
        wit_v2::ssr::FragmentBody::Markup(html) => {
            assert!(
                html.contains(&format!("data-props=\"{}\"", encoded_medium.len())),
                "unexpected fragment html: {html}"
            );
        }
        other => panic!("expected markup body, got {other:?}"),
    }

    let tpl_ok = generous
        .render_template(wit_v2::ssr::RenderTemplateRequest {
            template_id: "card".to_owned(),
            props: medium_props,
        })
        .await
        .expect("valid render_template must succeed");
    assert!(
        tpl_ok
            .html
            .contains(&format!("data-props=\"{}\"", encoded_medium.len())),
        "unexpected template html: {}",
        tpl_ok.html
    );
    assert_eq!(bridge_calls.load(Ordering::SeqCst), 2);
}

#[cfg(feature = "template-bridge")]
#[test]
fn config_entries_to_template_map_rejects_cycles_and_diamond_dag_and_accepts_valid_props() {
    // 1. Self-referential node: nodes[0] = Array([0, 0]).
    let self_cycle = vec![WasmConfigEntry {
        key: "loop".to_owned(),
        value: WasmConfigValue::Array(vec![0]),
        nodes: vec![WasmConfigValue::Array(vec![0, 0])],
    }];
    let err =
        config_entries_to_template_map(&self_cycle).expect_err("self-cycle must fail immediately");
    assert!(err.contains("cycle"), "expected cycle error, got: {err}");

    // 2. Mutual object/array cycle.
    let mutual_cycle = vec![WasmConfigEntry {
        key: "mutual".to_owned(),
        value: WasmConfigValue::Object(vec![WasmConfigField {
            key: "a".to_owned(),
            node: 0,
        }]),
        nodes: vec![
            WasmConfigValue::Array(vec![1]),
            WasmConfigValue::Object(vec![WasmConfigField {
                key: "back".to_owned(),
                node: 0,
            }]),
        ],
    }];
    let err = config_entries_to_template_map(&mutual_cycle)
        .expect_err("mutual cycle must fail immediately");
    assert!(err.contains("cycle"), "expected cycle error, got: {err}");

    // 3. 63-level diamond DAG fails fast on default node/byte caps without OOM.
    let mut dag_nodes = Vec::with_capacity(64);
    for i in 0..63 {
        let next = (i + 1) as u32;
        dag_nodes.push(WasmConfigValue::Array(vec![next, next]));
    }
    dag_nodes.push(WasmConfigValue::String("x".to_owned()));
    let dag = vec![WasmConfigEntry {
        key: "dag".to_owned(),
        value: WasmConfigValue::Array(vec![0]),
        nodes: dag_nodes,
    }];
    let err = config_entries_to_template_map(&dag)
        .expect_err("63-level diamond DAG must fail fast on node/byte budget");
    assert!(
        err.contains("node count") || err.contains("payload"),
        "expected budget error, got: {err}"
    );

    // 4. Custom bounded helper enforces tight node and byte budgets across multiple entries.
    let valid_nested = vec![
        WasmConfigEntry {
            key: "user".to_owned(),
            value: WasmConfigValue::Object(vec![
                WasmConfigField {
                    key: "name".to_owned(),
                    node: 0,
                },
                WasmConfigField {
                    key: "roles".to_owned(),
                    node: 1,
                },
            ]),
            nodes: vec![
                WasmConfigValue::String("Ada".to_owned()),
                WasmConfigValue::Array(vec![2, 2]),
                WasmConfigValue::String("admin".to_owned()),
            ],
        },
        WasmConfigEntry::scalar("active", WasmConfigValue::Bool(true)),
    ];
    assert!(config_entries_to_template_map_bounded(&valid_nested, 3, 4096).is_err());
    assert!(config_entries_to_template_map_bounded(&valid_nested, 64, 10).is_err());

    // 5. Valid nested acyclic props convert normally.
    let map = config_entries_to_template_map(&valid_nested).expect("valid nested props");
    assert_eq!(
        map.get("active"),
        Some(&cordis_template::TemplateValue::Bool(true))
    );
    let expected_user = cordis_template::TemplateValue::Map(HashMap::from([
        (
            "name".to_owned(),
            cordis_template::TemplateValue::String("Ada".to_owned()),
        ),
        (
            "roles".to_owned(),
            cordis_template::TemplateValue::List(vec![
                cordis_template::TemplateValue::String("admin".to_owned()),
                cordis_template::TemplateValue::String("admin".to_owned()),
            ]),
        ),
    ]));
    assert_eq!(map.get("user"), Some(&expected_user));
}
