use cordis_package_sdk::testing::TestHarness;
use cordis_package_sdk::v2::types::{ConfigEntry, ConfigValue};
use cordis_package_sdk::{decode, encode};
use {{crate_name}}::{
    PluginRequest, PluginResponse, __cordis_plugin_v2_native, handle_request, handle_request_bytes,
};

#[test]
fn handles_request_and_increments_count() {
    let req = PluginRequest {
        name: "  Cordis  ".to_string(),
        count: 41,
    };
    let res = handle_request("Hello", &req);
    assert_eq!(res.greeting, "Hello, Cordis!");
    assert_eq!(res.count, 42);
    assert_eq!(res.plugin, "{{project_name}}");
}

#[test]
fn handles_blank_name_with_default() {
    let req = PluginRequest {
        name: "   ".to_string(),
        count: 0,
    };
    let res = handle_request("Hello", &req);
    assert_eq!(res.greeting, "Hello, world!");
    assert_eq!(res.count, 1);
}

#[test]
fn postcard_binary_round_trip() {
    let req = PluginRequest {
        name: "wasm".to_string(),
        count: 7,
    };
    let encoded = postcard::to_allocvec(&req).expect("encode request");
    let out = handle_request_bytes("Hello", &encoded).expect("handle postcard bytes");
    let decoded: PluginResponse = postcard::from_bytes(&out).expect("decode response");
    assert_eq!(
        decoded,
        PluginResponse {
            greeting: "Hello, wasm!".to_string(),
            count: 8,
            plugin: "{{project_name}}".to_string(),
        }
    );
}

#[test]
fn component_v2_lifecycle_round_trip_with_test_harness() {
    let harness = TestHarness::new();
    let cfg = vec![ConfigEntry {
        key: "greeting".to_string(),
        value: ConfigValue::StringVal("Welcome".to_string()),
        nodes: Vec::new(),
    }];
    __cordis_plugin_v2_native::init(cfg).expect("init plugin");

    let req = encode(&PluginRequest {
        name: "Cordis".to_string(),
        count: 1,
    })
    .expect("encode request");
    let reply_bytes =
        __cordis_plugin_v2_native::on_event("request", &req).expect("dispatch request");
    let reply: PluginResponse = decode(&reply_bytes).expect("decode reply");
    assert_eq!(reply.greeting, "Welcome, Cordis!");
    assert_eq!(reply.count, 2);
    assert_eq!(reply.plugin, "{{project_name}}");

    __cordis_plugin_v2_native::dispose().expect("dispose plugin");
    let disposed: Vec<String> = harness
        .emitted_events_typed("lifecycle:disposed")
        .expect("read disposed events");
    assert_eq!(disposed, vec!["{{project_name}}".to_string()]);
}

#[test]
fn postcard_rejects_empty_payload() {
    assert!(handle_request_bytes("Hello", &[]).is_err());
}
