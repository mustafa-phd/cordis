#![forbid(unsafe_code)]
use cordis_package_sdk::{decode, encode};
use {{crate_name}}::{
    PluginConfig, PluginRequest, PluginResponse, handle_request, handle_request_bytes,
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
fn handles_blank_name_and_greeting_with_defaults() {
    let req = PluginRequest {
        name: "   ".to_string(),
        count: 0,
    };
    let res = handle_request("   ", &req);
    assert_eq!(res.greeting, "Hello, world!");
    assert_eq!(res.count, 1);

    let trimmed = handle_request(
        "  Welcome  ",
        &PluginRequest {
            name: "Cordis".to_string(),
            count: u32::MAX,
        },
    );
    assert_eq!(trimmed.greeting, "Welcome, Cordis!");
    assert_eq!(trimmed.count, u32::MAX);
}

#[test]
fn postcard_binary_round_trip() {
    let cfg_bytes = encode(&PluginConfig {
        greeting: "Welcome".to_string(),
    })
    .expect("encode config");
    let cfg: PluginConfig = decode(&cfg_bytes).expect("decode config");

    let req = PluginRequest {
        name: "wasm".to_string(),
        count: 7,
    };
    let encoded = encode(&req).expect("encode request");
    let output_bytes = handle_request_bytes(&cfg.greeting, &encoded).expect("handle postcard bytes");
    let decoded: PluginResponse = decode(&output_bytes).expect("decode response");
    assert_eq!(
        decoded,
        PluginResponse {
            greeting: "Welcome, wasm!".to_string(),
            count: 8,
            plugin: "{{project_name}}".to_string(),
        }
    );
}

#[test]
fn postcard_rejects_empty_payload() {
    assert!(handle_request_bytes("Hello", &[]).is_err());
}
