#![forbid(unsafe_code)]

//! Minimal WebAssembly Component Model Cordis plugin (`cordis:plugin@0.1.0`)
//! using `cordis-package-sdk` and binary `postcard` framing (zero JSON, zero `regex`).

use cordis_package_sdk::prelude::*;

/// Plugin configuration decoded from `postcard` bytes during `lifecycle.init`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginConfig {
    pub greeting: String,
}

/// Typed plugin request payload exchanged over binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRequest {
    pub name: String,
    pub count: u32,
}

/// Typed plugin response payload returned over binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginResponse {
    pub greeting: String,
    pub count: u32,
    pub plugin: String,
}

/// Pure Rust request handler runnable on both native and `wasm32-wasip2` targets.
pub fn handle_request(greeting: &str, req: &PluginRequest) -> PluginResponse {
    let target = req.name.trim();
    let name = if target.is_empty() { "world" } else { target };
    let prefix = greeting.trim();
    let prefix = if prefix.is_empty() { "Hello" } else { prefix };
    PluginResponse {
        greeting: format!("{prefix}, {name}!"),
        count: req.count.saturating_add(1),
        plugin: "cordis-example-wasm-plugin".to_string(),
    }
}

/// Binary `postcard` round-trip handler (zero JSON wire strings).
pub fn handle_request_bytes(greeting: &str, input: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let req: PluginRequest = postcard::from_bytes(input)?;
    let res = handle_request(greeting, &req);
    postcard::to_allocvec(&res)
}

fn apply(config: PluginConfig) -> Result<(), String> {
    let greeting = config.greeting;
    on_reply("request", move |req: PluginRequest| {
        Ok(handle_request(&greeting, &req))
    })?;
    on_reply("host_greet", |req: PluginRequest| {
        call_service::<PluginRequest, PluginResponse>("greeter", "greet", &req)
            .map_err(|err| err.to_string())
    })?;
    on_dispose(|| {
        let _ = emit("lifecycle:disposed", &"cordis-example-wasm-plugin");
    });
    Ok(())
}

plugin!(PluginConfig, apply);

#[cfg(test)]
mod tests {
    use cordis_package_sdk::testing::TestHarness;

    use super::*;

    #[test]
    fn handles_request_and_increments_count() {
        let req = PluginRequest {
            name: "  Cordis  ".to_string(),
            count: 41,
        };
        let res = handle_request("Hello", &req);
        assert_eq!(res.greeting, "Hello, Cordis!");
        assert_eq!(res.count, 42);
        assert_eq!(res.plugin, "cordis-example-wasm-plugin");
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
        let output_bytes = handle_request_bytes("Hello", &encoded).expect("handle postcard bytes");
        let decoded: PluginResponse = postcard::from_bytes(&output_bytes).expect("decode response");
        assert_eq!(
            decoded,
            PluginResponse {
                greeting: "Hello, wasm!".to_string(),
                count: 8,
                plugin: "cordis-example-wasm-plugin".to_string(),
            }
        );
    }

    #[test]
    fn component_lifecycle_round_trip_with_test_harness() {
        let harness = TestHarness::new();
        let cfg = encode(&PluginConfig {
            greeting: "Welcome".to_string(),
        })
        .expect("encode config");
        __cordis_plugin_native::init(&cfg).expect("init plugin");

        let req = encode(&PluginRequest {
            name: "Cordis".to_string(),
            count: 1,
        })
        .expect("encode request");
        let reply_bytes =
            __cordis_plugin_native::on_event("request", &req).expect("dispatch request");
        let reply: PluginResponse = decode(&reply_bytes).expect("decode reply");
        assert_eq!(reply.greeting, "Welcome, Cordis!");
        assert_eq!(reply.count, 2);
        assert_eq!(reply.plugin, "cordis-example-wasm-plugin");

        __cordis_plugin_native::dispose().expect("dispose plugin");
        let disposed: Vec<String> = harness
            .emitted_events_typed("lifecycle:disposed")
            .expect("read disposed events");
        assert_eq!(disposed, vec!["cordis-example-wasm-plugin".to_string()]);
    }

    #[test]
    fn postcard_rejects_empty_payload() {
        assert!(handle_request_bytes("Hello", &[]).is_err());
    }
}
