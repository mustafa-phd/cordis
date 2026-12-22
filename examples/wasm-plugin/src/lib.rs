#![forbid(unsafe_code)]

//! Minimal WebAssembly Component Model Cordis plugin (`cordis:plugin@0.2.0`)
//! using `cordis-package-sdk` (`CordisPluginV2`) and binary `postcard` event framing
//! (zero JSON, zero `regex`).

use cordis_package_sdk::v2::{self, CordisPluginV2};
use cordis_package_sdk::{decode, encode, export_plugin_v2};
use serde::{Deserialize, Serialize};

fn default_greeting() -> String {
    "Hello".to_string()
}

/// Typed plugin configuration decoded directly from `cordis:plugin@0.2.0`
/// `config-entry` items during `lifecycle.init`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginConfig {
    #[serde(default = "default_greeting")]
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

/// Component Model plugin implementation for `cordis:plugin@0.2.0`.
pub struct ExamplePlugin;

impl CordisPluginV2 for ExamplePlugin {
    type Config = PluginConfig;

    fn init(config: Self::Config) -> Result<Vec<u8>, String> {
        let greeting = config.greeting;
        v2::on_reply("request", move |req: PluginRequest| {
            Ok(handle_request(&greeting, &req))
        })
        .map_err(|err| err.to_string())?;
        v2::on_reply("host_greet", |req: PluginRequest| {
            let payload = encode(&req).map_err(|err| err.to_string())?;
            let reply_bytes = v2::service::call("greeter", "greet", &payload)?;
            decode::<PluginResponse>(&reply_bytes).map_err(|err| err.to_string())
        })
        .map_err(|err| err.to_string())?;
        v2::on_dispose(|| {
            let _ = v2::emit("lifecycle:disposed", &"cordis-example-wasm-plugin");
        });
        Ok(Vec::new())
    }
}

export_plugin_v2!(ExamplePlugin);
