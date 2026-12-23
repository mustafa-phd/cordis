#![forbid(unsafe_code)]

//! Minimal WebAssembly Component Model Cordis plugin (`cordis:plugin@1.0.0`)
//! using `cordis-package-sdk` (`CordisPlugin`) and binary `postcard` byte-bus framing
//! (zero JSON, zero `regex`).

use cordis_package_sdk::{CordisPlugin, call, decode, emit, encode, export_plugin, on_dispose, provide};
use serde::{Deserialize, Serialize};

fn default_greeting() -> String {
  "Hello".to_string()
}

/// Typed plugin configuration decoded from `postcard` bytes during `guest.apply`.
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
  PluginResponse { greeting: format!("{prefix}, {name}!"), count: req.count.saturating_add(1), plugin: "cordis-example-wasm-plugin".to_string() }
}

/// Binary `postcard` round-trip handler (zero JSON wire strings).
pub fn handle_request_bytes(greeting: &str, input: &[u8]) -> Result<Vec<u8>, postcard::Error> {
  let req: PluginRequest = postcard::from_bytes(input)?;
  let res = handle_request(greeting, &req);
  postcard::to_allocvec(&res)
}

/// Component Model plugin implementation for `cordis:plugin@1.0.0`.
pub struct ExamplePlugin;

impl CordisPlugin for ExamplePlugin {
  type Config = PluginConfig;

  fn apply(config: Self::Config) -> Result<(), String> {
    let greeting = config.greeting;
    provide("example", move |method, payload| match method {
      "request" => {
        let req: PluginRequest = decode(payload).map_err(|err| err.to_string())?;
        let reply = handle_request(&greeting, &req);
        encode(&reply).map_err(|err| err.to_string())
      }
      "host_greet" => {
        let req: PluginRequest = decode(payload).map_err(|err| err.to_string())?;
        let reply: PluginResponse = call("greeter", "greet", &req)?;
        encode(&reply).map_err(|err| err.to_string())
      }
      other => Err(format!("unknown method: {other}")),
    })?;
    on_dispose(|| {
      let _ = emit("lifecycle:disposed", &"cordis-example-wasm-plugin");
    });
    Ok(())
  }
}

export_plugin!(ExamplePlugin);
