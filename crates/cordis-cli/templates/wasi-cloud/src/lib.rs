#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]

//! Minimal Cordis WASI Cloud plugin (`cordis:plugin@1.0.0` + `cordis:wasi-cloud@0.1.0`)
//! targeting `wasm32-wasip2` with pure-Rust testable state and variable helpers.

use cordis_package_sdk::{CordisPlugin, decode, encode, export_plugin, provide, wasi_cloud};

/// Formats a greeting using the `greeting` runtime variable with a safe default.
pub fn format_greeting(greeting: Option<&str>, target: &str) -> String {
    let prefix = greeting.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("Hello");
    format!("{prefix}, {target} from {{project_name}} (cordis:wasi-cloud)\n")
}

/// Builds a normalized key-value key under the plugin's namespace.
pub fn kv_key(key: &str) -> String {
    let trimmed = key.trim().trim_start_matches('/');
    format!("{{project_name}}:{trimmed}")
}

/// Component Model plugin implementation exercising WASI Cloud config, key-value, and logging.
pub struct Plugin;

impl CordisPlugin for Plugin {
    type Config = ();

    fn apply(_config: Self::Config) -> Result<(), String> {
        let greeting = wasi_cloud::config::get("greeting").ok().flatten();
        if let Ok(store) = wasi_cloud::kv::Store::open("default") {
            let startup_msg = format_greeting(greeting.as_deref(), "world");
            let _ = store.set_str(&kv_key("last_greeting"), &startup_msg);
            wasi_cloud::logging::info("{{project_name}}", startup_msg.trim());
        }
        provide("{{project_name}}", |method, payload| match method {
            "greet" => {
                let target: String = if payload.is_empty() {
                    "world".to_string()
                } else {
                    decode(payload).map_err(|err| err.to_string())?
                };
                let greeting = wasi_cloud::config::get("greeting").map_err(|err| err.to_string())?;
                let message = format_greeting(greeting.as_deref(), &target);
                let store = wasi_cloud::kv::Store::open("default").map_err(|err| err.to_string())?;
                store.set_str(&kv_key("last_greeting"), &message).map_err(|err| err.to_string())?;
                wasi_cloud::logging::info("{{project_name}}", message.trim());
                encode(&message).map_err(|err| err.to_string())
            }
            other => Err(format!("unknown method: {other}")),
        })
    }
}

export_plugin!(Plugin);
