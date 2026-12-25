#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]

//! Minimal Cordis WASI Cloud plugin (`cordis:wasi-cloud@0.1.0`) targeting
//! `wasm32-wasip2` with pure-Rust testable state and variable helpers.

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
