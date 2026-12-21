use super::catalog::{CANONICAL_CORDIS_PLUGIN_WIT, TemplateFile};

pub(super) const WASM_PLUGIN_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "rust-toolchain.toml",
        contents: r#"[toolchain]
channel = "1.100.1"
components = ["rustfmt", "clippy"]
targets = ["wasm32-wasip2"]
"#,
    },
    TemplateFile {
        path: "Cargo.toml",
        contents: r#"[workspace]
resolver = "3"

[package]
name = "{{project_name}}"
version = "0.1.0"
edition = "2024"
rust-version = "1.100.1"
publish = false

[lib]
crate-type = ["cdylib", "rlib"]

[dependencies]
cordis-guest = "0.1.0"
postcard = { version = "1.2.0", features = ["alloc"] }
serde = { version = "1.0.230", features = ["derive"] }
"#,
    },
    TemplateFile {
        path: "cordis.yml",
        contents: r#"# Cordis configuration for {{project_name}} (cordis:plugin@0.1.0)
# Develop with live reload using `cordis dev` (ephemeral ML-DSA-65 dev signing).
# For signed production builds:
#   cordis keygen
#   cordis build --release --sign-key ./cordis.key
#   cordis run --trust-key ./cordis.pub
# Validate with `cordis check`, diagnose with `cordis doctor`, and run tests with `cargo test`.
- id: {{project_name}}
  name: ./target/wasm32-wasip2/release/{{crate_name}}.wasm
  source: .
  config:
    greeting: Hello
"#,
    },
    TemplateFile {
        path: "src/lib.rs",
        contents: r#"#![forbid(unsafe_code)]

//! Minimal WebAssembly Component Model Cordis plugin (`cordis:plugin@0.1.0`)
//! using `cordis-guest` and binary `postcard` framing (zero JSON, zero `regex`).

use cordis_guest::prelude::*;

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
        plugin: "{{project_name}}".to_string(),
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
    on_dispose(|| {
        let _ = emit("lifecycle:disposed", &"{{project_name}}");
    });
    Ok(())
}

plugin!(PluginConfig, apply);

#[cfg(test)]
mod tests {
    use cordis_guest::testing::TestHarness;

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
        assert_eq!(reply.plugin, "{{project_name}}");

        __cordis_plugin_native::dispose().expect("dispose plugin");
        let disposed: Vec<String> = harness
            .emitted_events_typed("lifecycle:disposed")
            .expect("read disposed events");
        assert_eq!(disposed, vec!["{{project_name}}".to_string()]);
    }

    #[test]
    fn postcard_rejects_empty_payload() {
        assert!(handle_request_bytes("Hello", &[]).is_err());
    }
}
"#,
    },
    TemplateFile {
        path: "wit/cordis-plugin.wit",
        contents: CANONICAL_CORDIS_PLUGIN_WIT,
    },
    TemplateFile {
        path: ".gitignore",
        contents: "/target\n",
    },
    TemplateFile {
        path: "README.md",
        contents: r#"# {{project_name}}

Minimal Cordis WebAssembly Component Model plugin (`cordis:plugin@0.1.0`) targeting `wasm32-wasip2` with `cordis-guest`, `serde`, and binary `postcard`.

## Development

`cordis dev` compiles, signs with an ephemeral in-memory ML-DSA-65 dev key, and hot-reloads under strict trust verification with zero extra flags:

```bash
cargo test
cordis dev
cordis check
cordis doctor
```

## Signed Production Build

Generate a persistent ML-DSA-65 keypair, sign the release build, and run with `--trust-key`:

```bash
cordis keygen
cordis build --release --sign-key ./cordis.key
cordis run --trust-key ./cordis.pub
```
"#,
    },
];
