use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

/// A single compile-time embedded file belonging to a built-in starter template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemplateFile {
    pub path: &'static str,
    pub contents: &'static str,
}

/// Canonical `cordis:plugin@0.1.0` WIT contract embedded at compile time from
/// `crates/cordis-wasm-host/wit/cordis-plugin.wit` so scaffolded templates stay in sync.
pub const CANONICAL_CORDIS_PLUGIN_WIT: &str =
    include_str!("../../cordis-wasm-host/wit/cordis-plugin.wit");

/// Built-in offline starter templates bundled into `create-cordis`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BuiltinTemplate {
    RustApp,
    WasmPlugin,
    WasmPluginC,
    WasmPluginGo,
    WasmPluginPython,
    WasmPluginJs,
}

/// All built-in offline templates in interactive selection order.
pub const BUILTIN_TEMPLATES: &[BuiltinTemplate] = &[
    BuiltinTemplate::RustApp,
    BuiltinTemplate::WasmPlugin,
    BuiltinTemplate::WasmPluginC,
    BuiltinTemplate::WasmPluginGo,
    BuiltinTemplate::WasmPluginPython,
    BuiltinTemplate::WasmPluginJs,
];

/// Comma-separated list of supported built-in template names.
pub const SUPPORTED_TEMPLATE_NAMES: &str =
    "rust-app, wasm-plugin, wasm-plugin-c, wasm-plugin-go, wasm-plugin-python, wasm-plugin-js";

impl BuiltinTemplate {
    /// O(1) lookup of a built-in template by its canonical CLI name.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "rust-app" => Some(Self::RustApp),
            "wasm-plugin" => Some(Self::WasmPlugin),
            "wasm-plugin-c" => Some(Self::WasmPluginC),
            "wasm-plugin-go" => Some(Self::WasmPluginGo),
            "wasm-plugin-python" => Some(Self::WasmPluginPython),
            "wasm-plugin-js" => Some(Self::WasmPluginJs),
            _ => None,
        }
    }

    /// Canonical CLI name of the template.
    pub const fn name(self) -> &'static str {
        match self {
            Self::RustApp => "rust-app",
            Self::WasmPlugin => "wasm-plugin",
            Self::WasmPluginC => "wasm-plugin-c",
            Self::WasmPluginGo => "wasm-plugin-go",
            Self::WasmPluginPython => "wasm-plugin-python",
            Self::WasmPluginJs => "wasm-plugin-js",
        }
    }

    /// Short human-readable summary shown in the interactive template picker.
    pub const fn description(self) -> &'static str {
        match self {
            Self::RustApp => {
                "Cordis Rust app (cordis-core, cordis-server, ntex, tokio, serde, futures-util, postcard)"
            }
            Self::WasmPlugin => {
                "Cordis Rust WASM Component Model plugin (cordis:plugin@0.1.0, cordis-guest, wasm32-wasip2, postcard)"
            }
            Self::WasmPluginC => {
                "Cordis C WASM Component Model plugin (cordis:plugin@0.1.0, wit-bindgen, wasi-sdk, postcard)"
            }
            Self::WasmPluginGo => {
                "Cordis Go WASM Component Model plugin (cordis:plugin@0.1.0, TinyGo wasip2, postcard)"
            }
            Self::WasmPluginPython => {
                "Cordis Python WASM Component Model plugin (cordis:plugin@0.1.0, componentize-py, postcard)"
            }
            Self::WasmPluginJs => {
                "Cordis JS/TS WASM Component Model plugin (cordis:plugin@0.1.0, jco componentize, postcard)"
            }
        }
    }

    /// Static slice of embedded files for this template.
    pub const fn files(self) -> &'static [TemplateFile] {
        match self {
            Self::RustApp => RUST_APP_FILES,
            Self::WasmPlugin => WASM_PLUGIN_FILES,
            Self::WasmPluginC => WASM_PLUGIN_C_FILES,
            Self::WasmPluginGo => WASM_PLUGIN_GO_FILES,
            Self::WasmPluginPython => WASM_PLUGIN_PYTHON_FILES,
            Self::WasmPluginJs => WASM_PLUGIN_JS_FILES,
        }
    }
}

/// Returns `true` if `name` is a valid Cargo package name using O(n) ASCII byte checks
/// (zero `regex`).
pub fn is_valid_cargo_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Sanitizes an arbitrary project directory name into a valid Cargo package name
/// using O(n) ASCII byte scanning (zero `regex`).
pub fn to_valid_cargo_name(project_name: &str) -> String {
    let trimmed_input = project_name.trim();
    let mut sanitized = String::with_capacity(trimmed_input.len());
    let mut prev_dash = false;

    for b in trimmed_input.bytes() {
        let lower = b.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == b'_' {
            sanitized.push(lower as char);
            prev_dash = false;
        } else if !prev_dash && !sanitized.is_empty() {
            sanitized.push('-');
            prev_dash = true;
        }
    }

    let trimmed = sanitized.trim_matches(|c| c == '-' || c == '_');
    if trimmed.is_empty() {
        return "cordis-app".to_string();
    }
    if trimmed.as_bytes()[0].is_ascii_digit() {
        return format!("cordis-{trimmed}");
    }
    trimmed.to_string()
}

/// Renders template file contents using plain string replacement (zero `regex`).
pub fn render_template_contents(contents: &str, project_name: &str, crate_name: &str) -> String {
    contents
        .replace("{{project_name}}", project_name)
        .replace("{{crate_name}}", crate_name)
}

/// Validates that a template relative path is strictly relative, free of traversal,
/// NUL bytes, backslashes, or platform prefix components, and never contains a `.git`
/// path component (checked case-insensitively) at any depth.
pub fn validate_template_rel_path(rel_path: &str) -> Result<PathBuf, String> {
    if rel_path.is_empty() || rel_path.bytes().any(|b| b == 0 || b == b'\\') {
        return Err(format!("unsafe template path \"{rel_path}\""));
    }

    let mut clean = PathBuf::new();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(part) => {
                if part
                    .to_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case(".git"))
                {
                    return Err(format!("unsafe template path \"{rel_path}\""));
                }
                clean.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("unsafe template path \"{rel_path}\""));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(format!("unsafe template path \"{rel_path}\""));
    }
    Ok(clean)
}

const RUST_APP_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "rust-toolchain.toml",
        contents: r#"[toolchain]
channel = "1.100.1"
components = ["rustfmt", "clippy"]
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

[dependencies]
cordis-core = "0.1.0"
cordis-server = "0.1.0"
futures-util = "0.3.34"
ntex = { version = "4.13.2", features = ["tokio"] }
postcard = { version = "1.2.0", features = ["alloc"] }
serde = { version = "1.0.230", features = ["derive"] }
tokio = { version = "1.54.2", features = ["io-util", "macros", "net", "rt-multi-thread", "signal"] }
"#,
    },
    TemplateFile {
        path: "src/main.rs",
        contents: r#"#![forbid(unsafe_code)]

use std::sync::Arc;

use cordis_core::{Component, Context, CoreError, EffectOutput, Fiber, FiberSnapshot};
use cordis_server::{HttpError, POSTCARD_CONTENT_TYPE, RouteOptions, Server, ServerConfig};
use futures_util::future;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct HealthPayload {
    service: String,
    status: String,
}

fn build_health_payload() -> HealthPayload {
    HealthPayload {
        service: "{{project_name}}".to_string(),
        status: "ok".to_string(),
    }
}

/// Registers fiber-scoped HTTP routes on `server` inside a dedicated child component fiber.
///
/// Disposing the returned [`Fiber`] automatically unregisters every route it created while
/// leaving the server itself running.
async fn mount_routes(
    ctx: &Context,
    server: Arc<Server>,
) -> Result<Fiber, Box<dyn std::error::Error>> {
    let routes = Component::new(move |route_ctx| {
        let server = Arc::clone(&server);

        server
            .get(
                &route_ctx,
                "/health",
                Arc::new(|_req, res, _next| {
                    Box::pin(async move {
                        let payload = future::ready(build_health_payload()).await;
                        let encoded = postcard::to_allocvec(&payload).map_err(|err| {
                            HttpError::new(500, Some(format!("postcard encode failed: {err}")))
                        })?;
                        res.set_header("content-type", POSTCARD_CONTENT_TYPE)
                            .bytes(encoded);
                        Ok(None)
                    })
                }),
                RouteOptions::default(),
            )
            .map_err(|err| CoreError::custom(err.to_string()))?;

        Ok(EffectOutput::None)
    });

    let fiber = ctx.components().use_component(routes)?;
    let snapshot = fiber.settle().await;
    if snapshot != FiberSnapshot::Active {
        return Err(format!("route fiber failed to activate: {snapshot:?}").into());
    }
    Ok(fiber)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(3000);

    let ctx = Context::new();
    let config = ServerConfig {
        host: "127.0.0.1".to_owned(),
        port,
        max_port: Some(port.saturating_add(10)),
        ..ServerConfig::default()
    };

    let server = Arc::new(Server::start(&ctx, config).await?);
    let _route_fiber = mount_routes(&ctx, Arc::clone(&server)).await?;

    let base_url = server.public_url();
    println!("{{project_name}} listening on {base_url}");
    println!("  GET {base_url}/health  (Content-Type: {POSTCARD_CONTENT_TYPE})");
    println!("Press Ctrl+C to shut down cleanly...");

    tokio::signal::ctrl_c().await?;
    ctx.fiber().dispose().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;

    async fn send_get(port: u16, path: &str) -> (u16, Vec<u8>) {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect to server");
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .expect("write request");
        stream.flush().await.expect("flush request");

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.expect("read response");

        let split = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("valid HTTP response headers");
        let status = String::from_utf8_lossy(&raw[..split])
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .expect("HTTP status code");
        (status, raw[split + 4..].to_vec())
    }

    #[test]
    fn health_payload_postcard_round_trip() {
        let payload = build_health_payload();
        let encoded = postcard::to_allocvec(&payload).expect("encode payload");
        let decoded: HealthPayload = postcard::from_bytes(&encoded).expect("decode payload");
        assert_eq!(decoded, payload);
        assert_eq!(decoded.service, "{{project_name}}");
        assert_eq!(decoded.status, "ok");
    }

    #[tokio::test]
    async fn cordis_server_health_endpoint_postcard_round_trip() {
        let ctx = Context::new();
        let server = Arc::new(
            Server::start(&ctx, ServerConfig::default())
                .await
                .expect("start server on ephemeral port"),
        );
        let route_fiber = mount_routes(&ctx, Arc::clone(&server))
            .await
            .expect("mount route fiber");
        let port = server.port();

        let (status, body) = send_get(port, "/health").await;
        assert_eq!(status, 200);
        let decoded: HealthPayload = postcard::from_bytes(&body).expect("decode health payload");
        assert_eq!(decoded, build_health_payload());

        route_fiber.dispose().await.expect("dispose route fiber");
        let (after_status, _) = send_get(port, "/health").await;
        assert_eq!(after_status, 404);

        ctx.fiber().dispose().await.expect("dispose root fiber");
    }
}
"#,
    },
    TemplateFile {
        path: "cordis.yml",
        contents: r#"# Cordis configuration for {{project_name}}
# Validate with `cordis check`, diagnose with `cordis doctor`, and run with `cordis run`.
# Add WebAssembly Component Model plugins (.wasm) as entries in this list:
# - id: my-plugin
#   name: ./target/wasm32-wasip2/release/my_plugin.wasm
#   config:
#     greeting: Hello
[]
"#,
    },
    TemplateFile {
        path: ".gitignore",
        contents: "/target\n",
    },
    TemplateFile {
        path: "README.md",
        contents: r#"# {{project_name}}

Minimal Cordis Rust application starter targeting Rust `1.100.1` with `cordis-core`, `cordis-server`, `ntex`, `tokio`, `serde`, `futures-util`, and `postcard` (zero `regex` dependencies).

## Development

```bash
cargo check
cargo test
cargo run
cordis check
cordis doctor
cordis run
```
"#,
    },
];

const WASM_PLUGIN_FILES: &[TemplateFile] = &[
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

const WASM_PLUGIN_C_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "wit/cordis-plugin.wit",
        contents: CANONICAL_CORDIS_PLUGIN_WIT,
    },
    TemplateFile {
        path: "cordis.yml",
        contents: r#"# Cordis configuration for {{project_name}} (cordis:plugin@0.1.0, C / WASI Preview 2)
# Build, sign with ML-DSA-65, and run under strict trust verification:
#   make
#   cordis keygen
#   cordis sign-wasm ./build/{{crate_name}}.wasm --key ./cordis.ml-dsa-65.sk
#   cordis verify-wasm ./build/{{crate_name}}.wasm --trust-key ./cordis.ml-dsa-65.pk
#   cordis run --trust-key ./cordis.ml-dsa-65.pk
- id: {{project_name}}
  name: ./build/{{crate_name}}.wasm
  config:
    greeting: Hello
"#,
    },
    TemplateFile {
        path: "Makefile",
        contents: r#"WASI_SDK_PATH ?= /opt/wasi-sdk
CC            := $(WASI_SDK_PATH)/bin/clang
WIT_BINDGEN   ?= wit-bindgen
WASM_TOOLS    ?= wasm-tools
OUT_DIR       := build
GEN_DIR       := gen
TARGET_WASM   := $(OUT_DIR)/{{crate_name}}.wasm

.PHONY: all bindings clean

all: $(TARGET_WASM)

bindings:
	mkdir -p $(GEN_DIR)
	$(WIT_BINDGEN) c wit --world plugin --out-dir $(GEN_DIR)

$(TARGET_WASM): bindings src/plugin.c
	mkdir -p $(OUT_DIR)
	$(CC) --target=wasm32-wasip2 -O2 -mexec-model=reactor \
		-I$(GEN_DIR) \
		src/plugin.c $(GEN_DIR)/plugin.c $(GEN_DIR)/plugin_component_type.o \
		-o $(TARGET_WASM)

clean:
	rm -rf $(OUT_DIR) $(GEN_DIR)
"#,
    },
    TemplateFile {
        path: "src/plugin.c",
        contents: r#"/*
 * Minimal C WebAssembly Component Model plugin for Cordis (`cordis:plugin@0.1.0`).
 *
 * Uses compact binary `postcard` framing (varint length-prefixed UTF-8 strings +
 * unsigned LEB128 varint u32) across the WIT boundary — never JSON.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "plugin.h"

#define MAX_TEXT_LEN 256
#define PLUGIN_NAME "{{project_name}}"

static char g_greeting[MAX_TEXT_LEN] = "Hello";

static bool read_varint_u32(const uint8_t *buf, size_t len, size_t *offset, uint32_t *out) {
    uint32_t result = 0;
    uint32_t shift = 0;
    while (*offset < len && shift < 35) {
        uint8_t byte = buf[(*offset)++];
        result |= (uint32_t)(byte & 0x7Fu) << shift;
        if ((byte & 0x80u) == 0) {
            *out = result;
            return true;
        }
        shift += 7;
    }
    return false;
}

static bool write_varint_u32(uint8_t *buf, size_t cap, size_t *offset, uint32_t value) {
    do {
        if (*offset >= cap) {
            return false;
        }
        uint8_t byte = (uint8_t)(value & 0x7Fu);
        value >>= 7;
        if (value != 0) {
            byte |= 0x80u;
        }
        buf[(*offset)++] = byte;
    } while (value != 0);
    return true;
}

static bool read_postcard_string(
    const uint8_t *buf,
    size_t len,
    size_t *offset,
    char *out,
    size_t out_cap
) {
    uint32_t str_len = 0;
    if (!read_varint_u32(buf, len, offset, &str_len)) {
        return false;
    }
    if ((size_t)str_len > len - *offset || (size_t)str_len >= out_cap) {
        return false;
    }
    memcpy(out, buf + *offset, str_len);
    out[str_len] = '\0';
    *offset += str_len;
    return true;
}

static bool write_postcard_string(uint8_t *buf, size_t cap, size_t *offset, const char *str) {
    size_t str_len = strlen(str);
    if (!write_varint_u32(buf, cap, offset, (uint32_t)str_len)) {
        return false;
    }
    if (str_len > cap - *offset) {
        return false;
    }
    memcpy(buf + *offset, str, str_len);
    *offset += str_len;
    return true;
}

static void trim_ascii_whitespace(const char *src, char *dst, size_t dst_cap, const char *fallback) {
    while (*src == ' ' || *src == '\t' || *src == '\r' || *src == '\n') {
        src++;
    }
    size_t len = strlen(src);
    while (len > 0 && (src[len - 1] == ' ' || src[len - 1] == '\t' ||
                       src[len - 1] == '\r' || src[len - 1] == '\n')) {
        len--;
    }
    if (len == 0) {
        strncpy(dst, fallback, dst_cap - 1);
        dst[dst_cap - 1] = '\0';
        return;
    }
    if (len >= dst_cap) {
        len = dst_cap - 1;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

bool exports_cordis_plugin_lifecycle_init(
    plugin_list_u8_t *config,
    plugin_list_u8_t *ret,
    plugin_string_t *err
) {
    size_t offset = 0;
    char raw_greeting[MAX_TEXT_LEN];
    if (config->len > 0 && read_postcard_string(config->ptr, config->len, &offset, raw_greeting, sizeof(raw_greeting))) {
        trim_ascii_whitespace(raw_greeting, g_greeting, sizeof(g_greeting), "Hello");
    } else {
        strncpy(g_greeting, "Hello", sizeof(g_greeting) - 1);
        g_greeting[sizeof(g_greeting) - 1] = '\0';
    }
    ret->ptr = NULL;
    ret->len = 0;
    (void)err;
    return true;
}

bool exports_cordis_plugin_lifecycle_on_event(
    plugin_string_t *event_name,
    plugin_list_u8_t *payload,
    plugin_list_u8_t *ret,
    plugin_string_t *err
) {
    if (event_name->len == 7 && memcmp(event_name->ptr, "request", 7) == 0) {
        size_t offset = 0;
        char raw_name[MAX_TEXT_LEN];
        uint32_t count = 0;
        if (!read_postcard_string(payload->ptr, payload->len, &offset, raw_name, sizeof(raw_name)) ||
            !read_varint_u32(payload->ptr, payload->len, &offset, &count)) {
            plugin_string_dup(err, "invalid postcard PluginRequest payload");
            return false;
        }

        char clean_name[MAX_TEXT_LEN];
        trim_ascii_whitespace(raw_name, clean_name, sizeof(clean_name), "world");

        char greeting_out[MAX_TEXT_LEN * 2];
        size_t g_len = strlen(g_greeting);
        size_t n_len = strlen(clean_name);
        if (g_len + 2 + n_len + 1 >= sizeof(greeting_out)) {
            plugin_string_dup(err, "formatted greeting exceeds buffer");
            return false;
        }
        memcpy(greeting_out, g_greeting, g_len);
        greeting_out[g_len] = ',';
        greeting_out[g_len + 1] = ' ';
        memcpy(greeting_out + g_len + 2, clean_name, n_len);
        greeting_out[g_len + 2 + n_len] = '!';
        greeting_out[g_len + 2 + n_len + 1] = '\0';

        uint32_t next_count = (count == UINT32_MAX) ? UINT32_MAX : (count + 1u);

        uint8_t out_buf[1024];
        size_t out_len = 0;
        if (!write_postcard_string(out_buf, sizeof(out_buf), &out_len, greeting_out) ||
            !write_varint_u32(out_buf, sizeof(out_buf), &out_len, next_count) ||
            !write_postcard_string(out_buf, sizeof(out_buf), &out_len, PLUGIN_NAME)) {
            plugin_string_dup(err, "failed to encode postcard PluginResponse");
            return false;
        }

        uint8_t *heap_buf = (uint8_t *)malloc(out_len);
        if (heap_buf == NULL) {
            plugin_string_dup(err, "out of memory");
            return false;
        }
        memcpy(heap_buf, out_buf, out_len);
        ret->ptr = heap_buf;
        ret->len = out_len;
        return true;
    }

    if (event_name->len == 10 && memcmp(event_name->ptr, "host_greet", 10) == 0) {
        plugin_string_t svc;
        plugin_string_t method;
        plugin_string_set(&svc, "greeter");
        plugin_string_set(&method, "greet");
        return cordis_plugin_service_call(&svc, &method, payload, ret, err);
    }

    ret->ptr = NULL;
    ret->len = 0;
    return true;
}

bool exports_cordis_plugin_lifecycle_dispose(plugin_string_t *err) {
    uint8_t out_buf[256];
    size_t out_len = 0;
    if (write_postcard_string(out_buf, sizeof(out_buf), &out_len, PLUGIN_NAME)) {
        plugin_string_t topic;
        plugin_list_u8_t data = { .ptr = out_buf, .len = out_len };
        plugin_string_t emit_err;
        plugin_string_set(&topic, "lifecycle:disposed");
        if (!cordis_plugin_events_emit(&topic, &data, &emit_err)) {
            plugin_string_free(&emit_err);
        }
    }
    (void)err;
    return true;
}
"#,
    },
    TemplateFile {
        path: ".gitignore",
        contents: "/build\n/gen\n*.wasm.sig\n*.sk\n*.pk\n",
    },
    TemplateFile {
        path: "README.md",
        contents: r#"# {{project_name}}

Minimal C WebAssembly Component Model plugin (`cordis:plugin@0.1.0`) targeting WASI Preview 2 (`wasm32-wasip2`) with binary `postcard` framing (zero JSON across the WIT boundary).

## Prerequisites

- [`wit-bindgen`](https://github.com/bytecodealliance/wit-bindgen) (`wit-bindgen c`)
- [`wasi-sdk`](https://github.com/WebAssembly/wasi-sdk) (`WASI_SDK_PATH` pointing to your `wasi-sdk` installation with `wasm32-wasip2` support)
- `cordis` CLI (`cordis keygen`, `cordis sign-wasm`, `cordis verify-wasm`, `cordis run`)

## Binary `postcard` Contract

All payloads crossing `cordis:plugin@0.1.0` (`lifecycle.init`, `lifecycle.on-event`, `service.call`, `events.emit`) use compact binary `postcard` encoding (never JSON):

- `PluginConfig { greeting: String }` — varint byte length + UTF-8 bytes
- `PluginRequest { name: String, count: u32 }` — varint string + unsigned LEB128 `u32`
- `PluginResponse { greeting: String, count: u32, plugin: String }` — varint string + unsigned LEB128 `u32` + varint string

## Build, Sign, and Run

```bash
# 1. Generate WIT bindings and compile to a WASI Preview 2 component
make

# 2. Generate an ML-DSA-65 signing keypair and sign the .wasm component
cordis keygen
cordis sign-wasm ./build/{{crate_name}}.wasm --key ./cordis.ml-dsa-65.sk
cordis verify-wasm ./build/{{crate_name}}.wasm --trust-key ./cordis.ml-dsa-65.pk

# 3. Run under strict ML-DSA-65 verification
cordis run --trust-key ./cordis.ml-dsa-65.pk
```
"#,
    },
];

const WASM_PLUGIN_GO_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "wit/cordis-plugin.wit",
        contents: CANONICAL_CORDIS_PLUGIN_WIT,
    },
    TemplateFile {
        path: "cordis.yml",
        contents: r#"# Cordis configuration for {{project_name}} (cordis:plugin@0.1.0, Go / TinyGo WASI Preview 2)
# Build, sign with ML-DSA-65, and run under strict trust verification:
#   tinygo build -target=wasip2 --wit-package ./wit --wit-world plugin -o ./build/{{crate_name}}.wasm .
#   cordis keygen
#   cordis sign-wasm ./build/{{crate_name}}.wasm --key ./cordis.ml-dsa-65.sk
#   cordis verify-wasm ./build/{{crate_name}}.wasm --trust-key ./cordis.ml-dsa-65.pk
#   cordis run --trust-key ./cordis.ml-dsa-65.pk
- id: {{project_name}}
  name: ./build/{{crate_name}}.wasm
  config:
    greeting: Hello
"#,
    },
    TemplateFile {
        path: "go.mod",
        contents: r#"module {{project_name}}

go 1.23

require go.bytecodealliance.org/cm v0.2.2
"#,
    },
    TemplateFile {
        path: "main.go",
        contents: r#"// Minimal Go (TinyGo WASI Preview 2) WebAssembly Component Model plugin for Cordis
// (`cordis:plugin@0.1.0`) using binary `postcard` framing (zero JSON across the WIT boundary).
package main

import (
	"encoding/binary"
	"errors"
	"math"
	"strings"

	"go.bytecodealliance.org/cm"

	"internal/gen/cordis/plugin/events"
	"internal/gen/cordis/plugin/lifecycle"
	"internal/gen/cordis/plugin/service"
)

const pluginName = "{{project_name}}"

var configuredGreeting = "Hello"

// PluginConfig mirrors the host postcard `PluginConfig { greeting: String }`.
type PluginConfig struct {
	Greeting string
}

// PluginRequest mirrors the host postcard `PluginRequest { name: String, count: u32 }`.
type PluginRequest struct {
	Name  string
	Count uint32
}

// PluginResponse mirrors the host postcard `PluginResponse { greeting: String, count: u32, plugin: String }`.
type PluginResponse struct {
	Greeting string
	Count    uint32
	Plugin   string
}

func appendPostcardString(dst []byte, s string) []byte {
	dst = binary.AppendUvarint(dst, uint64(len(s)))
	return append(dst, s...)
}

func readPostcardString(src []byte) (string, []byte, error) {
	n, read := binary.Uvarint(src)
	if read <= 0 || n > uint64(len(src)-read) {
		return "", nil, errors.New("invalid postcard string length")
	}
	start := read
	end := read + int(n)
	return string(src[start:end]), src[end:], nil
}

func decodePluginConfig(data []byte) (PluginConfig, error) {
	greeting, _, err := readPostcardString(data)
	if err != nil {
		return PluginConfig{}, err
	}
	return PluginConfig{Greeting: greeting}, nil
}

func decodePluginRequest(data []byte) (PluginRequest, error) {
	name, rest, err := readPostcardString(data)
	if err != nil {
		return PluginRequest{}, err
	}
	count, read := binary.Uvarint(rest)
	if read <= 0 || count > math.MaxUint32 {
		return PluginRequest{}, errors.New("invalid postcard u32 count")
	}
	return PluginRequest{Name: name, Count: uint32(count)}, nil
}

func encodePluginResponse(resp PluginResponse) []byte {
	out := make([]byte, 0, len(resp.Greeting)+len(resp.Plugin)+16)
	out = appendPostcardString(out, resp.Greeting)
	out = binary.AppendUvarint(out, uint64(resp.Count))
	out = appendPostcardString(out, resp.Plugin)
	return out
}

func init() {
	lifecycle.Exports.Init = func(config cm.List[uint8]) cm.Result[string, cm.List[uint8], string] {
		raw := config.Slice()
		if len(raw) > 0 {
			cfg, err := decodePluginConfig(raw)
			if err != nil {
				return cm.Err[cm.Result[string, cm.List[uint8], string]](err.Error())
			}
			if trimmed := strings.TrimSpace(cfg.Greeting); trimmed != "" {
				configuredGreeting = trimmed
			}
		}
		return cm.OK[cm.Result[string, cm.List[uint8], string]](cm.ToList([]byte(nil)))
	}

	lifecycle.Exports.OnEvent = func(eventName string, payload cm.List[uint8]) cm.Result[string, cm.List[uint8], string] {
		switch eventName {
		case "request":
			req, err := decodePluginRequest(payload.Slice())
			if err != nil {
				return cm.Err[cm.Result[string, cm.List[uint8], string]](err.Error())
			}
			name := strings.TrimSpace(req.Name)
			if name == "" {
				name = "world"
			}
			nextCount := req.Count
			if nextCount < math.MaxUint32 {
				nextCount++
			}
			resp := PluginResponse{
				Greeting: configuredGreeting + ", " + name + "!",
				Count:    nextCount,
				Plugin:   pluginName,
			}
			return cm.OK[cm.Result[string, cm.List[uint8], string]](cm.ToList(encodePluginResponse(resp)))
		case "host_greet":
			return service.Call("greeter", "greet", payload)
		default:
			return cm.OK[cm.Result[string, cm.List[uint8], string]](cm.ToList([]byte(nil)))
		}
	}

	lifecycle.Exports.Dispose = func() cm.Result[string, struct{}, string] {
		encodedName := appendPostcardString(nil, pluginName)
		_ = events.Emit("lifecycle:disposed", cm.ToList(encodedName))
		return cm.OK[cm.Result[string, struct{}, string]](struct{}{})
	}
}

func main() {}
"#,
    },
    TemplateFile {
        path: ".gitignore",
        contents: "/build\n/internal/gen\n*.wasm.sig\n*.sk\n*.pk\n",
    },
    TemplateFile {
        path: "README.md",
        contents: r#"# {{project_name}}

Minimal Go WebAssembly Component Model plugin (`cordis:plugin@0.1.0`) targeting WASI Preview 2 (`wasip2`) via TinyGo with binary `postcard` framing (zero JSON across the WIT boundary).

## Prerequisites

- [TinyGo `>=0.34`](https://tinygo.org/) with `-target=wasip2`
- [`wit-bindgen-go`](https://pkg.go.dev/go.bytecodealliance.org/cmd/wit-bindgen-go)
- `cordis` CLI (`cordis keygen`, `cordis sign-wasm`, `cordis verify-wasm`, `cordis run`)

## Binary `postcard` Contract

All payloads crossing `cordis:plugin@0.1.0` use compact binary `postcard` encoding (never JSON):

- `PluginConfig { greeting: String }`
- `PluginRequest { name: String, count: u32 }`
- `PluginResponse { greeting: String, count: u32, plugin: String }`

## Build, Sign, and Run

```bash
# 1. Generate Go WIT bindings and compile to a WASI Preview 2 component
wit-bindgen-go generate --world plugin --out internal/gen ./wit
mkdir -p build
tinygo build -target=wasip2 --wit-package ./wit --wit-world plugin -o ./build/{{crate_name}}.wasm .

# 2. Generate an ML-DSA-65 signing keypair and sign the .wasm component
cordis keygen
cordis sign-wasm ./build/{{crate_name}}.wasm --key ./cordis.ml-dsa-65.sk
cordis verify-wasm ./build/{{crate_name}}.wasm --trust-key ./cordis.ml-dsa-65.pk

# 3. Run under strict ML-DSA-65 verification
cordis run --trust-key ./cordis.ml-dsa-65.pk
```
"#,
    },
];

const WASM_PLUGIN_PYTHON_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "wit/cordis-plugin.wit",
        contents: CANONICAL_CORDIS_PLUGIN_WIT,
    },
    TemplateFile {
        path: "cordis.yml",
        contents: r#"# Cordis configuration for {{project_name}} (cordis:plugin@0.1.0, Python / componentize-py)
# Build, sign with ML-DSA-65, and run under strict trust verification:
#   componentize-py -d wit -w plugin componentize app -o ./build/{{crate_name}}.wasm
#   cordis keygen
#   cordis sign-wasm ./build/{{crate_name}}.wasm --key ./cordis.ml-dsa-65.sk
#   cordis verify-wasm ./build/{{crate_name}}.wasm --trust-key ./cordis.ml-dsa-65.pk
#   cordis run --trust-key ./cordis.ml-dsa-65.pk
- id: {{project_name}}
  name: ./build/{{crate_name}}.wasm
  config:
    greeting: Hello
"#,
    },
    TemplateFile {
        path: "pyproject.toml",
        contents: r#"[project]
name = "{{project_name}}"
version = "0.1.0"
description = "Cordis WebAssembly Component Model plugin (cordis:plugin@0.1.0) built with componentize-py"
requires-python = ">=3.11"
dependencies = []

[project.optional-dependencies]
dev = ["componentize-py>=0.16"]
"#,
    },
    TemplateFile {
        path: "app.py",
        contents: r#""""Minimal Python WebAssembly Component Model plugin for Cordis (`cordis:plugin@0.1.0`).

Exchanges compact binary `postcard` payloads (varint length-prefixed UTF-8 strings +
unsigned LEB128 varint u32) across the WIT boundary — never JSON.
"""

from __future__ import annotations

from dataclasses import dataclass

import plugin
from plugin.imports import events, service

PLUGIN_NAME = "{{project_name}}"
MAX_U32 = 0xFFFF_FFFF


@dataclass
class PluginConfig:
    greeting: str


@dataclass
class PluginRequest:
    name: str
    count: int


@dataclass
class PluginResponse:
    greeting: str
    count: int
    plugin: str


def encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("postcard varint must be non-negative")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def decode_varint(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while offset < len(data) and shift < 35:
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, offset
        shift += 7
    raise ValueError("truncated or malformed postcard varint")


def encode_postcard_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    return encode_varint(len(raw)) + raw


def decode_postcard_str(data: bytes, offset: int) -> tuple[str, int]:
    length, offset = decode_varint(data, offset)
    end = offset + length
    if end > len(data):
        raise ValueError("truncated postcard string")
    return data[offset:end].decode("utf-8"), end


def decode_plugin_config(data: bytes) -> PluginConfig:
    greeting, _ = decode_postcard_str(data, 0)
    return PluginConfig(greeting=greeting)


def decode_plugin_request(data: bytes) -> PluginRequest:
    name, offset = decode_postcard_str(data, 0)
    count, _ = decode_varint(data, offset)
    if count > MAX_U32:
        raise ValueError("postcard u32 overflow")
    return PluginRequest(name=name, count=count)


def encode_plugin_response(resp: PluginResponse) -> bytes:
    return (
        encode_postcard_str(resp.greeting)
        + encode_varint(resp.count)
        + encode_postcard_str(resp.plugin)
    )


class Lifecycle(plugin.exports.Lifecycle):
    def __init__(self) -> None:
        self._greeting = "Hello"

    def init(self, config: bytes) -> bytes:
        if config:
            parsed = decode_plugin_config(config)
            trimmed = parsed.greeting.strip()
            self._greeting = trimmed if trimmed else "Hello"
        return b""

    def on_event(self, event_name: str, payload: bytes) -> bytes:
        if event_name == "request":
            req = decode_plugin_request(payload)
            name = req.name.strip() or "world"
            next_count = min(req.count + 1, MAX_U32)
            resp = PluginResponse(
                greeting=f"{self._greeting}, {name}!",
                count=next_count,
                plugin=PLUGIN_NAME,
            )
            return encode_plugin_response(resp)
        if event_name == "host_greet":
            return service.call("greeter", "greet", payload)
        return b""

    def dispose(self) -> None:
        events.emit("lifecycle:disposed", encode_postcard_str(PLUGIN_NAME))
"#,
    },
    TemplateFile {
        path: ".gitignore",
        contents: "/build\n/__pycache__\n/plugin\n*.wasm.sig\n*.sk\n*.pk\n",
    },
    TemplateFile {
        path: "README.md",
        contents: r#"# {{project_name}}

Minimal Python WebAssembly Component Model plugin (`cordis:plugin@0.1.0`) targeting WASI Preview 2 via [`componentize-py`](https://github.com/bytecodealliance/componentize-py) with binary `postcard` framing (zero JSON across the WIT boundary).

## Prerequisites

- Python `>=3.11` and `componentize-py` (`pip install componentize-py`)
- `cordis` CLI (`cordis keygen`, `cordis sign-wasm`, `cordis verify-wasm`, `cordis run`)

## Binary `postcard` Contract

All payloads crossing `cordis:plugin@0.1.0` use compact binary `postcard` encoding (never JSON):

- `PluginConfig { greeting: String }`
- `PluginRequest { name: String, count: u32 }`
- `PluginResponse { greeting: String, count: u32, plugin: String }`

## Build, Sign, and Run

```bash
# 1. Generate Python WIT bindings (optional for type checking) and compile to a WASI Preview 2 component
mkdir -p build
componentize-py -d wit -w plugin bindings .
componentize-py -d wit -w plugin componentize app -o ./build/{{crate_name}}.wasm

# 2. Generate an ML-DSA-65 signing keypair and sign the .wasm component
cordis keygen
cordis sign-wasm ./build/{{crate_name}}.wasm --key ./cordis.ml-dsa-65.sk
cordis verify-wasm ./build/{{crate_name}}.wasm --trust-key ./cordis.ml-dsa-65.pk

# 3. Run under strict ML-DSA-65 verification
cordis run --trust-key ./cordis.ml-dsa-65.pk
```
"#,
    },
];

const WASM_PLUGIN_JS_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "wit/cordis-plugin.wit",
        contents: CANONICAL_CORDIS_PLUGIN_WIT,
    },
    TemplateFile {
        path: "cordis.yml",
        contents: r#"# Cordis configuration for {{project_name}} (cordis:plugin@0.1.0, JS/TS / jco componentize)
# Build, sign with ML-DSA-65, and run under strict trust verification:
#   npm run build
#   cordis keygen
#   cordis sign-wasm ./build/{{crate_name}}.wasm --key ./cordis.ml-dsa-65.sk
#   cordis verify-wasm ./build/{{crate_name}}.wasm --trust-key ./cordis.ml-dsa-65.pk
#   cordis run --trust-key ./cordis.ml-dsa-65.pk
- id: {{project_name}}
  name: ./build/{{crate_name}}.wasm
  config:
    greeting: Hello
"#,
    },
    TemplateFile {
        path: "package.json",
        contents: r#"{
  "name": "{{project_name}}",
  "version": "0.1.0",
  "private": true,
  "type": "module",
  "scripts": {
    "build": "mkdir -p build && npx jco componentize src/plugin.js --wit wit --world-name plugin -o build/{{crate_name}}.wasm"
  },
  "devDependencies": {
    "@bytecodealliance/componentize-js": "^0.18.0",
    "@bytecodealliance/jco": "^1.11.0"
  }
}
"#,
    },
    TemplateFile {
        path: "src/plugin.js",
        contents: r#"// Minimal JavaScript/TypeScript WebAssembly Component Model plugin for Cordis
// (`cordis:plugin@0.1.0`) built with `jco componentize` and binary `postcard` framing
// (zero JSON across the WIT boundary).

import { call as callService } from 'cordis:plugin/service@0.1.0';
import { emit as emitEvent } from 'cordis:plugin/events@0.1.0';

const PLUGIN_NAME = '{{project_name}}';
const MAX_U32 = 0xffff_ffff;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

let configuredGreeting = 'Hello';

function encodeVarint(value) {
  let n = value >>> 0;
  const bytes = [];
  do {
    let byte = n & 0x7f;
    n >>>= 7;
    if (n !== 0) byte |= 0x80;
    bytes.push(byte);
  } while (n !== 0);
  return bytes;
}

function decodeVarint(bytes, offset) {
  let result = 0;
  let shift = 0;
  while (offset < bytes.length && shift < 35) {
    const byte = bytes[offset++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return [result >>> 0, offset];
    }
    shift += 7;
  }
  throw new Error('truncated or malformed postcard varint');
}

function encodePostcardString(text) {
  const utf8 = encoder.encode(text);
  return [...encodeVarint(utf8.length), ...utf8];
}

function decodePostcardString(bytes, offset) {
  const [len, nextOffset] = decodeVarint(bytes, offset);
  const end = nextOffset + len;
  if (end > bytes.length) {
    throw new Error('truncated postcard string');
  }
  return [decoder.decode(bytes.subarray(nextOffset, end)), end];
}

function decodePluginConfig(bytes) {
  const [greeting] = decodePostcardString(bytes, 0);
  return { greeting };
}

function decodePluginRequest(bytes) {
  const [name, offset] = decodePostcardString(bytes, 0);
  const [count] = decodeVarint(bytes, offset);
  return { name, count };
}

function encodePluginResponse(resp) {
  return Uint8Array.from([
    ...encodePostcardString(resp.greeting),
    ...encodeVarint(resp.count),
    ...encodePostcardString(resp.plugin),
  ]);
}

export const lifecycle = {
  init(config) {
    if (config && config.length > 0) {
      const parsed = decodePluginConfig(config);
      const trimmed = parsed.greeting.trim();
      configuredGreeting = trimmed.length > 0 ? trimmed : 'Hello';
    }
    return new Uint8Array(0);
  },

  onEvent(eventName, payload) {
    if (eventName === 'request') {
      const req = decodePluginRequest(payload);
      const name = req.name.trim() || 'world';
      const nextCount = req.count < MAX_U32 ? req.count + 1 : MAX_U32;
      return encodePluginResponse({
        greeting: `${configuredGreeting}, ${name}!`,
        count: nextCount,
        plugin: PLUGIN_NAME,
      });
    }
    if (eventName === 'host_greet') {
      return callService('greeter', 'greet', payload);
    }
    return new Uint8Array(0);
  },

  dispose() {
    emitEvent('lifecycle:disposed', Uint8Array.from(encodePostcardString(PLUGIN_NAME)));
  },
};
"#,
    },
    TemplateFile {
        path: ".gitignore",
        contents: "/build\n/node_modules\n*.wasm.sig\n*.sk\n*.pk\n",
    },
    TemplateFile {
        path: "README.md",
        contents: r#"# {{project_name}}

Minimal JavaScript/TypeScript WebAssembly Component Model plugin (`cordis:plugin@0.1.0`) targeting WASI Preview 2 via [`jco componentize`](https://bytecodealliance.github.io/jco/) with binary `postcard` framing (zero JSON across the WIT boundary).

## Prerequisites

- Node.js `>=22` with `@bytecodealliance/jco` and `@bytecodealliance/componentize-js`
- `cordis` CLI (`cordis keygen`, `cordis sign-wasm`, `cordis verify-wasm`, `cordis run`)

## Binary `postcard` Contract

All payloads crossing `cordis:plugin@0.1.0` use compact binary `postcard` encoding (never JSON):

- `PluginConfig { greeting: String }`
- `PluginRequest { name: String, count: u32 }`
- `PluginResponse { greeting: String, count: u32, plugin: String }`

## Build, Sign, and Run

```bash
# 1. Install dev dependencies and compile to a WASI Preview 2 component
npm install
npm run build

# 2. Generate an ML-DSA-65 signing keypair and sign the .wasm component
cordis keygen
cordis sign-wasm ./build/{{crate_name}}.wasm --key ./cordis.ml-dsa-65.sk
cordis verify-wasm ./build/{{crate_name}}.wasm --trust-key ./cordis.ml-dsa-65.pk

# 3. Run under strict ML-DSA-65 verification
cordis run --trust-key ./cordis.ml-dsa-65.pk
```
"#,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_template_lookup_and_metadata() {
        assert_eq!(BUILTIN_TEMPLATES.len(), 6);
        assert_eq!(
            BuiltinTemplate::from_name("rust-app"),
            Some(BuiltinTemplate::RustApp)
        );
        assert_eq!(
            BuiltinTemplate::from_name("wasm-plugin"),
            Some(BuiltinTemplate::WasmPlugin)
        );
        assert_eq!(
            BuiltinTemplate::from_name("wasm-plugin-c"),
            Some(BuiltinTemplate::WasmPluginC)
        );
        assert_eq!(
            BuiltinTemplate::from_name("wasm-plugin-go"),
            Some(BuiltinTemplate::WasmPluginGo)
        );
        assert_eq!(
            BuiltinTemplate::from_name("wasm-plugin-python"),
            Some(BuiltinTemplate::WasmPluginPython)
        );
        assert_eq!(
            BuiltinTemplate::from_name("wasm-plugin-js"),
            Some(BuiltinTemplate::WasmPluginJs)
        );
        assert_eq!(BuiltinTemplate::from_name("@cordisjs/boilerplate"), None);
        assert_eq!(BuiltinTemplate::from_name("ts-app"), None);
        assert_eq!(BuiltinTemplate::from_name(""), None);

        for &tpl in BUILTIN_TEMPLATES {
            assert_eq!(BuiltinTemplate::from_name(tpl.name()), Some(tpl));
            assert!(SUPPORTED_TEMPLATE_NAMES.contains(tpl.name()));
            assert!(!tpl.description().is_empty());
            assert!(!tpl.files().is_empty());
            for file in tpl.files() {
                assert!(
                    validate_template_rel_path(file.path).is_ok(),
                    "embedded path must be safe: {}",
                    file.path
                );
            }
        }
    }

    #[test]
    fn cargo_name_validation_and_sanitization() {
        assert!(is_valid_cargo_name("demo"));
        assert!(is_valid_cargo_name("my-app_1"));
        assert!(!is_valid_cargo_name(""));
        assert!(!is_valid_cargo_name("123app"));
        assert!(!is_valid_cargo_name("-bad"));
        assert!(!is_valid_cargo_name("my app"));

        assert_eq!(to_valid_cargo_name("demo"), "demo");
        assert_eq!(to_valid_cargo_name("my-app"), "my-app");
        assert_eq!(to_valid_cargo_name("My App!"), "my-app");
        assert_eq!(to_valid_cargo_name("123app"), "cordis-123app");
        assert_eq!(to_valid_cargo_name("___"), "cordis-app");
        assert_eq!(to_valid_cargo_name(""), "cordis-app");
    }

    #[test]
    fn rejects_unsafe_template_paths_including_case_insensitive_git() {
        for bad in [
            "",
            "../escape.txt",
            "a/../../escape.txt",
            "/etc/passwd",
            "src\\main.rs",
            "src/main.rs\0",
            ".git/HEAD",
            ".git",
            ".GIT/config",
            ".Git/hooks/post-checkout",
            "nested/.git/HEAD",
            "nested/.GIT/config",
        ] {
            assert!(
                validate_template_rel_path(bad).is_err(),
                "expected unsafe path rejection for: {bad:?}"
            );
        }
        assert_eq!(
            validate_template_rel_path("src/main.rs").unwrap(),
            PathBuf::from("src/main.rs")
        );
    }

    #[test]
    fn builtin_template_postcard_round_trip() {
        for &tpl in BUILTIN_TEMPLATES {
            let bytes = postcard::to_allocvec(&tpl).unwrap();
            let decoded: BuiltinTemplate = postcard::from_bytes(&bytes).unwrap();
            assert_eq!(decoded, tpl);
        }
    }

    #[test]
    fn templates_include_cordis_yml_native_rust_app_and_component_model_wasm_plugin() {
        for &tpl in BUILTIN_TEMPLATES {
            assert!(
                tpl.files().iter().any(|f| f.path == "cordis.yml"),
                "template {} must include cordis.yml",
                tpl.name()
            );
        }

        let rust_desc = BuiltinTemplate::RustApp.description();
        for token in [
            "cordis-core",
            "cordis-server",
            "ntex",
            "tokio",
            "serde",
            "futures-util",
            "postcard",
        ] {
            assert!(
                rust_desc.contains(token),
                "rust-app description must mention {token}: {rust_desc}"
            );
        }

        let wasm_desc = BuiltinTemplate::WasmPlugin.description();
        for token in [
            "cordis:plugin@0.1.0",
            "cordis-guest",
            "wasm32-wasip2",
            "postcard",
        ] {
            assert!(
                wasm_desc.contains(token),
                "wasm-plugin description must mention {token}: {wasm_desc}"
            );
        }

        let rust_cargo = BuiltinTemplate::RustApp
            .files()
            .iter()
            .find(|f| f.path == "Cargo.toml")
            .expect("rust-app Cargo.toml")
            .contents;
        assert!(rust_cargo.contains("resolver = \"3\""));
        assert!(rust_cargo.contains("edition = \"2024\""));
        assert!(rust_cargo.contains("rust-version = \"1.100.1\""));
        assert!(rust_cargo.contains("cordis-core"));
        assert!(rust_cargo.contains("cordis-server"));
        assert!(!rust_cargo.contains("regex"));

        let wasm_cargo = BuiltinTemplate::WasmPlugin
            .files()
            .iter()
            .find(|f| f.path == "Cargo.toml")
            .expect("wasm-plugin Cargo.toml")
            .contents;
        assert!(wasm_cargo.contains("resolver = \"3\""));
        assert!(wasm_cargo.contains("edition = \"2024\""));
        assert!(wasm_cargo.contains("rust-version = \"1.100.1\""));

        let wasm_yml = BuiltinTemplate::WasmPlugin
            .files()
            .iter()
            .find(|f| f.path == "cordis.yml")
            .expect("wasm-plugin cordis.yml")
            .contents;
        assert!(wasm_yml.contains("source: ."));
        assert!(wasm_yml.contains("cordis dev"));
        assert!(wasm_yml.contains("cordis build"));
        assert!(wasm_yml.contains("cordis check"));
        assert!(wasm_yml.contains("cordis doctor"));
        assert!(wasm_yml.contains("cargo test"));

        let wasm_readme = BuiltinTemplate::WasmPlugin
            .files()
            .iter()
            .find(|f| f.path == "README.md")
            .expect("wasm-plugin README.md")
            .contents;
        assert!(wasm_readme.contains("cordis dev"));
        assert!(wasm_readme.contains("cordis build"));
        assert!(wasm_readme.contains("cordis check"));
        assert!(wasm_readme.contains("cordis doctor"));
        assert!(wasm_readme.contains("cargo test"));

        let rust_main = BuiltinTemplate::RustApp
            .files()
            .iter()
            .find(|f| f.path == "src/main.rs")
            .expect("rust-app src/main.rs")
            .contents;
        assert!(rust_main.contains("cordis_core"));
        assert!(rust_main.contains("cordis_server"));
        assert!(rust_main.contains("POSTCARD_CONTENT_TYPE"));

        for &tpl in &[
            BuiltinTemplate::WasmPlugin,
            BuiltinTemplate::WasmPluginC,
            BuiltinTemplate::WasmPluginGo,
            BuiltinTemplate::WasmPluginPython,
            BuiltinTemplate::WasmPluginJs,
        ] {
            let wit_file = tpl
                .files()
                .iter()
                .find(|f| f.path == "wit/cordis-plugin.wit")
                .unwrap_or_else(|| panic!("{} must embed wit/cordis-plugin.wit", tpl.name()));
            assert_eq!(
                wit_file.contents,
                CANONICAL_CORDIS_PLUGIN_WIT,
                "{} wit/cordis-plugin.wit must match crates/cordis-wasm-host/wit/cordis-plugin.wit",
                tpl.name()
            );

            for file in tpl.files() {
                for forbidden in [
                    "wasm-bindgen",
                    "wasm_bindgen",
                    "js-sys",
                    "serde-wasm-bindgen",
                ] {
                    assert!(
                        !file.contents.contains(forbidden),
                        "{} file {} must not reference {forbidden}",
                        tpl.name(),
                        file.path
                    );
                }
            }
        }

        for &tpl in &[
            BuiltinTemplate::WasmPluginC,
            BuiltinTemplate::WasmPluginGo,
            BuiltinTemplate::WasmPluginPython,
            BuiltinTemplate::WasmPluginJs,
        ] {
            let readme = tpl
                .files()
                .iter()
                .find(|f| f.path == "README.md")
                .unwrap_or_else(|| panic!("{} must include README.md", tpl.name()))
                .contents;
            assert!(
                readme.contains("cordis sign-wasm"),
                "{} README.md must document cordis sign-wasm",
                tpl.name()
            );
            assert!(
                readme.contains("postcard"),
                "{} README.md must document postcard binary framing",
                tpl.name()
            );
        }
    }
}
