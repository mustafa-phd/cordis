use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

/// A single compile-time embedded file belonging to a built-in starter template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemplateFile {
    pub path: &'static str,
    pub contents: &'static str,
}

/// Built-in offline starter templates bundled into `create-cordis`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BuiltinTemplate {
    RustApp,
    WasmPlugin,
}

/// All built-in offline templates in interactive selection order.
pub const BUILTIN_TEMPLATES: &[BuiltinTemplate] =
    &[BuiltinTemplate::RustApp, BuiltinTemplate::WasmPlugin];

/// Comma-separated list of supported built-in template names.
pub const SUPPORTED_TEMPLATE_NAMES: &str = "rust-app, wasm-plugin";

impl BuiltinTemplate {
    /// O(1) lookup of a built-in template by its canonical CLI name.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "rust-app" => Some(Self::RustApp),
            "wasm-plugin" => Some(Self::WasmPlugin),
            _ => None,
        }
    }

    /// Canonical CLI name of the template.
    pub const fn name(self) -> &'static str {
        match self {
            Self::RustApp => "rust-app",
            Self::WasmPlugin => "wasm-plugin",
        }
    }

    /// Short human-readable summary shown in the interactive template picker.
    pub const fn description(self) -> &'static str {
        match self {
            Self::RustApp => {
                "Cordis Rust app (cordis-core, cordis-server, ntex, tokio, serde, futures-util, postcard)"
            }
            Self::WasmPlugin => {
                "Cordis WASM Component Model plugin (cordis:plugin@0.1.0, cordis-guest, wasm32-wasip2, postcard)"
            }
        }
    }

    /// Static slice of embedded files for this template.
    pub const fn files(self) -> &'static [TemplateFile] {
        match self {
            Self::RustApp => RUST_APP_FILES,
            Self::WasmPlugin => WASM_PLUGIN_FILES,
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
channel = "1.99.1"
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
rust-version = "1.99.1"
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

Minimal Cordis Rust application starter targeting Rust `1.99.1` with `cordis-core`, `cordis-server`, `ntex`, `tokio`, `serde`, `futures-util`, and `postcard` (zero `regex` dependencies).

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
channel = "1.99.1"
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
rust-version = "1.99.1"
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_template_lookup_and_metadata() {
        assert_eq!(
            BuiltinTemplate::from_name("rust-app"),
            Some(BuiltinTemplate::RustApp)
        );
        assert_eq!(
            BuiltinTemplate::from_name("wasm-plugin"),
            Some(BuiltinTemplate::WasmPlugin)
        );
        assert_eq!(BuiltinTemplate::from_name("@cordisjs/boilerplate"), None);
        assert_eq!(BuiltinTemplate::from_name("ts-app"), None);
        assert_eq!(BuiltinTemplate::from_name(""), None);

        for &tpl in BUILTIN_TEMPLATES {
            assert_eq!(BuiltinTemplate::from_name(tpl.name()), Some(tpl));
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
        assert!(rust_cargo.contains("rust-version = \"1.99.1\""));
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
        assert!(wasm_cargo.contains("rust-version = \"1.99.1\""));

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

        for file in BuiltinTemplate::WasmPlugin.files() {
            for forbidden in [
                "wasm-bindgen",
                "wasm_bindgen",
                "js-sys",
                "serde-wasm-bindgen",
            ] {
                assert!(
                    !file.contents.contains(forbidden),
                    "wasm-plugin file {} must not reference {forbidden}",
                    file.path
                );
            }
        }
    }
}
