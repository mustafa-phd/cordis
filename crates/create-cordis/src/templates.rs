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
            Self::RustApp => "Cordis Rust app (ntex, tokio, serde, futures-util, postcard)",
            Self::WasmPlugin => {
                "Cordis WASM plugin (wasm32-unknown-unknown, serde, postcard, wasm-bindgen)"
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

[package]
name = "{{project_name}}"
version = "0.1.0"
edition = "2021"
publish = false

[dependencies]
futures-util = "0.3.34"
ntex = { version = "4.13.2", features = ["tokio"] }
postcard = { version = "1.2.0", features = ["alloc"] }
serde = { version = "1.0.230", features = ["derive"] }
tokio = { version = "1.54.2", features = ["rt-multi-thread", "macros"] }
"#,
    },
    TemplateFile {
        path: "src/main.rs",
        contents: r#"#![forbid(unsafe_code)]

use futures_util::future;
use ntex::web;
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

#[web::get("/health")]
async fn health() -> web::HttpResponse {
    let payload = future::ready(build_health_payload()).await;

    match postcard::to_allocvec(&payload) {
        Ok(bytes) => web::HttpResponse::Ok()
            .content_type("application/octet-stream")
            .body(bytes),
        Err(err) => web::HttpResponse::InternalServerError().body(err.to_string()),
    }
}

#[ntex::main]
async fn main() -> std::io::Result<()> {
    let bind_addr = std::env::var("CORDIS_BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    println!("Starting {{project_name}} on http://{bind_addr}");

    web::HttpServer::new(async |_| web::App::new().service(health))
        .bind(bind_addr, ntex::SharedCfg::default())?
        .run()
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_payload_postcard_round_trip() {
        let payload = build_health_payload();
        let encoded = postcard::to_allocvec(&payload).expect("encode payload");
        let decoded: HealthPayload = postcard::from_bytes(&encoded).expect("decode payload");
        assert_eq!(decoded, payload);
        assert_eq!(decoded.service, "{{project_name}}");
        assert_eq!(decoded.status, "ok");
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

Minimal Cordis Rust application starter targeting Rust `1.99.1` with `ntex`, `tokio`, `serde`, `futures-util`, and `postcard` (zero `regex` dependencies).

## Development

```bash
cargo check
cargo test
cargo run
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
targets = ["wasm32-unknown-unknown"]
"#,
    },
    TemplateFile {
        path: "Cargo.toml",
        contents: r#"[workspace]

[package]
name = "{{project_name}}"
version = "0.1.0"
edition = "2021"
publish = false

[lib]
crate-type = ["cdylib", "rlib"]

[dependencies]
postcard = { version = "1.2.0", features = ["alloc"] }
serde = { version = "1.0.230", features = ["derive"] }

[target.'cfg(target_arch = "wasm32")'.dependencies]
js-sys = "0.3"
serde-wasm-bindgen = "0.6.5"
wasm-bindgen = "0.2"
"#,
    },
    TemplateFile {
        path: "src/lib.rs",
        contents: r#"#![forbid(unsafe_code)]

//! Minimal WASM-only Cordis plugin using `serde`, `postcard`, `wasm-bindgen`,
//! and `serde-wasm-bindgen` with zero JSON wire serialization and zero `regex`.

use serde::{Deserialize, Serialize};

/// Typed plugin request payload exchanged over binary `postcard` or `serde-wasm-bindgen`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRequest {
    pub name: String,
    pub count: u32,
}

/// Typed plugin response payload returned over binary `postcard` or `serde-wasm-bindgen`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginResponse {
    pub greeting: String,
    pub count: u32,
    pub plugin: String,
}

/// Pure Rust request handler runnable on both native and `wasm32-unknown-unknown` targets.
pub fn handle_request(req: &PluginRequest) -> PluginResponse {
    let target = req.name.trim();
    let name = if target.is_empty() { "world" } else { target };
    PluginResponse {
        greeting: format!("Hello, {name}!"),
        count: req.count.saturating_add(1),
        plugin: "{{project_name}}".to_string(),
    }
}

/// Binary `postcard` round-trip handler (zero JSON wire strings).
pub fn handle_request_bytes(input: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let req: PluginRequest = postcard::from_bytes(input)?;
    let res = handle_request(&req);
    postcard::to_allocvec(&res)
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use serde::Serialize;
    use wasm_bindgen::prelude::*;

    use crate::{handle_request, handle_request_bytes, PluginRequest, PluginResponse};

    fn js_type_error(op: &str, err: impl std::fmt::Display) -> JsValue {
        js_sys::TypeError::new(&format!("{op}: {err}")).into()
    }

    fn js_error(op: &str, err: impl std::fmt::Display) -> JsValue {
        js_sys::Error::new(&format!("{op}: {err}")).into()
    }

    /// Direct `serde-wasm-bindgen` request/response round-trip.
    #[wasm_bindgen]
    pub fn handle_request_wasm(request: JsValue) -> Result<JsValue, JsValue> {
        let req: PluginRequest = serde_wasm_bindgen::from_value(request)
            .map_err(|err| js_type_error("handle_request_wasm", err))?;
        let res = handle_request(&req);
        let serializer = serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true);
        res.serialize(&serializer)
            .map_err(|err| js_error("handle_request_wasm", err))
    }

    /// Binary `postcard` request/response round-trip across the WASM boundary.
    #[wasm_bindgen]
    pub fn handle_request_bytes_wasm(input: &[u8]) -> Result<Vec<u8>, JsValue> {
        handle_request_bytes(input).map_err(|err| js_type_error("handle_request_bytes_wasm", err))
    }

    /// Encode a JS request object into compact `postcard` bytes for binary transport.
    #[wasm_bindgen]
    pub fn encode_request_bytes_wasm(request: JsValue) -> Result<Vec<u8>, JsValue> {
        let req: PluginRequest = serde_wasm_bindgen::from_value(request)
            .map_err(|err| js_type_error("encode_request_bytes_wasm", err))?;
        postcard::to_allocvec(&req).map_err(|err| js_error("encode_request_bytes_wasm", err))
    }

    /// Decode compact `postcard` response bytes into a JS object.
    #[wasm_bindgen]
    pub fn decode_response_bytes_wasm(bytes: &[u8]) -> Result<JsValue, JsValue> {
        let res: PluginResponse = postcard::from_bytes(bytes)
            .map_err(|err| js_type_error("decode_response_bytes_wasm", err))?;
        let serializer = serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true);
        res.serialize(&serializer)
            .map_err(|err| js_error("decode_response_bytes_wasm", err))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_request_and_increments_count() {
        let req = PluginRequest {
            name: "  Cordis  ".to_string(),
            count: 41,
        };
        let res = handle_request(&req);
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
        let res = handle_request(&req);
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
        let out = handle_request_bytes(&encoded).expect("handle postcard bytes");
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
    fn postcard_rejects_empty_payload() {
        assert!(handle_request_bytes(&[]).is_err());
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

Minimal Cordis WASM plugin starter targeting `wasm32-unknown-unknown` with `serde`, `postcard`, `wasm-bindgen`, and `serde-wasm-bindgen`.

## Development

```bash
cargo test
cargo build --target wasm32-unknown-unknown --release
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
}
