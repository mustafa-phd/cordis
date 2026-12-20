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
    RustServer,
    WasmPlugin,
    TsApp,
}

/// All built-in offline templates in interactive selection order.
pub const BUILTIN_TEMPLATES: &[BuiltinTemplate] = &[
    BuiltinTemplate::RustServer,
    BuiltinTemplate::WasmPlugin,
    BuiltinTemplate::TsApp,
];

impl BuiltinTemplate {
    /// O(1) lookup of a built-in template by its canonical CLI name.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "rust-server" => Some(Self::RustServer),
            "wasm-plugin" => Some(Self::WasmPlugin),
            "ts-app" => Some(Self::TsApp),
            _ => None,
        }
    }

    /// Canonical CLI name of the template.
    pub const fn name(self) -> &'static str {
        match self {
            Self::RustServer => "rust-server",
            Self::WasmPlugin => "wasm-plugin",
            Self::TsApp => "ts-app",
        }
    }

    /// Short human-readable summary shown in the interactive template picker.
    pub const fn description(self) -> &'static str {
        match self {
            Self::RustServer => "Cordis Rust server (ntex, tokio, postcard, wasmtime)",
            Self::WasmPlugin => "Cordis WASM plugin (wasm32-unknown-unknown, serde, postcard)",
            Self::TsApp => "Offline TypeScript Cordis starter (package.json)",
        }
    }

    /// Returns `true` when the template is a Cargo/Rust project (no `package.json`).
    pub const fn is_rust(self) -> bool {
        matches!(self, Self::RustServer | Self::WasmPlugin)
    }

    /// Static slice of embedded files for this template.
    pub const fn files(self) -> &'static [TemplateFile] {
        match self {
            Self::RustServer => RUST_SERVER_FILES,
            Self::WasmPlugin => WASM_PLUGIN_FILES,
            Self::TsApp => TS_APP_FILES,
        }
    }
}

/// Sanitizes an arbitrary project directory name into a valid Cargo package name
/// using plain ASCII character scanning (zero `regex`).
pub fn to_valid_cargo_name(project_name: &str) -> String {
    let lowered = project_name.trim().to_ascii_lowercase();
    let mut sanitized = String::with_capacity(lowered.len());
    let mut prev_dash = false;

    for ch in lowered.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_' {
            sanitized.push(ch);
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

/// Validates that an embedded template path is strictly relative, free of traversal
/// or platform prefix components, and never targets `.git`.
pub fn validate_template_rel_path(rel_path: &str) -> Result<PathBuf, String> {
    if rel_path.is_empty() || rel_path.contains('\\') || rel_path.contains('\0') {
        return Err(format!("unsafe template path \"{rel_path}\""));
    }

    let mut clean = PathBuf::new();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(part) => {
                if clean.as_os_str().is_empty() && part == ".git" {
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

const RUST_SERVER_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "rust-toolchain.toml",
        contents: r#"[toolchain]
channel = "1.99.1"
components = ["rustfmt", "clippy"]
"#,
    },
    TemplateFile {
        path: "Cargo.toml",
        contents: r#"[package]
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
wasmtime = { version = "51.0.2", default-features = false, features = ["cranelift", "runtime", "std"] }
"#,
    },
    TemplateFile {
        path: "src/main.rs",
        contents: r#"#![forbid(unsafe_code)]

use futures_util::future;
use ntex::web;
use serde::{Deserialize, Serialize};
use wasmtime::Engine;

#[derive(Debug, Serialize, Deserialize)]
struct HealthPayload {
    service: String,
    wasm_host_ready: bool,
}

#[web::get("/health")]
async fn health(engine: web::types::State<Engine>) -> web::HttpResponse {
    let payload = future::ready(HealthPayload {
        service: "{{project_name}}".to_string(),
        wasm_host_ready: engine.precompile_module(b"\0asm\x01\0\0\0").is_ok(),
    })
    .await;

    match postcard::to_allocvec(&payload) {
        Ok(bytes) => web::HttpResponse::Ok()
            .content_type("application/octet-stream")
            .body(bytes),
        Err(err) => web::HttpResponse::InternalServerError().body(err.to_string()),
    }
}

#[ntex::main]
async fn main() -> std::io::Result<()> {
    let engine = Engine::default();
    let bind_addr = std::env::var("CORDIS_BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    println!("Starting {{project_name}} on http://{bind_addr}");

    web::HttpServer::new(move || {
        web::App::new()
            .state(engine.clone())
            .service(health)
    })
    .bind(bind_addr)?
    .run()
    .await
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

Minimal Cordis Rust server starter targeting Rust `1.99.1` with `ntex`, `tokio`, `serde`, `futures-util`, `postcard`, and `wasmtime`.

## Run

```bash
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
        contents: r#"[package]
name = "{{project_name}}"
version = "0.1.0"
edition = "2021"
publish = false

[lib]
crate-type = ["cdylib", "rlib"]

[dependencies]
postcard = { version = "1.2.0", features = ["alloc"] }
serde = { version = "1.0.230", features = ["derive"] }
"#,
    },
    TemplateFile {
        path: "src/lib.rs",
        contents: r#"#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRequest {
    pub name: String,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginResponse {
    pub greeting: String,
    pub count: u32,
    pub plugin: String,
}

pub fn handle_request(req: &PluginRequest) -> PluginResponse {
    let target = req.name.trim();
    let name = if target.is_empty() { "world" } else { target };
    PluginResponse {
        greeting: format!("Hello, {name}!"),
        count: req.count.saturating_add(1),
        plugin: "{{project_name}}".to_string(),
    }
}

pub fn handle_request_bytes(input: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let req: PluginRequest = postcard::from_bytes(input)?;
    let res = handle_request(&req);
    postcard::to_allocvec(&res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postcard_round_trip() {
        let req = PluginRequest {
            name: "cordis".to_string(),
            count: 1,
        };
        let encoded = postcard::to_allocvec(&req).unwrap();
        let out = handle_request_bytes(&encoded).unwrap();
        let decoded: PluginResponse = postcard::from_bytes(&out).unwrap();
        assert_eq!(decoded.greeting, "Hello, cordis!");
        assert_eq!(decoded.count, 2);
        assert_eq!(decoded.plugin, "{{project_name}}");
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

Minimal Cordis WASM plugin starter targeting `wasm32-unknown-unknown` with `serde` and `postcard` binary framing.

## Build

```bash
cargo build --target wasm32-unknown-unknown --release
```
"#,
    },
];

const TS_APP_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "package.json",
        contents: r#"{
  "name": "{{project_name}}",
  "version": "0.1.0",
  "private": true,
  "type": "module",
  "scripts": {
    "start": "cordis start",
    "build": "tsc"
  },
  "dependencies": {
    "cordis": "^4.0.0"
  },
  "devDependencies": {
    "typescript": "^5.8.0"
  }
}
"#,
    },
    TemplateFile {
        path: "tsconfig.json",
        contents: r#"{
  "compilerOptions": {
    "target": "ES2022",
    "module": "ESNext",
    "moduleResolution": "Bundler",
    "strict": true,
    "outDir": "dist",
    "rootDir": "src",
    "skipLibCheck": true
  },
  "include": ["src"]
}
"#,
    },
    TemplateFile {
        path: "src/index.ts",
        contents: r#"import { Context } from 'cordis'

export const name = '{{project_name}}'

export function apply(ctx: Context) {
  ctx.on('ready', () => {
    console.log('{{project_name}} is ready')
  })
}
"#,
    },
    TemplateFile {
        path: ".gitignore",
        contents: "node_modules\ndist\n",
    },
    TemplateFile {
        path: "README.md",
        contents: r#"# {{project_name}}

Offline TypeScript Cordis starter project.

## Scripts

- `npm install` (or `yarn` / `pnpm install`)
- `npm run start`
"#,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_template_lookup_and_metadata() {
        assert_eq!(
            BuiltinTemplate::from_name("rust-server"),
            Some(BuiltinTemplate::RustServer)
        );
        assert_eq!(
            BuiltinTemplate::from_name("wasm-plugin"),
            Some(BuiltinTemplate::WasmPlugin)
        );
        assert_eq!(
            BuiltinTemplate::from_name("ts-app"),
            Some(BuiltinTemplate::TsApp)
        );
        assert_eq!(BuiltinTemplate::from_name("@cordisjs/boilerplate"), None);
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
    fn cargo_name_sanitization() {
        assert_eq!(to_valid_cargo_name("demo"), "demo");
        assert_eq!(to_valid_cargo_name("my-server"), "my-server");
        assert_eq!(to_valid_cargo_name("My Server!"), "my-server");
        assert_eq!(to_valid_cargo_name("123app"), "cordis-123app");
        assert_eq!(to_valid_cargo_name("___"), "cordis-app");
        assert_eq!(to_valid_cargo_name(""), "cordis-app");
    }

    #[test]
    fn rejects_unsafe_template_paths() {
        for bad in [
            "",
            "../escape.txt",
            "a/../../escape.txt",
            "/etc/passwd",
            "src\\main.rs",
            "src/main.rs\0",
            ".git/HEAD",
            ".git",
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
