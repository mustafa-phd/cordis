use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

/// A single compile-time embedded file belonging to a built-in starter template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemplateFile {
    pub path: &'static str,
    pub contents: &'static str,
}

/// Canonical `cordis:plugin@0.2.0` WIT contract embedded at compile time.
pub const CANONICAL_CORDIS_PLUGIN_WIT: &str =
    include_str!("../../cordis-package-wasm/wit/v0_2_0/cordis-plugin.wit");

const WIT_FILE: TemplateFile = TemplateFile {
    path: "wit/cordis-plugin.wit",
    contents: CANONICAL_CORDIS_PLUGIN_WIT,
};

macro_rules! tf {
    ($path:literal => $($part:literal),+) => {
        TemplateFile {
            path: $path,
            contents: include_str!(concat!("../templates/", $($part),+)),
        }
    };
}

macro_rules! wasm_files {
    ($dir:literal, [$($path:literal => $src:literal),+ $(,)?]) => {
        &[
            WIT_FILE,
            tf!("cordis.yml" => $dir, "/cordis.yml"),
            $(tf!($path => $dir, "/", $src),)+
            tf!(".gitignore" => $dir, "/gitignore.tmpl"),
            tf!("README.md" => $dir, "/README.md"),
        ]
    };
}

macro_rules! define_templates {
    ($(($variant:ident, $name:literal, $desc:literal, $files:expr)),+ $(,)?) => {
        /// Built-in offline starter templates bundled into `create-cordis`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        pub enum BuiltinTemplate { $($variant),+ }

        /// All built-in offline templates in interactive selection order.
        pub const BUILTIN_TEMPLATES: &[BuiltinTemplate] = &[$(BuiltinTemplate::$variant),+];

        const TEMPLATE_META: &[(&str, &str, &[TemplateFile])] = &[$(($name, $desc, $files)),+];

        impl BuiltinTemplate {
            /// O(1) lookup of a built-in template by its canonical CLI name.
            pub fn from_name(name: &str) -> Option<Self> {
                match name { $($name => Some(Self::$variant),)+ _ => None }
            }

            /// Canonical CLI name of the template.
            pub const fn name(self) -> &'static str { TEMPLATE_META[self as usize].0 }

            /// Short human-readable summary shown in the interactive template picker.
            pub const fn description(self) -> &'static str { TEMPLATE_META[self as usize].1 }

            /// Static slice of embedded files for this template.
            pub const fn files(self) -> &'static [TemplateFile] { TEMPLATE_META[self as usize].2 }
        }
    };
}

/// Comma-separated list of supported built-in template names.
pub const SUPPORTED_TEMPLATE_NAMES: &str = "rust-app, wasm-plugin, wasm-plugin-c, wasm-plugin-cpp, wasm-plugin-go, wasm-plugin-python, wasm-plugin-js, wasm-plugin-ts";

define_templates!(
    (
        RustApp,
        "rust-app",
        "Cordis Rust app (cordis-core, cordis-server, ntex, tokio, serde, futures-util, postcard)",
        &[
            tf!("rust-toolchain.toml" => "rust-app/rust-toolchain.toml"),
            tf!("Cargo.toml" => "rust-app/Cargo.toml.tmpl"),
            tf!("src/main.rs" => "rust-app/src/main.rs"),
            tf!("cordis.yml" => "rust-app/cordis.yml"),
            tf!(".gitignore" => "rust-app/gitignore.tmpl"),
            tf!("README.md" => "rust-app/README.md"),
        ]
    ),
    (
        WasmPlugin,
        "wasm-plugin",
        "Cordis Rust WASM Component Model plugin (cordis:plugin@0.2.0, cordis-package-sdk, wasm32-wasip2, postcard)",
        &[
            tf!("rust-toolchain.toml" => "wasm-plugin/rust-toolchain.toml"),
            tf!("Cargo.toml" => "wasm-plugin/Cargo.toml.tmpl"),
            tf!("cordis.yml" => "wasm-plugin/cordis.yml"),
            tf!("src/lib.rs" => "wasm-plugin/src/lib.rs"),
            tf!("tests/plugin_tests.rs" => "wasm-plugin/tests/plugin_tests.rs"),
            WIT_FILE,
            tf!(".gitignore" => "wasm-plugin/gitignore.tmpl"),
            tf!("README.md" => "wasm-plugin/README.md"),
        ]
    ),
    (
        WasmPluginC,
        "wasm-plugin-c",
        "Cordis C WASM Component Model plugin (cordis:plugin@0.2.0, wit-bindgen, wasi-sdk, postcard)",
        wasm_files!("wasm-plugin-c", ["Makefile" => "Makefile", "src/plugin.c" => "src/plugin.c"])
    ),
    (
        WasmPluginCpp,
        "wasm-plugin-cpp",
        "Cordis C++ WASM Component Model plugin (cordis:plugin@0.2.0, wit-bindgen, wasi-sdk clang++, postcard)",
        wasm_files!("wasm-plugin-cpp", ["Makefile" => "Makefile", "src/plugin.cpp" => "src/plugin.cpp"])
    ),
    (
        WasmPluginGo,
        "wasm-plugin-go",
        "Cordis Go WASM Component Model plugin (cordis:plugin@0.2.0, TinyGo wasip2, postcard)",
        wasm_files!("wasm-plugin-go", ["go.mod" => "go.mod", "main.go" => "main.go"])
    ),
    (
        WasmPluginPython,
        "wasm-plugin-python",
        "Cordis Python WASM Component Model plugin (cordis:plugin@0.2.0, componentize-py, postcard)",
        wasm_files!("wasm-plugin-python", ["pyproject.toml" => "pyproject.toml", "app.py" => "app.py"])
    ),
    (
        WasmPluginJs,
        "wasm-plugin-js",
        "Cordis JavaScript WASM Component Model plugin (cordis:plugin@0.2.0, jco componentize, postcard)",
        wasm_files!("wasm-plugin-js", ["package.json" => "package.json", "src/plugin.js" => "src/plugin.js"])
    ),
    (
        WasmPluginTs,
        "wasm-plugin-ts",
        "Cordis TypeScript WASM Component Model plugin (cordis:plugin@0.2.0, tsc, jco componentize, postcard)",
        wasm_files!("wasm-plugin-ts", [
            "package.json" => "package.json",
            "tsconfig.json" => "tsconfig.json",
            "src/plugin.ts" => "src/plugin.ts"
        ])
    ),
);

/// Returns `true` if `name` is a valid Cargo package name using O(n) ASCII byte checks.
pub fn is_valid_cargo_name(name: &str) -> bool {
    let b = name.as_bytes();
    b.first()
        .is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_')
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// Sanitizes an arbitrary project directory name into a valid Cargo package name.
pub fn to_valid_cargo_name(project_name: &str) -> String {
    let input = project_name.trim();
    let (mut out, mut prev_dash) = (String::with_capacity(input.len()), false);
    for b in input.bytes().map(|b| b.to_ascii_lowercase()) {
        if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' {
            out.push(b as char);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches(['-', '_']);
    if trimmed.is_empty() {
        "cordis-app".to_string()
    } else if trimmed.as_bytes()[0].is_ascii_digit() {
        format!("cordis-{trimmed}")
    } else {
        trimmed.to_string()
    }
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
    let err = || format!("unsafe template path \"{rel_path}\"");
    if rel_path.is_empty() || rel_path.bytes().any(|b| b == 0 || b == b'\\') {
        return Err(err());
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(p) if !p.to_str().is_some_and(|s| s.eq_ignore_ascii_case(".git")) => {
                clean.push(p);
            }
            Component::CurDir => {}
            _ => return Err(err()),
        }
    }
    (!clean.as_os_str().is_empty())
        .then_some(clean)
        .ok_or_else(err)
}
