use serde::{Deserialize, Serialize};

use super::rust_app::RUST_APP_FILES;
use super::wasm_plugin::WASM_PLUGIN_FILES;
use super::wasm_plugin_c::WASM_PLUGIN_C_FILES;
use super::wasm_plugin_cpp::WASM_PLUGIN_CPP_FILES;
use super::wasm_plugin_go::WASM_PLUGIN_GO_FILES;
use super::wasm_plugin_js::WASM_PLUGIN_JS_FILES;
use super::wasm_plugin_python::WASM_PLUGIN_PYTHON_FILES;
use super::wasm_plugin_ts::WASM_PLUGIN_TS_FILES;

/// A single compile-time embedded file belonging to a built-in starter template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemplateFile {
    pub path: &'static str,
    pub contents: &'static str,
}

/// Canonical `cordis:plugin@0.2.0` WIT contract embedded at compile time from
/// `crates/cordis-package-wasm/wit/v0_2_0/cordis-plugin.wit` so scaffolded templates stay in sync.
pub const CANONICAL_CORDIS_PLUGIN_WIT: &str =
    include_str!("../../../cordis-package-wasm/wit/v0_2_0/cordis-plugin.wit");

/// Built-in offline starter templates bundled into `create-cordis`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BuiltinTemplate {
    RustApp,
    WasmPlugin,
    WasmPluginC,
    WasmPluginCpp,
    WasmPluginGo,
    WasmPluginPython,
    WasmPluginJs,
    WasmPluginTs,
}

/// All built-in offline templates in interactive selection order.
pub const BUILTIN_TEMPLATES: &[BuiltinTemplate] = &[
    BuiltinTemplate::RustApp,
    BuiltinTemplate::WasmPlugin,
    BuiltinTemplate::WasmPluginC,
    BuiltinTemplate::WasmPluginCpp,
    BuiltinTemplate::WasmPluginGo,
    BuiltinTemplate::WasmPluginPython,
    BuiltinTemplate::WasmPluginJs,
    BuiltinTemplate::WasmPluginTs,
];

/// Comma-separated list of supported built-in template names.
pub const SUPPORTED_TEMPLATE_NAMES: &str = "rust-app, wasm-plugin, wasm-plugin-c, wasm-plugin-cpp, wasm-plugin-go, wasm-plugin-python, wasm-plugin-js, wasm-plugin-ts";

impl BuiltinTemplate {
    /// O(1) lookup of a built-in template by its canonical CLI name.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "rust-app" => Some(Self::RustApp),
            "wasm-plugin" => Some(Self::WasmPlugin),
            "wasm-plugin-c" => Some(Self::WasmPluginC),
            "wasm-plugin-cpp" => Some(Self::WasmPluginCpp),
            "wasm-plugin-go" => Some(Self::WasmPluginGo),
            "wasm-plugin-python" => Some(Self::WasmPluginPython),
            "wasm-plugin-js" => Some(Self::WasmPluginJs),
            "wasm-plugin-ts" => Some(Self::WasmPluginTs),
            _ => None,
        }
    }

    /// Canonical CLI name of the template.
    pub const fn name(self) -> &'static str {
        match self {
            Self::RustApp => "rust-app",
            Self::WasmPlugin => "wasm-plugin",
            Self::WasmPluginC => "wasm-plugin-c",
            Self::WasmPluginCpp => "wasm-plugin-cpp",
            Self::WasmPluginGo => "wasm-plugin-go",
            Self::WasmPluginPython => "wasm-plugin-python",
            Self::WasmPluginJs => "wasm-plugin-js",
            Self::WasmPluginTs => "wasm-plugin-ts",
        }
    }

    /// Short human-readable summary shown in the interactive template picker.
    pub const fn description(self) -> &'static str {
        match self {
            Self::RustApp => {
                "Cordis Rust app (cordis-core, cordis-server, ntex, tokio, serde, futures-util, postcard)"
            }
            Self::WasmPlugin => {
                "Cordis Rust WASM Component Model plugin (cordis:plugin@0.2.0, cordis-package-sdk, wasm32-wasip2, postcard)"
            }
            Self::WasmPluginC => {
                "Cordis C WASM Component Model plugin (cordis:plugin@0.2.0, wit-bindgen, wasi-sdk, postcard)"
            }
            Self::WasmPluginCpp => {
                "Cordis C++ WASM Component Model plugin (cordis:plugin@0.2.0, wit-bindgen, wasi-sdk clang++, postcard)"
            }
            Self::WasmPluginGo => {
                "Cordis Go WASM Component Model plugin (cordis:plugin@0.2.0, TinyGo wasip2, postcard)"
            }
            Self::WasmPluginPython => {
                "Cordis Python WASM Component Model plugin (cordis:plugin@0.2.0, componentize-py, postcard)"
            }
            Self::WasmPluginJs => {
                "Cordis JavaScript WASM Component Model plugin (cordis:plugin@0.2.0, jco componentize, postcard)"
            }
            Self::WasmPluginTs => {
                "Cordis TypeScript WASM Component Model plugin (cordis:plugin@0.2.0, tsc, jco componentize, postcard)"
            }
        }
    }

    /// Static slice of embedded files for this template.
    pub const fn files(self) -> &'static [TemplateFile] {
        match self {
            Self::RustApp => RUST_APP_FILES,
            Self::WasmPlugin => WASM_PLUGIN_FILES,
            Self::WasmPluginC => WASM_PLUGIN_C_FILES,
            Self::WasmPluginCpp => WASM_PLUGIN_CPP_FILES,
            Self::WasmPluginGo => WASM_PLUGIN_GO_FILES,
            Self::WasmPluginPython => WASM_PLUGIN_PYTHON_FILES,
            Self::WasmPluginJs => WASM_PLUGIN_JS_FILES,
            Self::WasmPluginTs => WASM_PLUGIN_TS_FILES,
        }
    }
}
