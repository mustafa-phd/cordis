mod catalog;
mod helpers;
mod rust_app;
mod wasm_plugin;
mod wasm_plugin_c;
mod wasm_plugin_cpp;
mod wasm_plugin_go;
mod wasm_plugin_js;
mod wasm_plugin_python;
mod wasm_plugin_ts;

pub use catalog::{
    BUILTIN_TEMPLATES, BuiltinTemplate, CANONICAL_CORDIS_PLUGIN_WIT, SUPPORTED_TEMPLATE_NAMES,
    TemplateFile,
};
pub use helpers::{
    is_valid_cargo_name, render_template_contents, to_valid_cargo_name, validate_template_rel_path,
};
