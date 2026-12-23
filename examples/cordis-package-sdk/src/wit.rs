#![allow(unsafe_code)]

wit_bindgen::generate!({
    path: "../../crates/cordis-package-wasm/wit/plugin.wit",
    world: "plugin",
    pub_export_macro: true,
    export_macro_name: "export_wit_plugin",
});
