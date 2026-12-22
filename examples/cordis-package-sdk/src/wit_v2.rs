#![allow(unsafe_code)]

wit_bindgen::generate!({
    path: "../../crates/cordis-package-wasm/wit/v0_2_0/cordis-plugin.wit",
    world: "plugin-v2-with-schema",
    pub_export_macro: true,
    export_macro_name: "export_wit_plugin_v2",
});
