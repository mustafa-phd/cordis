#![allow(unsafe_code)]

wit_bindgen::generate!({
    path: "../cordis-wasm-host/wit/cordis-plugin.wit",
    world: "plugin-with-schema",
    pub_export_macro: true,
    export_macro_name: "export_wit_plugin",
});
