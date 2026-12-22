wasmtime::component::bindgen!({
    path: "wit/v0_2_0/cordis-plugin.wit",
    world: "plugin",
    imports: { default: async },
    exports: { default: async },
});
