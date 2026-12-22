wasmtime::component::bindgen!({
    path: "wit/v0_2_0/cordis-plugin.wit",
    world: "plugin",
    imports: { default: async },
    exports: { default: async },
});

pub(crate) mod config_schema_bindings {
    wasmtime::component::bindgen!({
        path: "wit/v0_2_0/cordis-plugin.wit",
        world: "plugin-with-schema",
        imports: { default: async },
        exports: { default: async },
        with: {
            "cordis:plugin/types@0.2.0": super::cordis::plugin::types,
            "cordis:plugin/service@0.2.0": super::cordis::plugin::service,
            "cordis:plugin/events@0.2.0": super::cordis::plugin::events,
            "cordis:plugin/fs@0.2.0": super::cordis::plugin::fs,
            "cordis:plugin/http@0.2.0": super::cordis::plugin::http,
            "cordis:plugin/timer@0.2.0": super::cordis::plugin::timer,
            "cordis:plugin/logger@0.2.0": super::cordis::plugin::logger,
            "cordis:plugin/env@0.2.0": super::cordis::plugin::env,
            "cordis:plugin/server@0.2.0": super::cordis::plugin::server,
            "cordis:plugin/ssr@0.2.0": super::cordis::plugin::ssr,
            "cordis:plugin/package-manager@0.2.0": super::cordis::plugin::package_manager,
            "cordis:plugin/kv@0.2.0": super::cordis::plugin::kv,
            "cordis:plugin/variables@0.2.0": super::cordis::plugin::variables,
        },
    });
}
