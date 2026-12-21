use std::sync::Arc;

use cordis_config_core::ConfigValue;
use cordis_core::Context;
use cordis_fs::Fs;
#[cfg(feature = "template")]
use cordis_template::TemplateService;
use cordis_wasm_host::{ServerRouteRegistry, WasmPluginLoader};

use super::*;
use cordis_logger::LoggerService;

fn test_service_context() -> BuiltinServiceContext {
    let logger_service = LoggerService::new();
    BuiltinServiceContext {
        fs: Fs::new(),
        loader: WasmPluginLoader::with_defaults().expect("create wasm plugin loader"),
        logger: logger_service.logger("builtin-registry-test"),
        base_dir: None,
        server_route_registry: ServerRouteRegistry::new(),
        env_map: None,
    }
}

#[cfg(feature = "template")]
#[tokio::test]
async fn builtin_registry_registers_template_service_when_feature_enabled() {
    let components = build_builtin_components(test_service_context());
    let comp = components
        .get("@cordisjs/template")
        .expect("@cordisjs/template must be registered");
    let ctx = Context::new();
    let fiber = ctx
        .use_component_with(
            comp,
            Arc::new(ConfigValue::Null),
            cordis_core::FiberOptions::default(),
        )
        .expect("create @cordisjs/template fiber");
    fiber
        .await_active()
        .await
        .expect("@cordisjs/template must mount cleanly");
    assert!(
        ctx.get_service::<TemplateService>().is_some(),
        "TemplateService must be provided by type"
    );
    assert!(
        ctx.get_named::<TemplateService>(cordis_template::TEMPLATE_SERVICE_NAME)
            .is_some(),
        "std:template must be provided by name"
    );
}

#[cfg(not(feature = "template"))]
#[tokio::test]
async fn builtin_registry_registers_feature_disabled_stub_when_template_feature_off() {
    let components = build_builtin_components(test_service_context());
    let comp = components
        .get("@cordisjs/template")
        .expect("@cordisjs/template stub must be registered");
    let ctx = Context::new();
    let fiber = ctx
        .use_component_with(
            comp,
            Arc::new(ConfigValue::Null),
            cordis_core::FiberOptions::default(),
        )
        .expect("create @cordisjs/template stub fiber");
    let err = fiber
        .await_active()
        .await
        .err()
        .expect("@cordisjs/template stub must return FEATURE_DISABLED error");
    let msg = err.to_string();
    assert!(
        msg.contains("FEATURE_DISABLED")
            && msg.contains("@cordisjs/template")
            && msg.contains("template"),
        "unexpected error message: {msg}"
    );
}
