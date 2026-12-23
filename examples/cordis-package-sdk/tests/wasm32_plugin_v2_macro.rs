#![cfg(feature = "runtime")]

use cordis_package_sdk::prelude::*;

#[derive(Debug, Deserialize)]
struct MacroConfig {
    prefix: String,
}

fn init_plugin(config: MacroConfig) -> Result<(), String> {
    let prefix = config.prefix;
    v2::on_reply("macro:greet", move |name: String| {
        Ok(format!("{prefix}: {name}"))
    })
    .map_err(String::from)?;
    v2::on_dispose(|| {
        let _ = v2::emit("macro:disposed", &"bye");
    });
    Ok(())
}

// Expanded on `wasm32` (binding `cordis:plugin@0.2.0` WIT exports) and on native
// (exposing `__cordis_plugin_v2_native`).
plugin_v2!(MacroConfig, init_plugin);

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn plugin_v2_macro_expands_and_runs_lifecycle_on_native() {
    use cordis_package_sdk::testing::TestHarness;

    let harness = TestHarness::new();
    assert!(__cordis_plugin_v2_native::schema().unwrap().is_none());

    __cordis_plugin_v2_native::init(vec![v2::types::ConfigEntry {
        key: String::from("prefix"),
        value: v2::types::ConfigValue::StringVal(String::from("Hello")),
        nodes: Vec::new(),
    }])
    .unwrap();

    let reply =
        __cordis_plugin_v2_native::on_event("macro:greet", &encode(&String::from("wasm")).unwrap())
            .unwrap();
    assert_eq!(decode::<String>(&reply).unwrap(), "Hello: wasm");

    __cordis_plugin_v2_native::dispose().unwrap();
    let disposed: Vec<String> = harness.emitted_events_typed("macro:disposed").unwrap();
    assert_eq!(disposed, vec![String::from("bye")]);
}
