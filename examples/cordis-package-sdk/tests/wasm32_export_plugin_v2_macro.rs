#![cfg(feature = "runtime")]

use cordis_package_sdk::prelude::*;

#[derive(Debug, Deserialize)]
struct TraitConfig {
    banner: String,
}

struct ExportedV2Plugin;

impl CordisPluginV2 for ExportedV2Plugin {
    type Config = TraitConfig;

    fn schema() -> Option<ConfigSchema> {
        Some(ConfigSchema::new().with_field("banner", ConfigFieldType::String, true))
    }

    fn init(config: TraitConfig) -> Result<Vec<u8>, String> {
        let banner = config.banner;
        v2::on_reply("trait:echo", move |msg: String| {
            Ok(format!("{banner}|{msg}"))
        })
        .map_err(String::from)?;
        Ok(b"ok".to_vec())
    }

    fn on_http_request(
        _event_name: &str,
        req: v2::types::HttpRequestEnvelope,
    ) -> Result<v2::types::HttpResponseEnvelope, String> {
        Ok(v2::types::HttpResponseEnvelope {
            status: 200,
            status_text: String::from("OK"),
            headers: Vec::new(),
            body: req.path.into_bytes(),
        })
    }
}

// Expanded on `wasm32` (binding `cordis:plugin@0.2.0` WIT exports) and on native
// (exposing `__cordis_plugin_v2_native`).
export_plugin_v2!(ExportedV2Plugin);

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn export_plugin_v2_macro_expands_and_runs_lifecycle_on_native() {
    use cordis_package_sdk::testing::TestHarness;

    let _harness = TestHarness::new();
    let schema = __cordis_plugin_v2_native::schema()
        .unwrap()
        .expect("schema must be present");
    assert_eq!(schema.fields.len(), 1);
    assert_eq!(schema.fields[0].name, "banner");

    let init_out = __cordis_plugin_v2_native::init(vec![v2::types::ConfigEntry {
        key: String::from("banner"),
        value: v2::types::ConfigValue::StringVal(String::from("v2")),
        nodes: Vec::new(),
    }])
    .unwrap();
    assert_eq!(init_out, b"ok");

    let reply =
        __cordis_plugin_v2_native::on_event("trait:echo", &encode(&String::from("ping")).unwrap())
            .unwrap();
    assert_eq!(decode::<String>(&reply).unwrap(), "v2|ping");

    let http_resp = __cordis_plugin_v2_native::on_http_request(
        "http:health",
        v2::types::HttpRequestEnvelope {
            method: String::from("GET"),
            url: String::from("/health"),
            path: String::from("/health"),
            query: Vec::new(),
            headers: Vec::new(),
            params: Vec::new(),
            body: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(http_resp.status, 200);
    assert_eq!(http_resp.body, b"/health");

    __cordis_plugin_v2_native::dispose().unwrap();
}
