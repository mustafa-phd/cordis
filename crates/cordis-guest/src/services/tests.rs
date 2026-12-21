use alloc::string::String;

use super::{SERVICE_SSR, ssr};
use crate::testing::TestHarness;

#[test]
fn ssr_template_and_slot_provider_postcard_helpers_round_trip() {
    let harness = TestHarness::new();

    harness.mock_service_typed::<ssr::RenderTemplateRequest, ssr::RenderTemplateResponse, _>(
        SERVICE_SSR,
        "render_template",
        |req| {
            let title: String = crate::codec::decode(&req.props).unwrap();
            Ok(ssr::RenderTemplateResponse {
                html: alloc::format!("<h1>{}:{title}</h1>", req.template_id),
            })
        },
    );
    let rendered = ssr::render_template("pages/home.astro", &"Cordis").unwrap();
    assert_eq!(rendered.html, "<h1>pages/home.astro:Cordis</h1>");

    harness.mock_service_typed::<
        ssr::RegisterSlotProviderRequest,
        ssr::RegisterSlotProviderResponse,
        _,
    >(SERVICE_SSR, "register_slot_provider", |req| {
        match req.source {
            ssr::SlotProviderSource::Text(ref t) => {
                assert_eq!(req.slot_name, "sidebar");
                assert_eq!(t, "widget");
                assert_eq!(req.priority, 5);
                Ok(ssr::RegisterSlotProviderResponse { slot_id: 11 })
            }
            ssr::SlotProviderSource::Event(ref ev) => {
                assert_eq!(req.slot_name, "footer");
                assert_eq!(ev, "slot:footer");
                assert_eq!(req.priority, 10);
                Ok(ssr::RegisterSlotProviderResponse { slot_id: 12 })
            }
        }
    });
    assert_eq!(ssr::register_slot_text("sidebar", "widget", 5).unwrap(), 11);
    assert_eq!(
        ssr::register_slot_event("footer", "slot:footer", 10).unwrap(),
        12
    );

    harness.mock_service_typed::<
        ssr::UnregisterSlotProviderRequest,
        ssr::UnregisterSlotProviderResponse,
        _,
    >(SERVICE_SSR, "unregister_slot_provider", |req| {
        Ok(ssr::UnregisterSlotProviderResponse {
            removed: req.slot_id == 11,
        })
    });
    assert!(ssr::unregister_slot_provider(11).unwrap());
    assert!(!ssr::unregister_slot_provider(99).unwrap());
}

#[test]
fn prelude_reexports_kv_and_variables_modules_and_service_constants() {
    use crate::prelude::*;

    assert_eq!(SERVICE_KV, "kv");
    assert_eq!(SERVICE_VARIABLES, "variables");

    let harness = TestHarness::new();
    harness.mock_service_typed::<variables::VariableGetRequest, variables::VariableGetResponse, _>(
        SERVICE_VARIABLES,
        "get",
        |req| {
            assert_eq!(req.key, "api_token");
            Ok(variables::VariableGetResponse {
                value: Some("tok-123".to_string()),
            })
        },
    );
    harness.mock_service_typed::<kv::KvListKeysPrefixRequest, kv::KvListKeysResponse, _>(
        SERVICE_KV,
        "list_keys_prefix",
        |req| {
            assert_eq!(req.store, "default");
            assert_eq!(req.prefix, "session:");
            Ok(kv::KvListKeysResponse {
                keys: vec!["session:a".to_string()],
            })
        },
    );

    assert_eq!(
        variables::get("api_token").unwrap().as_deref(),
        Some("tok-123")
    );
    assert_eq!(
        kv::list_keys_with_prefix("default", "session:").unwrap(),
        vec!["session:a".to_string()]
    );
}
