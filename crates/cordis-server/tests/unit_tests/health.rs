use std::sync::Arc;

use cordis_server::health::*;
use cordis_server::http_util::from_json_slice;
use cordis_server::protocol::{HealthReport, HealthStatus, IndicatorReport, POSTCARD_CONTENT_TYPE};

#[test]
fn health_report_postcard_and_json_content_negotiation() {
    let report = HealthReport {
        status: HealthStatus::Ok,
        indicators: vec![IndicatorReport {
            name: "db".to_owned(),
            healthy: true,
            message: None,
            duration_ms: 3,
        }],
    };

    assert!(!wants_postcard(None));
    assert!(!wants_postcard(Some("*/*")));
    assert!(!wants_postcard(Some("application/json")));
    assert!(wants_postcard(Some("application/x-postcard")));
    assert!(wants_postcard(Some(
        "application/json;q=0.5, application/x-postcard;q=0.9"
    )));

    let (ct_json, json_bytes) = encode_health_report(&report, None);
    assert_eq!(ct_json, "application/json");
    let decoded_json: HealthReport = from_json_slice(&json_bytes).unwrap();
    assert_eq!(decoded_json, report);

    let (ct_pc, pc_bytes) = encode_health_report(&report, Some("application/x-postcard"));
    assert_eq!(ct_pc, POSTCARD_CONTENT_TYPE);
    let decoded_pc = HealthReport::from_postcard(&pc_bytes).unwrap();
    assert_eq!(decoded_pc, report);
}

#[test]
fn health_registry_register_and_unregister() {
    let reg = HealthRegistry::new();
    assert!(reg.is_empty());
    let id = reg.register("cache", Arc::new(|| Box::pin(async { Ok(()) })));
    assert_eq!(reg.len(), 1);
    assert!(reg.unregister(id));
    assert!(!reg.unregister(id));
    assert!(reg.is_empty());
}
