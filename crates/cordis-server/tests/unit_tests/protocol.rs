use std::borrow::Cow;

use cordis_server::protocol::*;

#[test]
fn resolve_cow_borrows_self_without_cloning_when_no_override() {
    let cfg = CompressionConfig {
        enabled: true,
        threshold: 512,
        encodings: vec![CompressionEncoding::Gzip, CompressionEncoding::Br],
        mime_types: Some(vec![
            "application/json".to_owned(),
            "text/plain".to_owned(),
            "text/html".to_owned(),
            "+json".to_owned(),
            "image/svg+xml".to_owned(),
        ]),
    };

    let resolved = cfg.resolve_cow(None);
    assert!(
        matches!(resolved, Cow::Borrowed(_)),
        "expected Cow::Borrowed when overrides is None"
    );
    assert!(
        std::ptr::eq(resolved.as_ref(), &cfg),
        "expected borrowed reference to point directly to self"
    );
    assert_eq!(cfg.resolve(None), cfg);
}

#[test]
fn resolve_cow_merges_overrides_into_owned_config() {
    let cfg = CompressionConfig {
        enabled: true,
        threshold: 1024,
        encodings: vec![CompressionEncoding::Br, CompressionEncoding::Gzip],
        mime_types: Some(vec!["application/json".to_owned()]),
    };
    let overrides = CompressionOptions {
        enabled: Some(false),
        threshold: Some(256),
        encodings: None,
        mime_types: Some(vec!["text/*".to_owned()]),
    };

    let resolved = cfg.resolve_cow(Some(&overrides));
    assert!(
        matches!(resolved, Cow::Owned(_)),
        "expected Cow::Owned when overrides is Some"
    );
    assert!(!resolved.enabled);
    assert_eq!(resolved.threshold, 256);
    assert_eq!(
        resolved.encodings,
        vec![CompressionEncoding::Br, CompressionEncoding::Gzip]
    );
    assert_eq!(resolved.mime_types, Some(vec!["text/*".to_owned()]));
    assert_eq!(cfg.resolve(Some(&overrides)), resolved.into_owned());
}
