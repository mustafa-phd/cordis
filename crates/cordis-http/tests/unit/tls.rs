use std::sync::Arc;

use cordis_http::{
    ClientIdentity, HttpConfig, HttpTlsConfig, build_rustls_client_config,
    cached_http_rustls_client_config, from_postcard_bytes, pq_crypto_provider, to_postcard_bytes,
    validate_http_config,
};
use rustls::NamedGroup;

#[test]
fn pq_provider_orders_x25519mlkem768_first_and_strict_mode_is_exclusive() {
    let hybrid = pq_crypto_provider(false);
    assert_eq!(hybrid.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    assert!(hybrid.kx_groups.len() > 1);

    let strict = pq_crypto_provider(true);
    assert_eq!(strict.kx_groups.len(), 1);
    assert_eq!(strict.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
}

#[test]
fn default_client_config_builds_with_webpki_roots_and_postcard_roundtrips() {
    let cfg = HttpTlsConfig::default();
    assert!(cfg.client_identity().is_none());
    assert!(!cfg.require_pq_kex());
    assert!(cfg.use_webpki_roots());
    assert!(cfg.custom_ca_certs_pem().is_empty());
    assert!(cfg.custom_ca_certs_der().is_empty());
    let bytes = to_postcard_bytes(&cfg).unwrap();
    let decoded: HttpTlsConfig = from_postcard_bytes(&bytes).unwrap();
    assert_eq!(decoded, cfg);

    let rustls_cfg = build_rustls_client_config(&cfg, vec![b"http/1.1".to_vec()]).unwrap();
    assert_eq!(rustls_cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
}

#[test]
fn client_identity_variants_roundtrip_via_postcard_and_redact_debug() {
    let pem_secret = "SUPER-SECRET-PEM-PRIVATE-KEY-MARKER";
    let bundle_secret = "SUPER-SECRET-BUNDLE-PRIVATE-KEY-MARKER";
    let der_secret = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x99];

    let configs = [
        HttpTlsConfig::new().with_client_identity_pem(b"CERT-PEM".to_vec(), pem_secret.as_bytes()),
        HttpTlsConfig::new().with_client_identity_pem_bundle(bundle_secret.as_bytes()),
        HttpTlsConfig::new().with_client_identity_der(vec![vec![1, 2, 3]], der_secret.clone()),
    ];

    for cfg in &configs {
        let bytes = to_postcard_bytes(cfg).unwrap();
        let decoded: HttpTlsConfig = from_postcard_bytes(&bytes).unwrap();
        assert_eq!(&decoded, cfg);

        let tls_dbg = format!("{cfg:?}");
        assert!(
            tls_dbg.contains("[REDACTED]"),
            "expected [REDACTED] in HttpTlsConfig debug output: {tls_dbg}"
        );
        assert!(
            !tls_dbg.contains(pem_secret),
            "PEM key leaked in HttpTlsConfig debug: {tls_dbg}"
        );
        assert!(
            !tls_dbg.contains(bundle_secret),
            "PEM bundle leaked in HttpTlsConfig debug: {tls_dbg}"
        );
        assert!(
            !tls_dbg.contains("222, 173, 190, 239"),
            "DER key bytes leaked in HttpTlsConfig debug: {tls_dbg}"
        );

        let http_cfg = HttpConfig::default().with_tls(cfg.clone());
        let http_dbg = format!("{http_cfg:?}");
        assert!(http_dbg.contains("[REDACTED]"));
        assert!(!http_dbg.contains(pem_secret));
        assert!(!http_dbg.contains(bundle_secret));
        assert!(!http_dbg.contains("222, 173, 190, 239"));
    }
}

#[test]
fn validate_http_config_rejects_empty_client_identity_buffers() {
    let invalid_identities = [
        ClientIdentity::from_pem(Vec::<u8>::new(), b"key".to_vec()),
        ClientIdentity::from_pem(b"cert".to_vec(), Vec::<u8>::new()),
        ClientIdentity::from_pem_bundle(Vec::<u8>::new()),
        ClientIdentity::from_der(Vec::new(), b"key".to_vec()),
        ClientIdentity::from_der(vec![Vec::new()], b"key".to_vec()),
        ClientIdentity::from_der(vec![vec![0x30]], Vec::<u8>::new()),
    ];

    for identity in invalid_identities {
        let cfg =
            HttpConfig::default().with_tls(HttpTlsConfig::new().with_client_identity(identity));
        let err = validate_http_config(&cfg).expect_err("empty identity buffer must fail");
        assert_eq!(err.path, "tls.clientIdentity");
    }
}

#[test]
fn digest_memoizes_across_clones_and_merges_and_invalidates_on_mutation() {
    let base = HttpTlsConfig::new().with_session_cache_capacity(111);
    let expected = base.digest();

    // Clone and HttpConfig::merge preserve the memoized digest and equality.
    let cloned = base.clone();
    assert_eq!(cloned, base);
    assert_eq!(cloned.digest(), expected);

    let merged = HttpConfig::default()
        .with_tls(base.clone())
        .merge(&HttpConfig::default());
    assert_eq!(merged.tls.as_ref().unwrap().digest(), expected);

    // Freshly constructed identical config produces the exact same digest and compares equal
    // even before its digest cache is populated.
    let fresh = HttpTlsConfig::new().with_session_cache_capacity(111);
    assert_eq!(fresh, base);
    assert_eq!(fresh.digest(), expected);

    // Builder mutations allocate a fresh cache and produce distinct digests without
    // corrupting the original clone's digest.
    let mutated_pq = cloned.clone().with_require_pq_kex(true);
    let mutated_roots = cloned.clone().with_webpki_roots(false);
    let mutated_cap = cloned.clone().with_session_cache_capacity(222);
    let mutated_pem = cloned.clone().with_custom_ca_pem(b"dummy-pem".to_vec());
    let mutated_der = cloned.clone().with_custom_ca_der(vec![0x30, 0x82]);
    let mutated_id = cloned
        .clone()
        .with_client_identity_pem(b"cert".to_vec(), b"key".to_vec());

    assert_eq!(base.digest(), expected);
    assert_eq!(cloned.digest(), expected);
    for mutated in [
        &mutated_pq,
        &mutated_roots,
        &mutated_cap,
        &mutated_pem,
        &mutated_der,
        &mutated_id,
    ] {
        assert_ne!(mutated.digest(), expected);
        assert_ne!(mutated, &base);
    }

    // Postcard round-trip preserves exact digest.
    let bytes = to_postcard_bytes(&mutated_pq).unwrap();
    let decoded: HttpTlsConfig = from_postcard_bytes(&bytes).unwrap();
    assert_eq!(decoded, mutated_pq);
    assert_eq!(decoded.digest(), mutated_pq.digest());
}

#[test]
fn pq_provider_and_validated_tls_cache_reuse_arcs_and_never_cache_invalid() {
    // pq_crypto_provider returns cached static Arcs.
    assert!(Arc::ptr_eq(
        &pq_crypto_provider(false),
        &pq_crypto_provider(false)
    ));
    assert!(Arc::ptr_eq(
        &pq_crypto_provider(true),
        &pq_crypto_provider(true)
    ));
    assert!(!Arc::ptr_eq(
        &pq_crypto_provider(false),
        &pq_crypto_provider(true)
    ));

    // Freshly constructed identical TLS configs share the same cached RustlsClientConfig Arc.
    let tls_1 = HttpTlsConfig::new().with_session_cache_capacity(313);
    let tls_2 = HttpTlsConfig::new().with_session_cache_capacity(313);
    validate_http_config(&HttpConfig::default().with_tls(tls_1.clone())).unwrap();
    let arc_1 = cached_http_rustls_client_config(&tls_1).unwrap();
    let arc_2 = cached_http_rustls_client_config(&tls_2).unwrap();
    assert!(Arc::ptr_eq(&arc_1, &arc_2));
    assert_eq!(
        arc_1.alpn_protocols,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    );

    // Invalid configs are never cached and always fail closed on repeated validation.
    let invalid_pem =
        HttpConfig::default().with_tls(HttpTlsConfig::new().with_custom_ca_pem("bad"));
    let invalid_der =
        HttpConfig::default().with_tls(HttpTlsConfig::new().with_custom_ca_der(vec![0xFF, 0x00]));
    for cfg in [&invalid_pem, &invalid_der] {
        let e1 = validate_http_config(cfg).expect_err("first validation must fail");
        let e2 = validate_http_config(cfg).expect_err("second validation must also fail");
        assert_eq!(e1.path, "tls");
        assert_eq!(e2.path, "tls");
        assert_eq!(e1.message, e2.message);
    }
}
