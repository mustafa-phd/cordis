use cordis_http::tls::{
    ClientIdentity, HttpTlsConfig, build_rustls_client_config, pq_crypto_provider,
};
use cordis_http::{HttpConfig, from_postcard_bytes, to_postcard_bytes, validate_http_config};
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
    assert!(cfg.client_identity.is_none());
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
        assert_eq!(err.field, "tls.clientIdentity");
    }
}
