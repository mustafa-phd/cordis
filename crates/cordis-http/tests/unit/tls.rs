use cordis_http::tls::{HttpTlsConfig, build_rustls_client_config, pq_crypto_provider};
use cordis_http::{from_postcard_bytes, to_postcard_bytes};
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
    let bytes = to_postcard_bytes(&cfg).unwrap();
    let decoded: HttpTlsConfig = from_postcard_bytes(&bytes).unwrap();
    assert_eq!(decoded, cfg);

    let rustls_cfg = build_rustls_client_config(&cfg, vec![b"http/1.1".to_vec()]).unwrap();
    assert_eq!(rustls_cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
}
