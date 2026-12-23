pub(crate) mod propagation_server {
  use std::io::{Cursor, Read, Write};
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};

  use cordis_http::{HttpTlsConfig, pq_crypto_provider};
  use rustls::crypto::aws_lc_rs::{self, kx_group};
  use rustls::pki_types::pem::PemObject;
  use rustls::pki_types::{CertificateDer, PrivateKeyDer};
  use rustls::server::WebPkiClientVerifier;
  use rustls::{RootCertStore, ServerConfig};

  use crate::common::TestServer;
  use crate::common::tls_pki::spawn_tls_raw_server;

  // ECDSA P-256 test PKI (valid 2020-01-01 to 2120-01-01)
  pub(crate) const PROP_CA_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBpzCCAU2gAwIBAgICEAAwCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwweQ29yZGlz
IFRMUyBQcm9wYWdhdGlvbiBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAw
MTAxMDAwMDAwWjApMScwJQYDVQQDDB5Db3JkaXMgVExTIFByb3BhZ2F0aW9uIFRl
c3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARkCdkSxR0x6pBAaVged9M4
7vN6U+RFubBV/FMJpebBpW3sQYdcDAe1RGt9+oU0F6IA3cEVDpcODeiqygjXv1Qh
o2MwYTAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQU
1Dmu1AE4ar6fLC5GEEAb4cyFOUQwHwYDVR0jBBgwFoAU1Dmu1AE4ar6fLC5GEEAb
4cyFOUQwCgYIKoZIzj0EAwIDSAAwRQIhALl9VJPglpxxd4wz8s4V9phlPB151ggC
8EFj6MVIfIibAiAk/f15I5cxHcuywBUoUijnQkzpHLGcg54yf7W8VjLPQw==
-----END CERTIFICATE-----
";

  const PROP_SERVER_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBwDCCAWWgAwIBAgICEAEwCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwweQ29yZGlz
IFRMUyBQcm9wYWdhdGlvbiBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAw
MTAxMDAwMDAwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggq
hkjOPQMBBwNCAATQ96d0daOogeofcQf+N27Prj4cnpAeU9KSZbQ/PQI6gE/TQpLF
RjnaBEUo4c+9oBWxKrV1araHdxQA8YvGMCFlo4GPMIGMMAkGA1UdEwQCMAAwDgYD
VR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBoGA1UdEQQTMBGCCWxv
Y2FsaG9zdIcEfwAAATAdBgNVHQ4EFgQUXlTMi82Pjsg30kk+nN4qaLMPjTAwHwYD
VR0jBBgwFoAU1Dmu1AE4ar6fLC5GEEAb4cyFOUQwCgYIKoZIzj0EAwIDSQAwRgIh
AMONEsRhBzNJK99j5/Rs0q6HAKchfftJ4q2gJRL8KH0qAiEAwYSmWqtY3cicJ2DR
rY8rvfVPeoBrtDYESeCRGmZNGS4=
-----END CERTIFICATE-----
";

  const PROP_SERVER_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgqk511j6LItg8FgRN
QMp3qN+uZws0wHRs8BsfGLwpF4+hRANCAATQ96d0daOogeofcQf+N27Prj4cnpAe
U9KSZbQ/PQI6gE/TQpLFRjnaBEUo4c+9oBWxKrV1araHdxQA8YvGMCFl
-----END PRIVATE KEY-----
";

  pub(crate) const TEST_CLIENT_A_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBpzCCAU2gAwIBAgICEAIwCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwweQ29yZGlz
IFRMUyBQcm9wYWdhdGlvbiBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAw
MTAxMDAwMDAwWjAaMRgwFgYDVQQDDA9jb3JkaXMtY2xpZW50LWEwWTATBgcqhkjO
PQIBBggqhkjOPQMBBwNCAAQtEWjOnhKMxKiUoslwajN6RlxBndM+QAyacerU/H8m
0dWIPFzM8bis+eKCVJEDBksePXtP9/V8M3vSKKEOSycoo3IwcDAJBgNVHRMEAjAA
MA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjAdBgNVHQ4EFgQU
ve3gYgVv7I6pyS7Zp8w8TGgxfUUwHwYDVR0jBBgwFoAU1Dmu1AE4ar6fLC5GEEAb
4cyFOUQwCgYIKoZIzj0EAwIDSAAwRQIhANdiVRr6HmYKkj7+9lE52dUeKgETxm+T
tshlGEZ2NYkjAiB0OtKd6NkEkUuzDYNRQ9o5FwgS56mFy/9olkjEcRGkfQ==
-----END CERTIFICATE-----
";

  pub(crate) const TEST_CLIENT_A_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcfkOmEp1Tzp3D3lA
Haa1KtrJD1q4u8R+BL5pbP8u526hRANCAAQtEWjOnhKMxKiUoslwajN6RlxBndM+
QAyacerU/H8m0dWIPFzM8bis+eKCVJEDBksePXtP9/V8M3vSKKEOSyco
-----END PRIVATE KEY-----
";

  pub(crate) const TEST_CLIENT_B_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBqDCCAU2gAwIBAgICEAMwCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwweQ29yZGlz
IFRMUyBQcm9wYWdhdGlvbiBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAw
MTAxMDAwMDAwWjAaMRgwFgYDVQQDDA9jb3JkaXMtY2xpZW50LWIwWTATBgcqhkjO
PQIBBggqhkjOPQMBBwNCAAQHi7qDpzIKaqsDdEnbf8SQxwUkav833JB+TiTKhkKd
9BvZCmxXPWe5Dnm5BIVFbSFiATvW28+yN73QSYJNYsyMo3IwcDAJBgNVHRMEAjAA
MA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjAdBgNVHQ4EFgQU
owohjGt/778VoW0APR/fg+W8Rx8wHwYDVR0jBBgwFoAU1Dmu1AE4ar6fLC5GEEAb
4cyFOUQwCgYIKoZIzj0EAwIDSQAwRgIhAMl9lYDvPhNwIv9VgrFa2+yJHZv03XSz
PhWrRJw4yrtPAiEAkK7IKg2UPsc9n6GsSznuPZ+lKL+ecTdmbqEL9H/WyWQ=
-----END CERTIFICATE-----
";

  pub(crate) const TEST_CLIENT_B_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgob+nsfuGik50Essh
9SJM75M/CPFR1nf+HNlyChh5RaahRANCAAQHi7qDpzIKaqsDdEnbf8SQxwUkav83
3JB+TiTKhkKd9BvZCmxXPWe5Dnm5BIVFbSFiATvW28+yN73QSYJNYsyM
-----END PRIVATE KEY-----
";

  pub(crate) fn cert_der(pem: &str) -> Vec<u8> {
    let mut reader = Cursor::new(pem.as_bytes());
    CertificateDer::pem_reader_iter(&mut reader).next().unwrap().unwrap().as_ref().to_vec()
  }

  pub(crate) fn mtls_config_a() -> HttpTlsConfig {
    HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(PROP_CA_CERT_PEM.as_bytes()).with_client_identity_pem(TEST_CLIENT_A_CERT_PEM.as_bytes(), TEST_CLIENT_A_KEY_PEM.as_bytes())
  }

  pub(crate) fn mtls_config_b() -> HttpTlsConfig {
    HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(PROP_CA_CERT_PEM.as_bytes()).with_client_identity_pem(TEST_CLIENT_B_CERT_PEM.as_bytes(), TEST_CLIENT_B_KEY_PEM.as_bytes())
  }

  #[derive(Clone, Copy)]
  pub(crate) enum ServerKexMode {
    Hybrid,
    PqOnly,
    ClassicalOnly,
  }

  fn build_server_config(require_client_auth: bool, kex_mode: ServerKexMode) -> Arc<ServerConfig> {
    let provider = match kex_mode {
      ServerKexMode::Hybrid => pq_crypto_provider(false),
      ServerKexMode::PqOnly => pq_crypto_provider(true),
      ServerKexMode::ClassicalOnly => {
        let mut p = aws_lc_rs::default_provider();
        p.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1];
        Arc::new(p)
      }
    };

    let mut cert_reader = Cursor::new(PROP_SERVER_CERT_PEM.as_bytes());
    let server_certs: Vec<_> = CertificateDer::pem_reader_iter(&mut cert_reader).map(|r| r.unwrap()).collect();
    let mut key_reader = Cursor::new(PROP_SERVER_KEY_PEM.as_bytes());
    let server_key = PrivateKeyDer::from_pem_reader(&mut key_reader).unwrap();

    let versions: &[&'static rustls::SupportedProtocolVersion] = match kex_mode {
      ServerKexMode::PqOnly => &[&rustls::version::TLS13],
      ServerKexMode::Hybrid | ServerKexMode::ClassicalOnly => &[&rustls::version::TLS13, &rustls::version::TLS12],
    };

    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider)).with_protocol_versions(versions).unwrap();

    let mut cfg = if require_client_auth {
      let mut ca_reader = Cursor::new(PROP_CA_CERT_PEM.as_bytes());
      let mut client_roots = RootCertStore::empty();
      for cert in CertificateDer::pem_reader_iter(&mut ca_reader) {
        client_roots.add(cert.unwrap()).unwrap();
      }
      let client_verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), Arc::clone(&provider)).build().expect("build mTLS client verifier");
      builder.with_client_cert_verifier(client_verifier).with_single_cert(server_certs, server_key).unwrap()
    } else {
      builder.with_no_client_auth().with_single_cert(server_certs, server_key).unwrap()
    };

    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
  }

  fn identify_client_label(peer_certs: Option<&[CertificateDer<'_>]>) -> &'static str {
    let Some(first) = peer_certs.and_then(|c| c.first()) else {
      return "none";
    };
    let a_der = cert_der(TEST_CLIENT_A_CERT_PEM);
    let b_der = cert_der(TEST_CLIENT_B_CERT_PEM);
    if first.as_ref() == a_der.as_slice() {
      "client-a"
    } else if first.as_ref() == b_der.as_slice() {
      "client-b"
    } else {
      "unknown"
    }
  }

  pub(crate) async fn spawn_tls_server(require_client_auth: bool, kex_mode: ServerKexMode) -> (TestServer, Arc<AtomicUsize>) {
    let server_cfg = build_server_config(require_client_auth, kex_mode);
    let conn_counter = Arc::new(AtomicUsize::new(0));
    let conn_counter_srv = Arc::clone(&conn_counter);
    let flaky_hits = Arc::new(AtomicUsize::new(0));

    let server = spawn_tls_raw_server(server_cfg, move |stream| {
      let mut buf = Vec::new();
      let mut tmp = [0u8; 4096];
      let mut conn_id: Option<usize> = None;

      loop {
        let header_end = loop {
          if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
          }
          match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
          }
        };

        let id = *conn_id.get_or_insert_with(|| conn_counter_srv.fetch_add(1, Ordering::SeqCst) + 1);
        let client_label = identify_client_label(stream.conn.peer_certificates());

        let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        buf.drain(..header_end + 4);

        let path = head.lines().next().and_then(|line| line.split_whitespace().nth(1)).unwrap_or("/").to_owned();
        let wants_close = head.lines().any(|line| line.split_once(':').is_some_and(|(k, v)| k.eq_ignore_ascii_case("connection") && v.to_ascii_lowercase().contains("close")));

        let resp = if path == "/redirect" {
          "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n".to_owned()
        } else if path == "/flaky" && flaky_hits.fetch_add(1, Ordering::SeqCst) == 0 {
          "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nretry".to_owned()
        } else {
          let body = format!("conn={id}:client={client_label}:path={path}");
          let conn_hdr = if wants_close { "close" } else { "keep-alive" };
          format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n{body}", body.len())
        };

        if stream.write_all(resp.as_bytes()).is_err() || stream.flush().is_err() {
          return;
        }
        if wants_close {
          return;
        }
      }
    })
    .await;

    (server, conn_counter)
  }
}

mod unit_tls {
  use std::sync::Arc;

  use cordis_http::{
    ClientIdentity, HttpConfig, HttpTlsConfig, build_rustls_client_config, cached_http_rustls_client_config, from_postcard_bytes, pq_crypto_provider, to_postcard_bytes, validate_http_config,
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
      assert!(tls_dbg.contains("[REDACTED]"), "expected [REDACTED] in HttpTlsConfig debug output: {tls_dbg}");
      assert!(!tls_dbg.contains(pem_secret), "PEM key leaked in HttpTlsConfig debug: {tls_dbg}");
      assert!(!tls_dbg.contains(bundle_secret), "PEM bundle leaked in HttpTlsConfig debug: {tls_dbg}");
      assert!(!tls_dbg.contains("222, 173, 190, 239"), "DER key bytes leaked in HttpTlsConfig debug: {tls_dbg}");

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
      let cfg = HttpConfig::default().with_tls(HttpTlsConfig::new().with_client_identity(identity));
      let err = validate_http_config(&cfg).expect_err("empty identity buffer must fail");
      assert_eq!(err.path, "tls.clientIdentity");
    }
  }

  #[test]
  fn digest_memoizes_across_clones_and_merges_and_invalidates_on_mutation() {
    let base = HttpTlsConfig::new().with_session_cache_capacity(111);
    let expected = base.digest();

    let cloned = base.clone();
    assert_eq!(cloned, base);
    assert_eq!(cloned.digest(), expected);

    let merged = HttpConfig::default().with_tls(base.clone()).merge(&HttpConfig::default());
    assert_eq!(merged.tls.as_ref().unwrap().digest(), expected);

    let fresh = HttpTlsConfig::new().with_session_cache_capacity(111);
    assert_eq!(fresh, base);
    assert_eq!(fresh.digest(), expected);

    let mutated_pq = cloned.clone().with_require_pq_kex(true);
    let mutated_roots = cloned.clone().with_webpki_roots(false);
    let mutated_cap = cloned.clone().with_session_cache_capacity(222);
    let mutated_pem = cloned.clone().with_custom_ca_pem(b"dummy-pem".to_vec());
    let mutated_der = cloned.clone().with_custom_ca_der(vec![0x30, 0x82]);
    let mutated_id = cloned.clone().with_client_identity_pem(b"cert".to_vec(), b"key".to_vec());

    assert_eq!(base.digest(), expected);
    assert_eq!(cloned.digest(), expected);
    for mutated in [&mutated_pq, &mutated_roots, &mutated_cap, &mutated_pem, &mutated_der, &mutated_id] {
      assert_ne!(mutated.digest(), expected);
      assert_ne!(mutated, &base);
    }

    let bytes = to_postcard_bytes(&mutated_pq).unwrap();
    let decoded: HttpTlsConfig = from_postcard_bytes(&bytes).unwrap();
    assert_eq!(decoded, mutated_pq);
    assert_eq!(decoded.digest(), mutated_pq.digest());
  }

  #[test]
  fn pq_provider_and_validated_tls_cache_reuse_arcs_and_never_cache_invalid() {
    let _tls_guard = crate::common::tls_cache_read_guard_blocking();
    assert!(Arc::ptr_eq(&pq_crypto_provider(false), &pq_crypto_provider(false)));
    assert!(Arc::ptr_eq(&pq_crypto_provider(true), &pq_crypto_provider(true)));
    assert!(!Arc::ptr_eq(&pq_crypto_provider(false), &pq_crypto_provider(true)));

    let tls_1 = HttpTlsConfig::new().with_session_cache_capacity(313);
    let tls_2 = HttpTlsConfig::new().with_session_cache_capacity(313);
    validate_http_config(&HttpConfig::default().with_tls(tls_1.clone())).unwrap();
    let arc_1 = cached_http_rustls_client_config(&tls_1).unwrap();
    let arc_2 = cached_http_rustls_client_config(&tls_2).unwrap();
    assert!(Arc::ptr_eq(&arc_1, &arc_2));
    assert_eq!(arc_1.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);

    let invalid_pem = HttpConfig::default().with_tls(HttpTlsConfig::new().with_custom_ca_pem("bad"));
    let invalid_der = HttpConfig::default().with_tls(HttpTlsConfig::new().with_custom_ca_der(vec![0xFF, 0x00]));
    for cfg in [&invalid_pem, &invalid_der] {
      let e1 = validate_http_config(cfg).expect_err("first validation must fail");
      let e2 = validate_http_config(cfg).expect_err("second validation must also fail");
      assert_eq!(e1.path, "tls");
      assert_eq!(e2.path, "tls");
      assert_eq!(e1.message, e2.message);
    }
  }
}

mod tls_cache_concurrency {
  use std::sync::{Arc, Barrier};
  use std::thread;

  use cordis_http::{DEFAULT_VALIDATED_TLS_CACHE_CAPACITY, HttpTlsConfig, cached_http_rustls_client_config, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len};

  fn distinct_tls_config(session_cap: usize) -> HttpTlsConfig {
    HttpTlsConfig::new().with_session_cache_capacity(session_cap)
  }

  #[test]
  fn concurrent_cached_tls_config_contention_converges_on_single_arc() {
    let _guard = crate::common::tls_cache_exclusive_guard();

    const THREADS: usize = 16;
    let cold_cfg = distinct_tls_config(100_001);
    let barrier = Arc::new(Barrier::new(THREADS));
    let builds_before = validated_tls_cache_builds();

    let cold_results: Vec<_> = thread::scope(|s| {
      let handles: Vec<_> = (0..THREADS)
        .map(|_| {
          let cfg = cold_cfg.clone();
          let b = Arc::clone(&barrier);
          s.spawn(move || {
            b.wait();
            cached_http_rustls_client_config(&cfg).expect("cold concurrent TLS config build must succeed")
          })
        })
        .collect();
      handles.into_iter().map(|h| h.join().expect("worker thread must not panic")).collect()
    });

    let canonical = &cold_results[0];
    for arc in &cold_results[1..] {
      assert!(Arc::ptr_eq(canonical, arc), "all contending threads must converge on the same cached RustlsClientConfig Arc");
    }
    assert_eq!(canonical.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    assert!(validated_tls_cache_builds() > builds_before);

    let builds_warm_before = validated_tls_cache_builds();
    let hits_warm_before = validated_tls_cache_hits();
    let warm_barrier = Arc::new(Barrier::new(THREADS));

    let warm_results: Vec<_> = thread::scope(|s| {
      let handles: Vec<_> = (0..THREADS)
        .map(|_| {
          let cfg = cold_cfg.clone();
          let b = Arc::clone(&warm_barrier);
          s.spawn(move || {
            b.wait();
            cached_http_rustls_client_config(&cfg).expect("warm concurrent TLS config lookup must succeed")
          })
        })
        .collect();
      handles.into_iter().map(|h| h.join().expect("worker thread must not panic")).collect()
    });

    assert_eq!(validated_tls_cache_builds(), builds_warm_before, "warm lookups must never trigger additional builds");
    assert!(validated_tls_cache_hits() >= hits_warm_before + THREADS as u64);
    for arc in &warm_results {
      assert!(Arc::ptr_eq(canonical, arc));
    }

    const CONFIG_COUNT: usize = 4;
    const PER_CONFIG_THREADS: usize = 4;
    let multi_barrier = Arc::new(Barrier::new(CONFIG_COUNT * PER_CONFIG_THREADS));
    let multi_cfgs: Vec<_> = (0..CONFIG_COUNT).map(|i| distinct_tls_config(100_010 + i)).collect();

    let grouped: Vec<(usize, _)> = thread::scope(|s| {
      let mut handles = Vec::with_capacity(CONFIG_COUNT * PER_CONFIG_THREADS);
      for (idx, cfg) in multi_cfgs.iter().enumerate() {
        for _ in 0..PER_CONFIG_THREADS {
          let c = cfg.clone();
          let b = Arc::clone(&multi_barrier);
          handles.push(s.spawn(move || {
            b.wait();
            (idx, cached_http_rustls_client_config(&c).expect("multi-config concurrent build must succeed"))
          }));
        }
      }
      handles.into_iter().map(|h| h.join().expect("worker thread must not panic")).collect()
    });

    let mut per_cfg_canonical = Vec::with_capacity(CONFIG_COUNT);
    for idx in 0..CONFIG_COUNT {
      let arcs: Vec<_> = grouped.iter().filter(|(i, _)| *i == idx).map(|(_, a)| a).collect();
      assert_eq!(arcs.len(), PER_CONFIG_THREADS);
      for arc in &arcs[1..] {
        assert!(Arc::ptr_eq(arcs[0], arc), "threads for config {idx} must share one Arc");
      }
      per_cfg_canonical.push(Arc::clone(arcs[0]));
    }
    for i in 0..CONFIG_COUNT {
      for j in (i + 1)..CONFIG_COUNT {
        assert!(!Arc::ptr_eq(&per_cfg_canonical[i], &per_cfg_canonical[j]), "distinct TLS configs must map to distinct Arcs");
      }
    }
  }

  #[test]
  fn cached_tls_config_enforces_lru_eviction_beyond_capacity_cap() {
    let _guard = crate::common::tls_cache_exclusive_guard();

    let cap = DEFAULT_VALIDATED_TLS_CACHE_CAPACITY;
    assert_eq!(cap, 64);

    let base_id = 200_000usize;
    let mut initial_arcs = Vec::with_capacity(cap);
    for i in 0..cap {
      let cfg = distinct_tls_config(base_id + i);
      let arc = cached_http_rustls_client_config(&cfg).expect("initial TLS cache fill must succeed");
      initial_arcs.push(arc);
    }
    assert_eq!(validated_tls_cache_len(), cap);

    let builds_before_touch = validated_tls_cache_builds();
    let hits_before_touch = validated_tls_cache_hits();
    let touched_0 = cached_http_rustls_client_config(&distinct_tls_config(base_id)).unwrap();
    assert!(Arc::ptr_eq(&initial_arcs[0], &touched_0), "entry 0 must still be cached before overflow");
    assert_eq!(validated_tls_cache_builds(), builds_before_touch);
    assert_eq!(validated_tls_cache_hits(), hits_before_touch + 1);

    let overflow_cfg = distinct_tls_config(base_id + cap);
    let overflow_arc = cached_http_rustls_client_config(&overflow_cfg).unwrap();
    assert_eq!(overflow_arc.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    assert_eq!(validated_tls_cache_len(), cap, "cache length must stay capped at {cap}");

    let builds_before_recheck_0 = validated_tls_cache_builds();
    let recheck_0 = cached_http_rustls_client_config(&distinct_tls_config(base_id)).unwrap();
    assert!(Arc::ptr_eq(&initial_arcs[0], &recheck_0), "promoted MRU entry 0 must survive eviction");
    assert_eq!(validated_tls_cache_builds(), builds_before_recheck_0);

    let builds_before_recheck_1 = validated_tls_cache_builds();
    let rebuilt_1 = cached_http_rustls_client_config(&distinct_tls_config(base_id + 1)).unwrap();
    assert_eq!(validated_tls_cache_builds(), builds_before_recheck_1 + 1, "evicted LRU entry 1 must trigger a rebuild");
    assert!(!Arc::ptr_eq(&initial_arcs[1], &rebuilt_1), "rebuilt entry 1 must be a new Arc allocation");
    assert_eq!(validated_tls_cache_len(), cap);

    const EXTRA_THREADS: usize = 8;
    const PER_THREAD_INSERTS: usize = 4;
    let barrier = Arc::new(Barrier::new(EXTRA_THREADS));
    thread::scope(|s| {
      let handles: Vec<_> = (0..EXTRA_THREADS)
        .map(|t| {
          let b = Arc::clone(&barrier);
          s.spawn(move || {
            b.wait();
            for k in 0..PER_THREAD_INSERTS {
              let cfg = distinct_tls_config(base_id + cap + 100 + t * PER_THREAD_INSERTS + k);
              let arc = cached_http_rustls_client_config(&cfg).expect("concurrent overflow insert must succeed");
              assert_eq!(arc.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
              assert!(validated_tls_cache_len() <= cap, "cache size must never exceed {cap}");
            }
          })
        })
        .collect();
      for h in handles {
        h.join().expect("overflow worker thread must not panic");
      }
    });
    assert_eq!(validated_tls_cache_len(), cap);
  }
}

mod mtls {
  use std::io::{Cursor, Read, Write};
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  use cordis_core::Context;
  use cordis_fs::Fs;
  use cordis_http::{
    ClientIdentity, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, NtexHttpTransport, NtexTransportConfig, RequestConfig, build_rustls_client_config, from_postcard_bytes, pq_crypto_provider,
    to_postcard_bytes, validate_http_config,
  };
  use rustls::pki_types::pem::PemObject;
  use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
  use rustls::server::WebPkiClientVerifier;
  use rustls::{ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig};

  use crate::common::TestServer;
  use crate::common::tls_pki::{TEST_CA_CERT_PEM, TEST_SERVER_CERT_PEM, TEST_SERVER_KEY_PEM, spawn_tls_raw_server};

  const TEST_CLIENT_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBnzCCAUWgAwIBAgICEAIwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTQ29yZGlz
IFRlc3QgUm9vdCBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTIwMDEwMTAwMDAwMFow
HTEbMBkGA1UEAwwSY29yZGlzLW10bHMtY2xpZW50MFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAEvkKKMwBJIHDqi4sd+CPTI8ulma+FeW8JzHTF9irhjwQfVnVNt+/Q
sq3FnTGpxI6HSu3N8QAmlb3kGdEKXE3D+KNyMHAwCQYDVR0TBAIwADAOBgNVHQ8B
Af8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwIwHQYDVR0OBBYEFLvd5u099Jpe
RZr8nPtleqqhAb3SMB8GA1UdIwQYMBaAFJI+nS8OFEC2ZM7P8OTHQRrSw8OyMAoG
CCqGSM49BAMCA0gAMEUCIQCpjXYc5Rt9K3B7lpYIQHVqMLlVJEZ7yBh5p6/ryKAV
PQIgAnRUDPYiLIvvFKTZZ+ljj9uwjSH7exunGe69KYgKgAw=
-----END CERTIFICATE-----
";

  const TEST_CLIENT_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgC1wXYhbn7id+Xwvo
nGmZiEJoGx6gIwZ8chNFe3+3uDmhRANCAAS+QoozAEkgcOqLix34I9Mjy6WZr4V5
bwnMdMX2KuGPBB9WdU2379CyrcWdManEjodK7c3xACaVveQZ0QpcTcP4
-----END PRIVATE KEY-----
";

  const TEST_CLIENT_SEC1_KEY_PEM: &str = "\
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIAtcF2IW5+4nfl8L6JxpmYhCaBseoCMGfHITRXt/t7g5oAoGCCqGSM49
AwEHoUQDQgAEvkKKMwBJIHDqi4sd+CPTI8ulma+FeW8JzHTF9irhjwQfVnVNt+/Q
sq3FnTGpxI6HSu3N8QAmlb3kGdEKXE3D+A==
-----END EC PRIVATE KEY-----
";

  const TEST_UNTRUSTED_CLIENT_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBpDCCAUqgAwIBAgICIAEwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTQ29yZGlz
IFVudHJ1c3RlZCBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTIwMDEwMTAwMDAwMFow
IjEgMB4GA1UEAwwXY29yZGlzLXVudHJ1c3RlZC1jbGllbnQwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAARmPhegqCUOoswgywfMrk9HkCoM8Am9sxlsHs7YUQ7B/KwU
iydeuoi/buOSEfbpdhmVlKFH40HaIjcS/FAnHR9oo3IwcDAJBgNVHRMEAjAAMA4G
A1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjAdBgNVHQ4EFgQUGGua
Gr1z3kycQ7awpFdxFs7qWFgwHwYDVR0jBBgwFoAUGB6rt1Zc4+6+sqmFXgBgtfLL
W3YwCgYIKoZIzj0EAwIDSAAwRQIgNJknesUsNkUY9DFfgOvUQIvlF3lT9FWbYIrH
QEs4qDkCIQDYlvRzg/Jk/1z3BoL/0ug0R9Hz8BlusM8Bx5zW4xvFJA==
-----END CERTIFICATE-----
";

  const TEST_UNTRUSTED_CLIENT_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgdcC5e1rsj83QSA8q
moNEHtqgT2KACeEmmu5NmSgVbTKhRANCAARmPhegqCUOoswgywfMrk9HkCoM8Am9
sxlsHs7YUQ7B/KwUiydeuoi/buOSEfbpdhmVlKFH40HaIjcS/FAnHR9o
-----END PRIVATE KEY-----
";

  fn build_mtls_server_config(require_pq_kex: bool) -> Arc<ServerConfig> {
    let mut ca_reader = Cursor::new(TEST_CA_CERT_PEM.as_bytes());
    let mut client_roots = RootCertStore::empty();
    for cert in CertificateDer::pem_reader_iter(&mut ca_reader) {
      client_roots.add(cert.unwrap()).unwrap();
    }

    let provider = pq_crypto_provider(require_pq_kex);
    let client_verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), Arc::clone(&provider)).build().expect("build mTLS client verifier");

    let mut cert_reader = Cursor::new(TEST_SERVER_CERT_PEM.as_bytes());
    let server_certs: Vec<_> = CertificateDer::pem_reader_iter(&mut cert_reader).map(|r| r.unwrap()).collect();
    let mut key_reader = Cursor::new(TEST_SERVER_KEY_PEM.as_bytes());
    let server_key = PrivateKeyDer::from_pem_reader(&mut key_reader).unwrap();

    let versions: &[&'static rustls::SupportedProtocolVersion] = if require_pq_kex { &[&rustls::version::TLS13] } else { &[&rustls::version::TLS13, &rustls::version::TLS12] };

    let mut cfg =
      ServerConfig::builder_with_provider(provider).with_protocol_versions(versions).unwrap().with_client_cert_verifier(client_verifier).with_single_cert(server_certs, server_key).unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
  }

  async fn spawn_mtls_server(require_pq_kex: bool) -> (TestServer, Arc<AtomicUsize>) {
    let server_cfg = build_mtls_server_config(require_pq_kex);
    let authed_count = Arc::new(AtomicUsize::new(0));
    let authed_srv = Arc::clone(&authed_count);

    let server = spawn_tls_raw_server(server_cfg, move |stream| {
      let mut buf = Vec::new();
      let mut tmp = [0u8; 4096];
      loop {
        match stream.read(&mut tmp) {
          Ok(0) | Err(_) => return,
          Ok(n) => {
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
              break;
            }
          }
        }
      }
      let peer_certs = stream.conn.peer_certificates().map(|c| c.len()).unwrap_or(0);
      if peer_certs == 0 {
        return;
      }
      authed_srv.fetch_add(1, Ordering::SeqCst);

      let body = format!("mtls-ok:certs={peer_certs}");
      let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
      let _ = stream.write_all(resp.as_bytes());
      let _ = stream.flush();
    })
    .await;

    (server, authed_count)
  }

  fn client_cert_der_bytes() -> Vec<u8> {
    let mut reader = Cursor::new(TEST_CLIENT_CERT_PEM.as_bytes());
    CertificateDer::pem_reader_iter(&mut reader).next().unwrap().unwrap().as_ref().to_vec()
  }

  fn client_pkcs8_key_der_bytes() -> Vec<u8> {
    let mut reader = Cursor::new(TEST_CLIENT_KEY_PEM.as_bytes());
    PrivateKeyDer::from_pem_reader(&mut reader).unwrap().secret_der().to_vec()
  }

  fn client_sec1_key_der_bytes() -> Vec<u8> {
    let mut reader = Cursor::new(TEST_CLIENT_SEC1_KEY_PEM.as_bytes());
    PrivateKeyDer::from_pem_reader(&mut reader).unwrap().secret_der().to_vec()
  }

  fn make_http_with_tls(ctx: &Context, tls: HttpTlsConfig) -> Http {
    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().tls(tls)).expect("build transport"));
    Http::register_with(ctx, HttpConfig::default(), Arc::new(Fs::new()), transport).unwrap()
  }

  #[tokio::test]
  async fn mtls_https_succeeds_with_pem_bundle_and_der_identities() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let (srv, authed_count) = spawn_mtls_server(false).await;
    let port = srv.port();

    let mut combined_pem = Vec::new();
    combined_pem.extend_from_slice(TEST_CLIENT_CERT_PEM.as_bytes());
    combined_pem.extend_from_slice(TEST_CLIENT_KEY_PEM.as_bytes());

    let cases: Vec<(&str, HttpTlsConfig)> = vec![
      (
        "separate-pem",
        HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes()).with_client_identity_pem(TEST_CLIENT_CERT_PEM.as_bytes(), TEST_CLIENT_KEY_PEM.as_bytes()),
      ),
      ("pem-bundle", HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes()).with_client_identity_pem_bundle(combined_pem)),
      (
        "der-pkcs8",
        HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes()).with_client_identity_der(vec![client_cert_der_bytes()], client_pkcs8_key_der_bytes()),
      ),
      ("der-sec1", HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes()).with_client_identity_der(vec![client_cert_der_bytes()], client_sec1_key_der_bytes())),
    ];

    for (label, tls_cfg) in cases {
      let ctx = Context::new();
      let http = make_http_with_tls(&ctx, tls_cfg);

      let resp = http.request(&format!("https://localhost:{port}/mtls/{label}"), RequestConfig::new()).await.unwrap_or_else(|e| panic!("HTTPS mTLS failed for {label}: {e}"));
      assert_eq!(resp.status, 200);
      assert_eq!(resp.text().await.unwrap(), "mtls-ok:certs=1");

      ctx.fiber().dispose().await.unwrap();
    }

    assert_eq!(authed_count.load(Ordering::SeqCst), 4);
  }

  #[tokio::test]
  async fn mtls_server_rejects_missing_and_untrusted_client_identities() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let (srv, authed_count) = spawn_mtls_server(false).await;
    let port = srv.port();

    {
      let ctx = Context::new();
      let tls_no_id = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes());
      let http = make_http_with_tls(&ctx, tls_no_id);

      let err = http.request(&format!("https://localhost:{port}/no-id"), RequestConfig::new().timeout(3_000)).await.expect_err("HTTPS without client cert must be rejected by mTLS server");
      assert_ne!(err.code(), Some(HttpErrorCode::ConfigError));

      ctx.fiber().dispose().await.unwrap();
    }

    {
      let ctx = Context::new();
      let tls_untrusted = HttpTlsConfig::new()
        .with_webpki_roots(false)
        .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
        .with_client_identity_pem(TEST_UNTRUSTED_CLIENT_CERT_PEM.as_bytes(), TEST_UNTRUSTED_CLIENT_KEY_PEM.as_bytes());
      let http = make_http_with_tls(&ctx, tls_untrusted);

      let err = http.request(&format!("https://localhost:{port}/untrusted"), RequestConfig::new().timeout(3_000)).await.expect_err("HTTPS with untrusted client cert must be rejected");
      assert_ne!(err.code(), Some(HttpErrorCode::ConfigError));

      ctx.fiber().dispose().await.unwrap();
    }

    assert_eq!(authed_count.load(Ordering::SeqCst), 0);
  }

  #[tokio::test]
  async fn mtls_preserves_strict_pq_x25519mlkem768_key_exchange() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let (srv, authed_count) = spawn_mtls_server(true).await;
    let port = srv.port();

    let strict_mtls = HttpTlsConfig::new()
      .with_webpki_roots(false)
      .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
      .with_require_pq_kex(true)
      .with_client_identity_pem(TEST_CLIENT_CERT_PEM.as_bytes(), TEST_CLIENT_KEY_PEM.as_bytes());

    let rustls_cfg = build_rustls_client_config(&strict_mtls, vec![b"http/1.1".to_vec()]).expect("client tls");
    let (proto, kex_name) = tokio::task::spawn_blocking(move || {
      let server_name = ServerName::try_from("localhost").unwrap();
      let mut conn = ClientConnection::new(rustls_cfg, server_name).unwrap();
      let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
      tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
      tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
      conn.complete_io(&mut tcp).expect("PQ mTLS handshake");
      let proto = conn.protocol_version();
      let kex_name = conn.negotiated_key_exchange_group().expect("negotiated key exchange group").name();
      (proto, kex_name)
    })
    .await
    .unwrap();
    assert_eq!(proto, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(kex_name, NamedGroup::X25519MLKEM768);

    let ctx = Context::new();
    let http = make_http_with_tls(&ctx, strict_mtls);

    let resp = http.request(&format!("https://localhost:{port}/pq-mtls"), RequestConfig::new()).await.expect("strict PQ mTLS HTTPS GET");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "mtls-ok:certs=1");

    ctx.fiber().dispose().await.unwrap();
    assert!(authed_count.load(Ordering::SeqCst) >= 1);
  }

  #[test]
  fn mtls_validation_and_builder_reject_invalid_and_mismatched_credentials() {
    let _tls_guard = crate::common::tls_cache_read_guard_blocking();
    let invalid_cases: Vec<(&str, ClientIdentity)> = vec![
      ("empty-pem-cert", ClientIdentity::from_pem(Vec::<u8>::new(), TEST_CLIENT_KEY_PEM.as_bytes())),
      ("empty-pem-key", ClientIdentity::from_pem(TEST_CLIENT_CERT_PEM.as_bytes(), Vec::<u8>::new())),
      ("invalid-pem-cert", ClientIdentity::from_pem(b"not-a-cert".to_vec(), TEST_CLIENT_KEY_PEM.as_bytes())),
      ("invalid-pem-key", ClientIdentity::from_pem(TEST_CLIENT_CERT_PEM.as_bytes(), b"not-a-key".to_vec())),
      ("empty-pem-bundle", ClientIdentity::from_pem_bundle(vec![])),
      ("pem-bundle-missing-key", ClientIdentity::from_pem_bundle(TEST_CLIENT_CERT_PEM.as_bytes())),
      ("pem-bundle-missing-cert", ClientIdentity::from_pem_bundle(TEST_CLIENT_KEY_PEM.as_bytes())),
      ("empty-der-chain", ClientIdentity::from_der(vec![], client_pkcs8_key_der_bytes())),
      ("empty-der-cert-entry", ClientIdentity::from_der(vec![vec![]], client_pkcs8_key_der_bytes())),
      ("empty-der-key", ClientIdentity::from_der(vec![client_cert_der_bytes()], vec![])),
      ("invalid-der-cert", ClientIdentity::from_der(vec![vec![0xFF, 0x00]], client_pkcs8_key_der_bytes())),
      ("invalid-der-key", ClientIdentity::from_der(vec![client_cert_der_bytes()], vec![0xFF, 0x00, 0x01])),
      ("mismatched-cert-and-key", ClientIdentity::from_pem(TEST_CLIENT_CERT_PEM.as_bytes(), TEST_UNTRUSTED_CLIENT_KEY_PEM.as_bytes())),
    ];

    for (label, identity) in invalid_cases {
      let tls_cfg = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes()).with_client_identity(identity);

      let http_cfg = HttpConfig::default().with_tls(tls_cfg.clone());
      assert!(validate_http_config(&http_cfg).is_err(), "validate_http_config must reject {label}");

      let err = build_rustls_client_config(&tls_cfg, vec![b"http/1.1".to_vec()]).expect_err(&format!("build_rustls_client_config must reject {label}"));
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for {label}, got: {err}");

      let transport_err = NtexHttpTransport::with_config(NtexTransportConfig::new().tls(tls_cfg.clone())).err().unwrap_or_else(|| panic!("with_config must reject {label}"));
      assert_eq!(transport_err.code(), Some(HttpErrorCode::ConfigError));

      let ctx = Context::new();
      let reg_err = Http::register(&ctx, http_cfg).err().unwrap_or_else(|| panic!("Http::register must reject {label}"));
      assert!(!reg_err.to_string().is_empty(), "Http::register must return descriptive error for {label}");
    }
  }

  #[test]
  fn mtls_debug_redacts_real_private_keys_and_postcard_roundtrips() {
    let key_marker = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgC1wXYhbn7id+Xwvo";
    let mut bundle = Vec::new();
    bundle.extend_from_slice(TEST_CLIENT_CERT_PEM.as_bytes());
    bundle.extend_from_slice(TEST_CLIENT_KEY_PEM.as_bytes());

    let der_key = client_pkcs8_key_der_bytes();

    let configs = [
      HttpTlsConfig::new().with_client_identity_pem(TEST_CLIENT_CERT_PEM.as_bytes(), TEST_CLIENT_KEY_PEM.as_bytes()),
      HttpTlsConfig::new().with_client_identity_pem_bundle(bundle),
      HttpTlsConfig::new().with_client_identity_der(vec![client_cert_der_bytes()], der_key),
    ];

    for cfg in &configs {
      let dbg = format!("{cfg:?}");
      assert!(dbg.contains("[REDACTED]"), "missing [REDACTED]: {dbg}");
      assert!(!dbg.contains(key_marker), "private key material leaked in Debug output: {dbg}");
      assert!(!dbg.contains("BEGIN PRIVATE KEY"), "PEM private key header leaked in Debug output: {dbg}");

      let encoded = to_postcard_bytes(cfg).unwrap();
      let decoded: HttpTlsConfig = from_postcard_bytes(&encoded).unwrap();
      assert_eq!(&decoded, cfg);
    }
  }
}

mod tls_propagation {
  use std::sync::Arc;
  use std::sync::atomic::Ordering;

  use cordis_core::Context;
  use cordis_fs::Fs;
  use cordis_http::{
    ClientIdentity, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, NtexHttpTransport, NtexTransportConfig, RedirectMode, RequestConfig, RetryConfig, cached_http_rustls_client_config,
    validate_http_config, validated_tls_cache_builds,
  };

  use super::propagation_server::{PROP_CA_CERT_PEM, ServerKexMode, TEST_CLIENT_A_CERT_PEM, TEST_CLIENT_B_KEY_PEM, cert_der, mtls_config_a, mtls_config_b, spawn_tls_server};

  fn req_with_config(cfg: HttpConfig) -> RequestConfig {
    RequestConfig { config: cfg, ..RequestConfig::new() }
  }

  #[tokio::test]
  async fn extended_client_custom_ca_and_mtls_succeeds_while_root_fails() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let (srv, _conns) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
    let port = srv.port();

    let ctx = Context::new();
    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(2)).unwrap());
    let initial_threads = transport.thread_count();
    let root = Http::register_with(&ctx, HttpConfig::default(), Arc::new(Fs::new()), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>).unwrap();

    let root_err = root.request(&format!("https://localhost:{port}/root"), RequestConfig::new().timeout(3_000)).await.expect_err("root client must fail verification against custom CA mTLS server");
    assert_ne!(root_err.code(), Some(HttpErrorCode::ConfigError));

    let extended = root.extend(HttpConfig::default().with_tls(mtls_config_a()));

    let resp = extended.request(&format!("https://localhost:{port}/extended"), RequestConfig::new()).await.expect("extended client HTTPS mTLS must succeed");
    assert_eq!(resp.status, 200);
    let body = resp.text().await.unwrap();
    assert!(body.contains("client=client-a:path=/extended"), "unexpected body: {body}");

    assert_eq!(transport.thread_count(), initial_threads, "custom TLS overrides must not spawn additional ntex worker threads");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn context_intercept_and_per_request_override_enforce_pq_and_ca_for_http() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let (pq_srv, _) = spawn_tls_server(false, ServerKexMode::PqOnly).await;
    let (classical_srv, _) = spawn_tls_server(false, ServerKexMode::ClassicalOnly).await;

    let root_tls = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(PROP_CA_CERT_PEM.as_bytes()).with_require_pq_kex(false);
    let strict_pq_tls = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(PROP_CA_CERT_PEM.as_bytes()).with_require_pq_kex(true);

    let ctx = Context::new();
    let root = Http::register(&ctx, HttpConfig::default().with_tls(root_tls)).unwrap();

    let baseline = root.request(&format!("https://localhost:{}/baseline", classical_srv.port()), RequestConfig::new()).await.expect("root client must connect to classical-only server");
    assert_eq!(baseline.status, 200);

    let child_ctx = ctx.extend().intercept::<Http>(HttpConfig::default().with_tls(strict_pq_tls.clone()));
    let intercepted_http = root.for_context(&child_ctx);

    let pq_resp =
      intercepted_http.request(&format!("https://localhost:{}/intercept-pq", pq_srv.port()), RequestConfig::new()).await.expect("intercepted strict PQ HTTP must succeed against PQ server");
    assert_eq!(pq_resp.status, 200);

    let classical_err = intercepted_http
      .request(&format!("https://localhost:{}/intercept-classical", classical_srv.port()), RequestConfig::new().timeout(3_000))
      .await
      .expect_err("intercepted strict PQ HTTP must reject classical-only server");
    assert_ne!(classical_err.code(), Some(HttpErrorCode::ConfigError));

    let req_pq_resp = root
      .request(&format!("https://localhost:{}/per-req-pq", pq_srv.port()), req_with_config(HttpConfig::default().with_tls(strict_pq_tls.clone())))
      .await
      .expect("per-request strict PQ HTTP must succeed against PQ server");
    assert_eq!(req_pq_resp.status, 200);

    assert!(
      root.request(&format!("https://localhost:{}/per-req-classical", classical_srv.port()), req_with_config(HttpConfig::default().with_tls(strict_pq_tls)).timeout(3_000)).await.is_err(),
      "per-request strict PQ HTTP must reject classical-only server"
    );

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn distinct_mtls_identities_never_share_pooled_keep_alive_connections() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let (srv, conn_counter) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
    let addr = srv.addr();
    let url = format!("https://localhost:{}/pool", srv.port());

    let ctx = Context::new();
    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
    let root = Http::register_with(&ctx, HttpConfig::default(), Arc::new(Fs::new()), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>).unwrap();

    let client_a = root.extend(HttpConfig::default().with_tls(mtls_config_a()));
    let client_b = root.extend(HttpConfig::default().with_tls(mtls_config_b()));

    let a1 = client_a.request(&url, RequestConfig::new()).await.unwrap().text().await.unwrap();
    let b1 = client_b.request(&url, RequestConfig::new()).await.unwrap().text().await.unwrap();
    let a2 = client_a.request(&url, RequestConfig::new()).await.unwrap().text().await.unwrap();
    let b2 = client_b.request(&url, RequestConfig::new()).await.unwrap().text().await.unwrap();

    assert!(a1.contains("client=client-a"), "a1={a1}");
    assert!(b1.contains("client=client-b"), "b1={b1}");
    assert_eq!(a1, a2, "client-a should reuse its own keep-alive socket");
    assert_eq!(b1, b2, "client-b should reuse its own keep-alive socket");
    assert_ne!(a1.split(':').next(), b1.split(':').next(), "client-a and client-b must never share a keep-alive connection: a1={a1}, b1={b1}");
    assert_eq!(conn_counter.load(Ordering::SeqCst), 2);

    let timeout_cfg = HttpConfig { connect_timeout: Some(3_000), ..HttpConfig::default() };
    let a_to = client_a.request(&url, req_with_config(timeout_cfg.clone())).await.unwrap().text().await.unwrap();
    let b_to = client_b.request(&url, req_with_config(timeout_cfg)).await.unwrap().text().await.unwrap();
    assert!(a_to.contains("client=client-a"), "a_to={a_to}");
    assert!(b_to.contains("client=client-b"), "b_to={b_to}");
    assert_ne!(a_to.split(':').next(), b_to.split(':').next());

    let a_pin = client_a.request(&url, RequestConfig::new().pinned_addrs(vec![addr])).await.unwrap().text().await.unwrap();
    let b_pin = client_b.request(&url, RequestConfig::new().pinned_addrs(vec![addr])).await.unwrap().text().await.unwrap();
    assert!(a_pin.contains("client=client-a"), "a_pin={a_pin}");
    assert!(b_pin.contains("client=client-b"), "b_pin={b_pin}");
    assert_ne!(a_pin.split(':').next(), b_pin.split(':').next());

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn invalid_tls_override_fails_closed_for_http() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let ctx = Context::new();
    let root = Http::register(&ctx, HttpConfig::default()).unwrap();

    let invalid_configs: Vec<(&str, HttpTlsConfig)> = vec![
      ("invalid-pem-ca", HttpTlsConfig::new().with_custom_ca_pem(b"not-a-pem-cert".to_vec())),
      ("invalid-pem-client-key", HttpTlsConfig::new().with_client_identity_pem(TEST_CLIENT_A_CERT_PEM.as_bytes(), b"not-a-private-key".to_vec())),
      ("invalid-der-client-key", HttpTlsConfig::new().with_client_identity(ClientIdentity::from_der(vec![cert_der(TEST_CLIENT_A_CERT_PEM)], vec![0xFF, 0x00, 0x01]))),
      ("mismatched-cert-and-key", HttpTlsConfig::new().with_client_identity_pem(TEST_CLIENT_A_CERT_PEM.as_bytes(), TEST_CLIENT_B_KEY_PEM.as_bytes())),
    ];

    for (label, bad_tls) in invalid_configs {
      let extended = root.extend(HttpConfig::default().with_tls(bad_tls));

      let http_err = extended.request("https://127.0.0.1:1/never-dialed", RequestConfig::new()).await.expect_err(&format!("HTTP must fail closed for {label}"));
      assert_eq!(http_err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for HTTP {label}, got: {http_err}");
    }

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn tls_config_cache_hits_on_repeated_overrides_and_bypasses_root_digest() {
    let _tls_guard = crate::common::tls_cache_write_guard().await;
    let (srv, _) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
    let port = srv.port();

    let ctx = Context::new();
    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(2)).unwrap());
    let root = Http::register_with(&ctx, HttpConfig::default(), Arc::new(Fs::new()), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>).unwrap();

    let builds_0 = transport.tls_cache_builds();
    let _ = root.request(&format!("https://localhost:{port}/root-match"), req_with_config(HttpConfig::default().with_tls(HttpTlsConfig::default())).timeout(2_000)).await;
    assert_eq!(transport.tls_cache_builds(), builds_0);

    let unique_a = mtls_config_a().with_session_cache_capacity(911);
    let builds_before_a = transport.tls_cache_builds();
    let hits_before_a = transport.tls_cache_hits();
    let client_a = root.extend(HttpConfig::default().with_tls(unique_a.clone()));
    for i in 0..4 {
      let resp = client_a.request(&format!("https://localhost:{port}/cached-a-{i}"), RequestConfig::new()).await.expect("cached mTLS A request must succeed");
      assert_eq!(resp.status, 200);
    }
    for i in 0..3 {
      let resp =
        root.request(&format!("https://localhost:{port}/override-a-{i}"), req_with_config(HttpConfig::default().with_tls(unique_a.clone()))).await.expect("override mTLS A request must succeed");
      assert_eq!(resp.status, 200);
    }
    assert!(transport.tls_cache_len() >= 1);
    assert!(transport.tls_cache_builds() > builds_before_a);
    assert!(transport.tls_cache_hits() >= hits_before_a + 3);

    let unique_b = mtls_config_b().with_session_cache_capacity(912);
    let builds_before_b = transport.tls_cache_builds();
    let hits_before_b = transport.tls_cache_hits();
    let client_b = root.extend(HttpConfig::default().with_tls(unique_b.clone()));
    for i in 0..2 {
      let resp = client_b.request(&format!("https://localhost:{port}/cached-b-{i}"), RequestConfig::new()).await.expect("cached mTLS B request must succeed");
      assert_eq!(resp.status, 200);
    }
    let resp = root.request(&format!("https://localhost:{port}/override-b"), req_with_config(HttpConfig::default().with_tls(unique_b))).await.expect("override mTLS B request must succeed");
    assert_eq!(resp.status, 200);
    assert!(transport.tls_cache_len() >= 2);
    assert!(transport.tls_cache_builds() > builds_before_b);
    assert!(transport.tls_cache_hits() > hits_before_b);

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn redirects_and_retries_preserve_resolved_tls_override() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let (srv, _) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
    let port = srv.port();

    let ctx = Context::new();
    let root = Http::register(&ctx, HttpConfig::default()).unwrap();
    let extended = root.extend(HttpConfig {
      tls: Some(mtls_config_a()),
      redirect: Some(RedirectMode::Follow),
      retry: Some(RetryConfig { max_retries: Some(2), delay: Some(10), ..RetryConfig::default() }),
      ..HttpConfig::default()
    });

    let redirect_resp = extended.request(&format!("https://localhost:{port}/redirect"), RequestConfig::new()).await.expect("redirect with mTLS override must succeed");
    assert_eq!(redirect_resp.status, 200);
    let redirect_body = redirect_resp.text().await.unwrap();
    assert!(redirect_body.contains("client=client-a:path=/final"), "unexpected redirect body: {redirect_body}");

    let retry_resp = extended.request(&format!("https://localhost:{port}/flaky"), RequestConfig::new()).await.expect("retry with mTLS override must succeed");
    assert_eq!(retry_resp.status, 200);
    let retry_body = retry_resp.text().await.unwrap();
    assert!(retry_body.contains("client=client-a:path=/flaky"), "unexpected retry body: {retry_body}");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn shared_validated_tls_cache_builds_once_across_validation_and_requests() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let (srv, _) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
    let url = format!("https://localhost:{}/shared-cache", srv.port());

    let make_unique_mtls = || mtls_config_a().with_session_cache_capacity(777);
    let tls_initial = make_unique_mtls();

    let builds_before = validated_tls_cache_builds();

    validate_http_config(&HttpConfig::default().with_tls(tls_initial.clone())).unwrap();
    let cached_after_validate = cached_http_rustls_client_config(&tls_initial).unwrap();

    let ctx = Context::new();
    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
    let root = Http::register_with(&ctx, HttpConfig::default(), Arc::new(Fs::new()), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>).unwrap();

    let hits_before_reqs = transport.tls_cache_hits();
    let client = root.extend(HttpConfig::default().with_tls(tls_initial.clone()));
    for _ in 0..3 {
      let resp = client.request(&url, RequestConfig::new()).await.unwrap();
      assert_eq!(resp.status, 200);
    }

    let fresh_tls = make_unique_mtls();
    assert_eq!(fresh_tls.digest(), tls_initial.digest());
    let cached_from_fresh = cached_http_rustls_client_config(&fresh_tls).unwrap();
    assert!(Arc::ptr_eq(&cached_after_validate, &cached_from_fresh));

    let fresh_resp = root.request(&url, req_with_config(HttpConfig::default().with_tls(fresh_tls))).await.unwrap();
    assert_eq!(fresh_resp.status, 200);

    assert!(validated_tls_cache_builds() > builds_before);
    assert!(transport.tls_cache_len() >= 1);
    assert!(transport.tls_cache_hits() >= hits_before_reqs + 3);

    ctx.fiber().dispose().await.unwrap();
  }
}

mod h2_client {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::thread::JoinHandle;
  use std::time::Duration;

  use cordis_core::Context;
  use cordis_fs::Fs;
  use cordis_http::{AbortController, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, NtexHttpTransport, NtexTransportConfig, build_rustls_client_config, pq_crypto_provider};
  use ntex::SharedCfg;
  use ntex::http::{HttpServiceConfig, StatusCode, Version};
  use ntex::tls::Rustls;
  use ntex::tls::server::TlsServerConfig;
  use ntex::tls::x509::Identity;
  use ntex::util::Bytes as NtexBytes;
  use ntex::web::{self, App, HttpRequest, HttpResponse as NtexHttpResponse};
  use rustls::ClientConnection;
  use rustls::pki_types::ServerName;
  use tokio::sync::{Barrier, Notify};

  use crate::common::bind_std_loopback;
  use crate::common::tls_pki::{TEST_CA_CERT_PEM, TEST_SERVER_CERT_PEM, TEST_SERVER_KEY_PEM};

  fn version_label(v: Version) -> &'static str {
    match v {
      Version::HTTP_2 => "HTTP/2.0",
      Version::HTTP_11 => "HTTP/1.1",
      Version::HTTP_10 => "HTTP/1.0",
      Version::HTTP_09 => "HTTP/0.9",
      Version::HTTP_3 => "HTTP/3.0",
      _ => "UNKNOWN",
    }
  }

  struct ServerState {
    barrier: Arc<Barrier>,
    in_flight: AtomicUsize,
    peak_in_flight: AtomicUsize,
    slow_started: Arc<Notify>,
    slow_release: Arc<Notify>,
  }

  struct TestTlsServer {
    port: u16,
    state: Arc<ServerState>,
    server: ntex::server::Server,
    system: ntex::rt::System,
    thread: Option<JoinHandle<()>>,
  }

  impl TestTlsServer {
    fn spawn(alpn: Vec<Vec<u8>>, barrier_size: usize) -> Self {
      let listener = bind_std_loopback();
      let port = listener.local_addr().unwrap().port();
      let state = Arc::new(ServerState {
        barrier: Arc::new(Barrier::new(barrier_size)),
        in_flight: AtomicUsize::new(0),
        peak_in_flight: AtomicUsize::new(0),
        slow_started: Arc::new(Notify::new()),
        slow_release: Arc::new(Notify::new()),
      });

      let provider = pq_crypto_provider(false);
      let identity = Identity::from_pem_with_provider(TEST_SERVER_CERT_PEM.as_bytes(), TEST_SERVER_KEY_PEM.as_bytes(), Arc::clone(&provider)).expect("build server TLS identity");
      let tls_cfg = TlsServerConfig::new(identity).rustls_provider(provider).alpn(alpn);

      let (tx, rx) = std::sync::mpsc::channel();
      let st_srv = Arc::clone(&state);

      let thread = std::thread::Builder::new()
        .name("cordis-h2-test-server".into())
        .spawn(move || {
          ntex::rt::System::new("cordis-h2-test-server", ntex::rt::DefaultRuntime).block_on(async move {
            let scfg = SharedCfg::new("cordis-h2-test-server").add(HttpServiceConfig::new());
            let builder = web::HttpServer::new(async move |_| {
              let st = Arc::clone(&st_srv);
              App::new().default_service(web::to(move |req: HttpRequest, body: NtexBytes| handle_request(Arc::clone(&st), req, body)))
            })
            .workers(1)
            .disable_signals();

            let srv = builder.listen_tls(listener, &tls_cfg, Rustls, scfg).expect("listen_tls").run();
            let _ = tx.send((srv.clone(), ntex::rt::System::current()));
            let _ = srv.await;
          });
        })
        .expect("spawn test TLS server thread");

      let (server, system) = rx.recv().expect("receive server handle");
      Self { port, state, server, system, thread: Some(thread) }
    }

    async fn shutdown(mut self) {
      self.state.slow_release.notify_waiters();
      let _ = self.server.stop(false).await;
      self.system.stop();
      if let Some(t) = self.thread.take() {
        let _ = tokio::task::spawn_blocking(move || {
          let _ = t.join();
        })
        .await;
      }
    }
  }

  impl Drop for TestTlsServer {
    fn drop(&mut self) {
      self.state.slow_release.notify_waiters();
      drop(self.server.stop(false));
      self.system.stop();
      if let Some(t) = self.thread.take() {
        let _ = t.join();
      }
    }
  }

  async fn handle_request(state: Arc<ServerState>, req: HttpRequest, body: NtexBytes) -> NtexHttpResponse {
    let proto = version_label(req.version());
    match req.path() {
      "/version" => NtexHttpResponse::Ok().header("x-proto", proto).body(proto),
      "/echo" => {
        let client_hdr = req.headers().get("x-client-header").and_then(|v| v.to_str().ok()).unwrap_or("");
        let body_str = String::from_utf8_lossy(&body);
        NtexHttpResponse::Ok().header("x-proto", proto).body(format!("proto={proto};hdr={client_hdr};body={body_str}"))
      }
      "/barrier" => {
        let cur = state.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        state.peak_in_flight.fetch_max(cur, Ordering::SeqCst);
        state.barrier.wait().await;
        let peak = state.peak_in_flight.load(Ordering::SeqCst);
        state.in_flight.fetch_sub(1, Ordering::SeqCst);
        let query = req.query_string();
        NtexHttpResponse::Ok().header("x-proto", proto).body(format!("proto={proto};query={query};peak={peak}"))
      }
      "/slow" => {
        state.slow_started.notify_one();
        let _ = tokio::time::timeout(Duration::from_secs(10), state.slow_release.notified()).await;
        NtexHttpResponse::Ok().header("x-proto", proto).body("slow-done")
      }
      "/status/404" => NtexHttpResponse::builder(StatusCode::NOT_FOUND).header("x-proto", proto).body("missing"),
      "/status/500" => NtexHttpResponse::builder(StatusCode::INTERNAL_SERVER_ERROR).header("x-proto", proto).body("boom"),
      _ => NtexHttpResponse::NotFound().header("x-proto", proto).body("unknown"),
    }
  }

  fn test_client_tls() -> HttpTlsConfig {
    HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
  }

  fn make_http(ctx: &Context, workers: usize, tls: HttpTlsConfig) -> Http {
    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(workers).pool_limit(16).tls(tls)).expect("build NtexHttpTransport"));
    Http::register_with(ctx, HttpConfig::default(), Arc::new(Fs::new()), transport).expect("register Http")
  }

  #[tokio::test]
  async fn h2_alpn_negotiation_and_request_response_roundtrip() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let srv = TestTlsServer::spawn(vec![b"h2".to_vec(), b"http/1.1".to_vec()], 1);
    let tls = test_client_tls();

    let rustls_cfg = build_rustls_client_config(&tls, vec![b"h2".to_vec(), b"http/1.1".to_vec()]).unwrap();
    let port = srv.port;
    let negotiated_alpn = tokio::task::spawn_blocking(move || {
      let server_name = ServerName::try_from("localhost").unwrap();
      let mut conn = ClientConnection::new(rustls_cfg, server_name).unwrap();
      let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
      tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
      tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
      conn.complete_io(&mut tcp).expect("TLS/H2 ALPN handshake");
      conn.alpn_protocol().map(|p| p.to_vec())
    })
    .await
    .unwrap();
    assert_eq!(negotiated_alpn.as_deref(), Some(b"h2".as_slice()));

    let ctx = Context::new();
    let http = make_http(&ctx, 1, tls);

    let get_resp = http.get(format!("https://127.0.0.1:{}/version", srv.port)).send().await.expect("H2 GET /version");
    assert_eq!(get_resp.status, 200);
    assert_eq!(get_resp.headers.get("x-proto"), Some("HTTP/2.0"));
    assert_eq!(get_resp.text().await.unwrap(), "HTTP/2.0");

    let post_resp = http.post(format!("https://127.0.0.1:{}/echo", srv.port)).header("x-client-header", "cordis-h2").body("hello-http2-payload").send().await.expect("H2 POST /echo");
    assert_eq!(post_resp.status, 200);
    assert_eq!(post_resp.headers.get("x-proto"), Some("HTTP/2.0"));
    assert_eq!(post_resp.text().await.unwrap(), "proto=HTTP/2.0;hdr=cordis-h2;body=hello-http2-payload");

    ctx.fiber().dispose().await.unwrap();
    srv.shutdown().await;
  }

  #[tokio::test]
  async fn h2_multiplexed_concurrent_requests_over_single_worker() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    const CONCURRENCY: usize = 4;
    let srv = TestTlsServer::spawn(vec![b"h2".to_vec()], CONCURRENCY);
    let ctx = Context::new();
    let http = make_http(&ctx, 1, test_client_tls());

    let futs = (0..CONCURRENCY).map(|i| {
      let http = http.clone();
      let url = format!("https://127.0.0.1:{}/barrier?id={i}", srv.port);
      async move {
        let resp = http.get(url).timeout(5_000).send().await.unwrap_or_else(|e| panic!("H2 multiplexed request {i} failed: {e}"));
        assert_eq!(resp.status, 200);
        assert_eq!(resp.headers.get("x-proto"), Some("HTTP/2.0"));
        let text = resp.text().await.unwrap();
        (i, text)
      }
    });

    let results = futures_util::future::join_all(futs).await;
    for (i, text) in results {
      assert!(text.starts_with(&format!("proto=HTTP/2.0;query=id={i};")), "unexpected H2 barrier response for {i}: {text}");
    }
    assert!(srv.state.peak_in_flight.load(Ordering::SeqCst) >= CONCURRENCY, "expected at least {CONCURRENCY} concurrent in-flight H2 streams");

    ctx.fiber().dispose().await.unwrap();
    srv.shutdown().await;
  }

  #[tokio::test]
  async fn h2_error_handling_cancellation_and_timeout() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let srv = TestTlsServer::spawn(vec![b"h2".to_vec()], 1);
    let ctx = Context::new();
    let http = make_http(&ctx, 1, test_client_tls());

    let err404 = http.get(format!("https://127.0.0.1:{}/status/404", srv.port)).send().await.expect("H2 404 response").error_for_status().expect_err("404 must produce StatusError");
    assert_eq!(err404.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(err404.status(), Some(404));

    let err500 = http.get(format!("https://127.0.0.1:{}/status/500", srv.port)).send().await.expect("H2 500 response").error_for_status().expect_err("500 must produce StatusError");
    assert_eq!(err500.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(err500.status(), Some(500));

    let ctrl = AbortController::new();
    let sig = ctrl.signal();
    let started = Arc::clone(&srv.state.slow_started);
    let abort_task = tokio::spawn(async move {
      started.notified().await;
      ctrl.abort_with_reason("cancel-h2-stream");
    });

    let cancel_err = http.get(format!("https://127.0.0.1:{}/slow", srv.port)).signal(sig).send().await.expect_err("aborted H2 request must return Aborted");
    abort_task.await.unwrap();
    assert_eq!(cancel_err.code(), Some(HttpErrorCode::Aborted));
    assert!(cancel_err.message().contains("cancel-h2-stream"));

    let after_cancel = http.get(format!("https://127.0.0.1:{}/version", srv.port)).send().await.expect("H2 client must recover after cancelled stream");
    assert_eq!(after_cancel.status, 200);
    assert_eq!(after_cancel.headers.get("x-proto"), Some("HTTP/2.0"));
    assert_eq!(after_cancel.text().await.unwrap(), "HTTP/2.0");

    let timeout_err = http.get(format!("https://127.0.0.1:{}/slow", srv.port)).timeout(150).send().await.expect_err("slow H2 request must time out");
    assert_eq!(timeout_err.code(), Some(HttpErrorCode::Timeout));

    ctx.fiber().dispose().await.unwrap();
    srv.shutdown().await;
  }

  #[tokio::test]
  async fn h2_client_falls_back_to_http11_when_server_only_offers_http11() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let srv = TestTlsServer::spawn(vec![b"http/1.1".to_vec()], 1);
    let ctx = Context::new();
    let http = make_http(&ctx, 1, test_client_tls());

    let get_resp = http.get(format!("https://127.0.0.1:{}/version", srv.port)).send().await.expect("HTTP/1.1 fallback GET");
    assert_eq!(get_resp.status, 200);
    assert_eq!(get_resp.headers.get("x-proto"), Some("HTTP/1.1"));
    assert_eq!(get_resp.text().await.unwrap(), "HTTP/1.1");

    let post_resp = http.post(format!("https://127.0.0.1:{}/echo", srv.port)).header("x-client-header", "fallback-h1").body("fallback-body").send().await.expect("HTTP/1.1 fallback POST");
    assert_eq!(post_resp.status, 200);
    assert_eq!(post_resp.headers.get("x-proto"), Some("HTTP/1.1"));
    assert_eq!(post_resp.text().await.unwrap(), "proto=HTTP/1.1;hdr=fallback-h1;body=fallback-body");

    ctx.fiber().dispose().await.unwrap();
    srv.shutdown().await;
  }
}
