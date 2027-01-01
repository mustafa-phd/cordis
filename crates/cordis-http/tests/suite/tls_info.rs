use cordis_http::{HttpResponse, HttpTlsConfig, TlsInfo, TlsVersion, from_postcard_bytes, to_postcard_bytes};

#[test]
fn tls_info_config_digest_accessors_and_serde() {
  let base = HttpTlsConfig::new();
  assert!(!base.tls_info());
  let enabled = base.clone().with_tls_info(true);
  assert!(enabled.tls_info());
  assert_ne!(base.digest(), enabled.digest(), "tls_info must affect HttpTlsConfig::digest()");
  assert_eq!(enabled.clone().with_tls_info(false).digest(), base.digest());

  let enc = to_postcard_bytes(&enabled).unwrap();
  let dec: HttpTlsConfig = from_postcard_bytes(&enc).unwrap();
  assert_eq!((&dec, dec.digest()), (&enabled, enabled.digest()));

  let info = TlsInfo::new()
    .with_peer_certificate_chain(vec![vec![0x30, 0x82, 0x01], vec![0x30, 0x82, 0x02]])
    .with_version(TlsVersion::Tls13)
    .with_cipher_suite("TLS13_AES_256_GCM_SHA384")
    .with_key_exchange_group("X25519MLKEM768")
    .with_alpn_protocol(b"h2".to_vec());
  assert_eq!(info.peer_certificate(), Some(&[0x30, 0x82, 0x01][..]));
  assert_eq!(info.peer_certificate_chain().len(), 2);
  assert_eq!(info.version(), Some(TlsVersion::Tls13));
  assert_eq!(info.cipher_suite(), Some("TLS13_AES_256_GCM_SHA384"));
  assert_eq!(info.key_exchange_group(), Some("X25519MLKEM768"));
  assert_eq!(info.alpn_protocol(), Some(&b"h2"[..]));

  let info_bytes = to_postcard_bytes(&info).unwrap();
  let info_dec: TlsInfo = from_postcard_bytes(&info_bytes).unwrap();
  assert_eq!(info_dec, info);

  let empty_resp = HttpResponse::new(200, "OK", "hello");
  assert!(empty_resp.tls_info().is_none());
  let with_info = empty_resp.with_tls_info(info.clone());
  assert_eq!(with_info.tls_info(), Some(&info));
  let cloned = with_info.clone();
  assert_eq!(cloned.tls_info(), Some(&info));

  #[cfg(feature = "json")]
  {
    let legacy_json = serde_json::to_string(&base).unwrap();
    let legacy_dec: HttpTlsConfig = serde_json::from_str(&legacy_json).unwrap();
    assert!(!legacy_dec.tls_info());
    let info_json = serde_json::to_string(&info).unwrap();
    let info_json_dec: TlsInfo = serde_json::from_str(&info_json).unwrap();
    assert_eq!(info_json_dec, info);
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
mod native_tls_info {
  use std::io::Write;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};

  use cordis_http::{HttpConfig, NtexTransportConfig, ProxyConfig, TlsVersion, pq_crypto_provider};
  use rustls::ServerConfig;

  use crate::common::tls_pki::{
    TEST_CA_CERT_PEM, TEST_SERVER_CERT_PEM, TEST_SERVER_KEY_PEM, build_default_tls_server_config, pem_certs, pem_key, spawn_tls_keep_alive_server, spawn_tls_raw_server, test_tls_config,
  };
  use crate::common::*;

  fn build_chain_tls_server_config(versions: &'static [&'static rustls::SupportedProtocolVersion], include_ca: bool) -> Arc<ServerConfig> {
    let mut certs = pem_certs(TEST_SERVER_CERT_PEM);
    if include_ca {
      certs.extend(pem_certs(TEST_CA_CERT_PEM));
    }
    let mut cfg =
      ServerConfig::builder_with_provider(pq_crypto_provider(false)).with_protocol_versions(versions).unwrap().with_no_client_auth().with_single_cert(certs, pem_key(TEST_SERVER_KEY_PEM)).unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
  }

  #[tokio::test]
  async fn direct_https_capture_default_disabled_and_cleartext_http() {
    let _guard = tls_cache_read_guard().await;
    let leaf_der = pem_certs(TEST_SERVER_CERT_PEM)[0].as_ref().to_vec();
    let ca_der = pem_certs(TEST_CA_CERT_PEM)[0].as_ref().to_vec();
    static ALL: [&rustls::SupportedProtocolVersion; 2] = [&rustls::version::TLS13, &rustls::version::TLS12];
    let srv_cfg = build_chain_tls_server_config(&ALL, true);
    let srv = spawn_tls_raw_server(srv_cfg, |stream| {
      let mut buf = Vec::new();
      if read_sync_http_head(stream, &mut buf).is_some() {
        let _ = stream.write_all(&http_ok_response(b"tls-ok", false));
        let _ = stream.flush();
      }
    })
    .await;
    let url = format!("https://127.0.0.1:{}/direct", srv.addr().port());

    // Opt-in enabled: populates full TlsInfo including PQ key exchange and full cert chain.
    let (_ctx, http) = single_worker_http(HttpConfig::default().tls(test_tls_config().with_tls_info(true)));
    let resp = http.get(&url).send().await.unwrap();
    let info = resp.tls_info().expect("expected Some(TlsInfo) when with_tls_info(true)");
    assert_eq!(info.peer_certificate(), Some(leaf_der.as_slice()));
    assert_eq!(info.peer_certificate_chain(), &[leaf_der.clone(), ca_der.clone()]);
    assert_eq!(info.version(), Some(TlsVersion::Tls13));
    assert!(info.cipher_suite().is_some_and(|s| !s.is_empty()));
    assert_eq!(info.key_exchange_group(), Some("X25519MLKEM768"));
    assert_eq!(info.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert_eq!(resp.text().await.unwrap(), "tls-ok");

    // Default HttpTlsConfig (tls_info == false): returns None.
    let (_ctx_def, http_def) = single_worker_http(HttpConfig::default().tls(test_tls_config()));
    let resp_def = http_def.get(&url).send().await.unwrap();
    assert!(resp_def.tls_info().is_none(), "default HttpTlsConfig must return None for tls_info");
    assert_eq!(resp_def.text().await.unwrap(), "tls-ok");

    // Cleartext HTTP with with_tls_info(true): returns None.
    let plain_srv = spawn_ok_server(b"plain-ok").await;
    let plain_resp = http.get(format!("http://127.0.0.1:{}/plain", plain_srv.addr().port())).send().await.unwrap();
    assert!(plain_resp.tls_info().is_none(), "cleartext HTTP must return None for tls_info");
    assert_eq!(plain_resp.text().await.unwrap(), "plain-ok");

    // Transport-level default TLS config with with_tls_info(true) (init.tls == None).
    let (_ctx_tr, http_tr) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).tls(test_tls_config().with_tls_info(true)));
    let resp_tr = http_tr.get(&url).send().await.unwrap();
    assert_eq!(resp_tr.tls_info().and_then(|i| i.peer_certificate()), Some(leaf_der.as_slice()));
    assert_eq!(resp_tr.text().await.unwrap(), "tls-ok");
  }

  #[tokio::test]
  async fn keep_alive_reuse_and_pool_isolation() {
    let _guard = tls_cache_read_guard().await;
    let leaf_der = pem_certs(TEST_SERVER_CERT_PEM)[0].as_ref().to_vec();
    let conns = Arc::new(AtomicUsize::new(0));
    let conns_srv = Arc::clone(&conns);
    let srv = spawn_tls_raw_server(build_default_tls_server_config(), move |stream| {
      conns_srv.fetch_add(1, Ordering::Relaxed);
      let mut buf = Vec::new();
      while let Some((_, headers)) = read_sync_http_head(stream, &mut buf) {
        let wants_close = headers.get("connection").is_some_and(|v| v.eq_ignore_ascii_case("close"));
        if stream.write_all(&http_ok_response(b"ka-ok", !wants_close)).is_err() || stream.flush().is_err() || wants_close {
          return;
        }
      }
    })
    .await;
    let url = format!("https://127.0.0.1:{}/ka", srv.addr().port());

    let (_ctx, http) = single_worker_http(HttpConfig::default().tls(test_tls_config().with_tls_info(true)));
    let r1 = http.get(&url).send().await.unwrap();
    let info1 = r1.tls_info().expect("first request tls_info").clone();
    assert_eq!(r1.text().await.unwrap(), "ka-ok");

    let r2 = http.get(&url).send().await.unwrap();
    let info2 = r2.tls_info().expect("reused request tls_info").clone();
    assert_eq!(r2.text().await.unwrap(), "ka-ok");

    assert_eq!(conns.load(Ordering::Relaxed), 1, "expected second request to reuse keep-alive TLS connection");
    assert_eq!(info1, info2);
    assert_eq!(info1.peer_certificate(), Some(leaf_der.as_slice()));

    // Pool isolation on the same client: per-request override with tls_info(false) must return None.
    let r3 = http.get(&url).tls(test_tls_config().with_tls_info(false)).send().await.unwrap();
    assert!(r3.tls_info().is_none(), "pool must isolate tls_info(false) from tls_info(true)");
    assert_eq!(r3.text().await.unwrap(), "ka-ok");
  }

  #[tokio::test]
  async fn connect_proxy_and_socks5_proxy_capture_target_tls_info() {
    let _guard = tls_cache_read_guard().await;
    let leaf_der = pem_certs(TEST_SERVER_CERT_PEM)[0].as_ref().to_vec();
    let target_srv = spawn_tls_keep_alive_server("proxied-tls").await;
    let target_url = format!("https://127.0.0.1:{}/proxied", target_srv.addr().port());

    // HTTP CONNECT proxy
    let (connect_proxy, _connect_targets) = spawn_connect_proxy(None).await;
    let (_ctx_c, http_c) = single_worker_http(HttpConfig::default().tls(test_tls_config().with_tls_info(true)).proxy(ProxyConfig::https(format!("http://127.0.0.1:{}", connect_proxy.addr().port()))));
    let resp_c = http_c.get(&target_url).send().await.unwrap();
    let info_c = resp_c.tls_info().expect("CONNECT proxy target TlsInfo");
    assert_eq!(info_c.peer_certificate(), Some(leaf_der.as_slice()));
    assert_eq!(info_c.version(), Some(TlsVersion::Tls13));
    assert_eq!(resp_c.text().await.unwrap(), "proxied-tls");

    // SOCKS5 proxy
    let socks_proxy = spawn_minimal_socks5_relay().await;
    let (_ctx_s, http_s) = single_worker_http(HttpConfig::default().tls(test_tls_config().with_tls_info(true)).proxy(ProxyConfig::all(format!("socks5://127.0.0.1:{}", socks_proxy.addr().port()))));
    let resp_s = http_s.get(&target_url).send().await.unwrap();
    let info_s = resp_s.tls_info().expect("SOCKS5 proxy target TlsInfo");
    assert_eq!(info_s.peer_certificate(), Some(leaf_der.as_slice()));
    assert_eq!(info_s.version(), Some(TlsVersion::Tls13));
    assert_eq!(resp_s.text().await.unwrap(), "proxied-tls");
  }

  #[tokio::test]
  async fn redirect_reflects_final_hop_tls_info() {
    let _guard = tls_cache_read_guard().await;
    static TLS12_ONLY: [&rustls::SupportedProtocolVersion; 1] = [&rustls::version::TLS12];
    static TLS13_ONLY: [&rustls::SupportedProtocolVersion; 1] = [&rustls::version::TLS13];

    let final_srv = spawn_tls_raw_server(build_chain_tls_server_config(&TLS13_ONLY, true), |stream| {
      let mut buf = Vec::new();
      if read_sync_http_head(stream, &mut buf).is_some() {
        let _ = stream.write_all(&http_ok_response(b"final-hop", false));
        let _ = stream.flush();
      }
    })
    .await;
    let final_url = format!("https://127.0.0.1:{}/final", final_srv.addr().port());
    let final_url_clone = final_url.clone();

    let redir_srv = spawn_tls_raw_server(build_chain_tls_server_config(&TLS12_ONLY, false), move |stream| {
      let mut buf = Vec::new();
      if read_sync_http_head(stream, &mut buf).is_some() {
        let _ = stream.write_all(&http_redirect_response(302, &final_url_clone, &[]));
        let _ = stream.flush();
      }
    })
    .await;

    let (_ctx, http) = single_worker_http(HttpConfig::default().tls(test_tls_config().with_tls_info(true)));
    let resp = http.get(format!("https://127.0.0.1:{}/start", redir_srv.addr().port())).send().await.unwrap();
    let info = resp.tls_info().expect("final hop TlsInfo");
    assert_eq!(info.version(), Some(TlsVersion::Tls13));
    assert_eq!(info.peer_certificate_chain().len(), 2);
    assert_eq!(resp.text().await.unwrap(), "final-hop");
  }

  #[cfg(feature = "compression")]
  #[tokio::test]
  async fn decompression_preserves_tls_info() {
    let _guard = tls_cache_read_guard().await;
    let leaf_der = pem_certs(TEST_SERVER_CERT_PEM)[0].as_ref().to_vec();
    let gz = compression::gzip_bytes(b"compressed-tls-payload");
    let srv = spawn_tls_raw_server(build_default_tls_server_config(), move |stream| {
      let mut buf = Vec::new();
      if read_sync_http_head(stream, &mut buf).is_some() {
        let head = format!("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", gz.len());
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(&gz);
        let _ = stream.flush();
      }
    })
    .await;

    let (_ctx, http) = single_worker_http(HttpConfig::default().tls(test_tls_config().with_tls_info(true)));
    let resp = http.get(format!("https://127.0.0.1:{}/gz", srv.addr().port())).send().await.unwrap();
    let info = resp.tls_info().expect("decompressed response must preserve TlsInfo");
    assert_eq!(info.peer_certificate(), Some(leaf_der.as_slice()));
    assert_eq!(resp.text().await.unwrap(), "compressed-tls-payload");
  }

  #[tokio::test]
  async fn tls_pinning_spki_leaf_and_chain_enforcement() {
    use cordis_http::{TlsPinScope, cert_sha256, cert_spki_sha256, format_sha256_pin, parse_sha256_pin};

    let _guard = tls_cache_read_guard().await;
    let leaf_der = pem_certs(TEST_SERVER_CERT_PEM)[0].as_ref().to_vec();
    let ca_der = pem_certs(TEST_CA_CERT_PEM)[0].as_ref().to_vec();
    let leaf_spki = cert_spki_sha256(&leaf_der).expect("extract leaf SPKI SHA-256");
    let ca_spki = cert_spki_sha256(&ca_der).expect("extract CA SPKI SHA-256");
    let leaf_hash = cert_sha256(&leaf_der);
    let wrong_pin = [0x5Au8; 32];
    assert_ne!(leaf_spki, ca_spki);

    // Pin parser validation and digest differentiation.
    let leaf_pin_str = format_sha256_pin(&leaf_spki);
    assert_eq!(parse_sha256_pin(&leaf_pin_str).unwrap(), leaf_spki);
    assert_eq!(parse_sha256_pin(&leaf_pin_str.replacen("sha256", "SHA256", 1)).unwrap(), leaf_spki);
    assert!(parse_sha256_pin("sha1//AAAA").is_err());
    assert!(parse_sha256_pin("sha256//not-valid-base64!!!").is_err());
    assert!(parse_sha256_pin("sha256//AAAA").is_err()); // too short (< 32 bytes)

    let base_tls = test_tls_config();
    let pinned_spki_tls = base_tls.clone().with_spki_pin(&leaf_pin_str).unwrap();
    let pinned_leaf_tls = base_tls.clone().with_leaf_cert_pin_bytes(leaf_hash);
    let pinned_chain_tls = base_tls.clone().with_spki_pin_bytes(ca_spki).with_pin_scope(TlsPinScope::Chain);
    assert_ne!(base_tls.digest(), pinned_spki_tls.digest());
    assert_ne!(pinned_spki_tls.digest(), pinned_leaf_tls.digest());
    assert_ne!(pinned_chain_tls.digest(), base_tls.clone().with_spki_pin_bytes(ca_spki).digest());

    // Serde round-trip preserves pins and scope.
    let enc = cordis_http::to_postcard_bytes(&pinned_chain_tls).unwrap();
    let dec: cordis_http::HttpTlsConfig = cordis_http::from_postcard_bytes(&enc).unwrap();
    assert_eq!((&dec, dec.digest()), (&pinned_chain_tls, pinned_chain_tls.digest()));

    // Spawn HTTPS server presenting [leaf, CA] chain.
    static ALL: [&rustls::SupportedProtocolVersion; 2] = [&rustls::version::TLS13, &rustls::version::TLS12];
    let srv = spawn_tls_raw_server(build_chain_tls_server_config(&ALL, true), |stream| {
      let mut buf = Vec::new();
      if read_sync_http_head(stream, &mut buf).is_some() {
        let _ = stream.write_all(&http_ok_response(b"pinned-ok", false));
        let _ = stream.flush();
      }
    })
    .await;
    let url = format!("https://127.0.0.1:{}/pin", srv.addr().port());

    // 1. Matching leaf SPKI pin succeeds.
    let (_c1, h1) = single_worker_http(HttpConfig::default().tls(pinned_spki_tls));
    assert_eq!(h1.get(&url).send().await.unwrap().text().await.unwrap(), "pinned-ok");

    // 2. Matching leaf cert SHA-256 pin succeeds.
    let (_c2, h2) = single_worker_http(HttpConfig::default().tls(pinned_leaf_tls));
    assert_eq!(h2.get(&url).send().await.unwrap().text().await.unwrap(), "pinned-ok");

    // 3. Pin rotation (wrong primary + matching backup SPKI) succeeds.
    let (_c3, h3) = single_worker_http(HttpConfig::default().tls(base_tls.clone().with_spki_pins([wrong_pin, leaf_spki])));
    assert_eq!(h3.get(&url).send().await.unwrap().text().await.unwrap(), "pinned-ok");

    // 4. Wrong SPKI pin fails handshake.
    let (_c4, h4) = single_worker_http(HttpConfig::default().tls(base_tls.clone().with_spki_pin_bytes(wrong_pin)));
    assert!(h4.get(&url).send().await.is_err(), "wrong SPKI pin must fail TLS handshake");

    // 5. Wrong leaf cert pin fails handshake.
    let (_c5, h5) = single_worker_http(HttpConfig::default().tls(base_tls.clone().with_leaf_cert_pin_bytes(wrong_pin)));
    assert!(h5.get(&url).send().await.is_err(), "wrong leaf cert pin must fail TLS handshake");

    // 6. CA SPKI pin fails under default TlsPinScope::Leaf, succeeds under TlsPinScope::Chain.
    let (_c6, h6) = single_worker_http(HttpConfig::default().tls(base_tls.clone().with_spki_pin_bytes(ca_spki)));
    assert!(h6.get(&url).send().await.is_err(), "CA SPKI pin must fail under TlsPinScope::Leaf");

    let (_c7, h7) = single_worker_http(HttpConfig::default().tls(pinned_chain_tls));
    assert_eq!(h7.get(&url).send().await.unwrap().text().await.unwrap(), "pinned-ok");
  }
}
