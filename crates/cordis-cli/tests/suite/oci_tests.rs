use crate::common::*;
use cordis_cli::{
  AuthChallenge, CliAction, KeygenRole, OCI_MANIFEST_LAYER_MEDIA_TYPE, OCI_PROVENANCE_LAYER_MEDIA_TYPE, OCI_SIG_LAYER_MEDIA_TYPE, OCI_WASM_LAYER_MEDIA_TYPE, OciAction, OciPullOptions, OciPushOptions,
  OciReference, Shell, SignWasmOptions, WorkerConfig, encode_postcard, generate_completions, load_docker_auth_map, parse_args, parse_www_authenticate, run_oci_pull, run_oci_push, run_sign_wasm,
  sha256_digest,
};
use cordis_integrity::{FxHashMap, MlDsa65Keypair, PostcardCodec};
use cordis_package_wasm::WasmPluginManifest;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Default)]
struct MockRegistryState {
  blobs: FxHashMap<String, Vec<u8>>,
  uploads: FxHashMap<String, Vec<u8>>,
  manifests: FxHashMap<String, Vec<u8>>,
  blob_gets: usize,
  token_hits: usize,
  redirect_blob_to: Option<String>,
  next_upload_id: usize,
  override_manifest_digest: Option<String>,
  override_manifest_content_type: Option<String>,
  override_blob_digest: Option<String>,
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<(String, String, FxHashMap<String, String>, Vec<u8>)> {
  let mut buf = Vec::with_capacity(4096);
  let mut tmp = [0u8; 4096];
  let header_end = loop {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos + 4;
    }
    let n = stream.read(&mut tmp).await.ok()?;
    if n == 0 {
      return None;
    }
    buf.extend_from_slice(&tmp[..n]);
  };
  let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
  let mut lines = head.lines();
  let req_line = lines.next()?;
  let mut parts = req_line.split_whitespace();
  let method = parts.next()?.to_owned();
  let target = parts.next()?.to_owned();
  let mut headers = FxHashMap::default();
  for line in lines {
    if let Some((k, v)) = line.split_once(':') {
      headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
    }
  }
  let content_len: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
  let mut body = buf[header_end..].to_vec();
  while body.len() < content_len {
    let n = stream.read(&mut tmp).await.ok()?;
    if n == 0 {
      break;
    }
    body.extend_from_slice(&tmp[..n]);
  }
  body.truncate(content_len);
  Some((method, target, headers, body))
}

async fn write_http_response(stream: &mut tokio::net::TcpStream, status: &str, headers: &[(&str, String)], body: &[u8]) {
  let has_cl = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
  let mut resp = if has_cl { format!("HTTP/1.1 {status}\r\nConnection: close\r\n") } else { format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len()) };
  for (k, v) in headers {
    resp.push_str(&format!("{k}: {v}\r\n"));
  }
  resp.push_str("\r\n");
  let _ = stream.write_all(resp.as_bytes()).await;
  if !body.is_empty() {
    let _ = stream.write_all(body).await;
  }
}

async fn spawn_mock_oci_registry(state: Arc<Mutex<MockRegistryState>>) -> (String, tokio::task::JoinHandle<()>) {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let host = format!("127.0.0.1:{}", addr.port());
  let host_clone = host.clone();
  let handle = tokio::spawn(async move {
    loop {
      let Ok((mut stream, _)) = listener.accept().await else { break };
      let st = Arc::clone(&state);
      let reg_host = host_clone.clone();
      tokio::spawn(async move {
        let Some((method, target, headers, body)) = read_http_request(&mut stream).await else { return };
        let (path, query) = target.split_once('?').unwrap_or((&target, ""));
        if path == "/token" {
          st.lock().unwrap().token_hits += 1;
          let tok = br#"{"token":"mock-bearer-tok"}"#;
          write_http_response(&mut stream, "200 OK", &[("Content-Type", "application/json".into())], tok).await;
          return;
        }
        let auth = headers.get("authorization").map(String::as_str).unwrap_or("");
        if auth != "Bearer mock-bearer-tok" {
          let chal = format!("Bearer realm=\"http://{reg_host}/token\",service=\"mock-reg\",scope=\"repository:org/plug:pull,push\"");
          write_http_response(&mut stream, "401 Unauthorized", &[("WWW-Authenticate", chal)], b"unauthorized").await;
          return;
        }
        let (status, resp_headers, resp_body): (&str, Vec<(&str, String)>, Vec<u8>) = {
          let mut guard = st.lock().unwrap();
          if path == "/v2/org/plug/blobs/uploads/" && method == "POST" {
            guard.next_upload_id += 1;
            let uid = format!("u{}", guard.next_upload_id);
            guard.uploads.insert(uid.clone(), Vec::new());
            let loc = format!("/v2/org/plug/blobs/uploads/{uid}");
            ("202 Accepted", vec![("Location", loc)], Vec::new())
          } else if let Some(rest) = path.strip_prefix("/v2/org/plug/blobs/uploads/") {
            let uid = rest.to_owned();
            if method == "PATCH" {
              guard.uploads.entry(uid.clone()).or_default().extend_from_slice(&body);
              let loc = format!("/v2/org/plug/blobs/uploads/{uid}");
              ("202 Accepted", vec![("Location", loc)], Vec::new())
            } else if method == "PUT" {
              let mut data = guard.uploads.remove(&uid).unwrap_or_default();
              data.extend_from_slice(&body);
              let digest = query.split('&').find_map(|p| p.strip_prefix("digest=")).map(|s| s.replace("%3A", ":").replace("%3a", ":")).unwrap_or_else(|| sha256_digest(&data));
              guard.blobs.insert(digest.clone(), data);
              ("201 Created", vec![("Docker-Content-Digest", digest)], Vec::new())
            } else {
              ("405 Method Not Allowed", Vec::new(), Vec::new())
            }
          } else if let Some(dig) = path.strip_prefix("/v2/org/plug/blobs/") {
            if method == "HEAD" {
              if let Some(b) = guard.blobs.get(dig) {
                ("200 OK", vec![("Content-Length", b.len().to_string()), ("Docker-Content-Digest", dig.to_owned())], Vec::new())
              } else {
                ("404 Not Found", Vec::new(), Vec::new())
              }
            } else if method == "GET" {
              if let Some(ref redir_base) = guard.redirect_blob_to {
                ("307 Temporary Redirect", vec![("Location", format!("{redir_base}/{dig}"))], Vec::new())
              } else if let Some(b) = guard.blobs.get(dig).cloned() {
                guard.blob_gets += 1;
                let hdr_dig = guard.override_blob_digest.clone().unwrap_or_else(|| dig.to_owned());
                ("200 OK", vec![("Docker-Content-Digest", hdr_dig)], b)
              } else {
                ("404 Not Found", Vec::new(), Vec::new())
              }
            } else {
              ("405 Method Not Allowed", Vec::new(), Vec::new())
            }
          } else if let Some(mref) = path.strip_prefix("/v2/org/plug/manifests/") {
            if method == "PUT" {
              let dig = sha256_digest(&body);
              guard.manifests.insert(mref.to_owned(), body.clone());
              guard.manifests.insert(dig.clone(), body);
              ("201 Created", vec![("Docker-Content-Digest", dig)], Vec::new())
            } else if method == "GET" {
              if let Some(m) = guard.manifests.get(mref).cloned() {
                let dig = guard.override_manifest_digest.clone().unwrap_or_else(|| sha256_digest(&m));
                let ct = guard.override_manifest_content_type.clone().unwrap_or_else(|| "application/vnd.oci.image.manifest.v1+json".into());
                ("200 OK", vec![("Content-Type", ct), ("Docker-Content-Digest", dig)], m)
              } else {
                ("404 Not Found", Vec::new(), Vec::new())
              }
            } else {
              ("405 Method Not Allowed", Vec::new(), Vec::new())
            }
          } else {
            ("404 Not Found", Vec::new(), b"not found".to_vec())
          }
        };
        write_http_response(&mut stream, status, &resp_headers, &resp_body).await;
      });
    }
  });
  (host, handle)
}

#[test]
fn oci_reference_auth_sha256_docker_config_and_cli_parsing() {
  // FIPS 180-4 SHA-256 test vectors.
  assert_eq!(sha256_digest(b""), "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert_eq!(sha256_digest(b"abc"), "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert_eq!(sha256_digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), "sha256:248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

  // Zero-regex OCI reference parsing.
  let r1 = OciReference::parse("alpine").unwrap();
  assert_eq!((r1.registry.as_str(), r1.repository.as_str(), r1.tag.as_deref(), r1.digest.as_deref()), ("registry-1.docker.io", "library/alpine", Some("latest"), None));
  let r2 = OciReference::parse("ghcr.io/org/my-plugin:v1.2.3").unwrap();
  assert_eq!((r2.registry.as_str(), r2.repository.as_str(), r2.tag.as_deref()), ("ghcr.io", "org/my-plugin", Some("v1.2.3")));
  let dig = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  let r3 = OciReference::parse(&format!("127.0.0.1:5000/org/plug@{dig}")).unwrap();
  assert_eq!((r3.registry.as_str(), r3.repository.as_str(), r3.tag.as_deref(), r3.digest.as_deref()), ("127.0.0.1:5000", "org/plug", None, Some(dig)));
  assert_eq!(r3.default_wasm_filename(), "plug.wasm");
  for bad in ["", "ghcr.io/ORG/plug:v1", "ghcr.io/org/../plug:v1", "ghcr.io/org/plug@sha256:deadbeef", "ghcr.io/org/plug:bad tag"] {
    assert!(OciReference::parse(bad).is_err(), "expected invalid OCI ref `{bad}` to fail");
  }

  // Zero-regex WWW-Authenticate parsing.
  assert_eq!(
    parse_www_authenticate(r#"Bearer realm="https://auth.example.com/token",service="registry.example.com",scope="repository:org/plug:pull,push""#),
    Some(AuthChallenge::Bearer { realm: "https://auth.example.com/token".into(), service: Some("registry.example.com".into()), scope: Some("repository:org/plug:pull,push".into()) })
  );
  assert_eq!(parse_www_authenticate(r#"Basic realm="Registry""#), Some(AuthChallenge::Basic { realm: Some("Registry".into()) }));
  assert_eq!(parse_www_authenticate("Digest realm=\"x\""), None);

  // Docker config.json auth lookup.
  let dir = TestProject::new("oci-docker-auth");
  let cfg_path = dir.write_file("config.json", r#"{"auths":{"https://index.docker.io/v1/":{"auth":"YWxpY2U6c2VjcmV0"},"127.0.0.1:5000":{"auth":"Ym9iOnBhc3M="}}}"#);
  let map = load_docker_auth_map(Some(&cfg_path));
  assert_eq!(map.get("registry-1.docker.io").map(|c| (c.username.as_str(), c.password.as_str())), Some(("alice", "secret")));
  assert_eq!(map.get("127.0.0.1:5000").map(|c| (c.username.as_str(), c.password.as_str())), Some(("bob", "pass")));

  // CLI parsing & shell completions for `cordis oci push` and `cordis oci pull`.
  let push_act = parse_args(
    &sv(&["oci", "push", "ghcr.io/org/plug:v1", "plugin.wasm", "--annotation", "org.opencontainers.image.source=https://example.com", "--insecure-http", "--json"]),
    WorkerConfig::default(),
  )
  .unwrap();
  assert!(matches!(push_act, CliAction::Oci(OciAction::Push(ref o)) if o.wasm_path == "plugin.wasm" && o.reference == "ghcr.io/org/plug:v1" && o.insecure_http && o.json && o.annotations.len() == 1));
  let pull_act = parse_args(&sv(&["oci", "pull", "ghcr.io/org/plug:v1", "--out", "out.wasm", "--trust-key", "pub.pk", "--cache-dir", "/tmp/cache"]), WorkerConfig::default()).unwrap();
  assert!(
    matches!(pull_act, CliAction::Oci(OciAction::Pull(ref o)) if o.reference == "ghcr.io/org/plug:v1" && o.out_path.as_deref() == Some("out.wasm") && o.trust_keys == vec!["pub.pk"] && o.cache_dir.as_deref() == Some("/tmp/cache"))
  );
  let bash_comp = generate_completions(Shell::Bash);
  assert!(bash_comp.contains("oci") && bash_comp.contains("push") && bash_comp.contains("pull") && bash_comp.contains("--annotation") && bash_comp.contains("--insecure-http"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oci_push_and_pull_with_sidecars_cache_trust_and_cross_origin_redirect() {
  let dir = TestProject::new("oci-e2e");
  let kg = gen_key(&dir, "trusted", KeygenRole::WasmPlugin, None, true).unwrap();
  let wrong_kp = MlDsa65Keypair::generate().unwrap();
  let pk_path = kg.trust_store_path.clone().unwrap();
  let wrong_pk_path = dir.write_file("wrong.pk", wrong_kp.public_key().to_postcard().unwrap());

  // Prepare a signed WASM component with manifest + signature + real signed SLSA provenance sidecars.
  let wasm_path = dir.write_file("src/plug.wasm", VALID_COMPONENT_WASM_A);
  let manifest = WasmPluginManifest::new("plug");
  let manifest_bytes = encode_postcard(&manifest).unwrap();
  let manifest_path = dir.write_file("src/plug.wasm.postcard", &manifest_bytes);
  let signed = run_sign_wasm(&SignWasmOptions {
    wasm_path: ps(&wasm_path),
    secret_key_path: ps(&kg.secret_key_path),
    plugin_name: Some("plug".into()),
    manifest_path: Some(ps(&manifest_path)),
    provenance: true,
    ..Default::default()
  })
  .unwrap();
  let sig_bytes = std::fs::read(&signed.signature_path).unwrap();
  let prov_bytes = std::fs::read(signed.provenance_path.as_ref().unwrap()).unwrap();

  let state = Arc::new(Mutex::new(MockRegistryState::default()));
  let (reg_host, reg_handle) = spawn_mock_oci_registry(Arc::clone(&state)).await;
  let reference = format!("{reg_host}/org/plug:v1");
  let cache_dir = dir.join("oci-cache");

  // 1. Push with Bearer challenge + chunked PATCH/PUT upload + sidecars + annotation.
  let push_out = run_oci_push(&OciPushOptions {
    wasm_path: ps(&wasm_path),
    reference: reference.clone(),
    annotations: vec![("org.opencontainers.image.title".into(), "plug".into())],
    insecure_http: true,
    ..Default::default()
  })
  .await
  .unwrap();
  assert_eq!(push_out.wasm_digest, sha256_digest(VALID_COMPONENT_WASM_A));
  assert_eq!(push_out.wasm_bytes, VALID_COMPONENT_WASM_A.len());
  assert_eq!(push_out.sidecars.len(), 3);
  {
    let g = state.lock().unwrap();
    let m_json: serde_json::Value = serde_json::from_slice(g.manifests.get("v1").unwrap()).unwrap();
    let layers = m_json["layers"].as_array().unwrap();
    let media_types: Vec<&str> = layers.iter().filter_map(|l| l["mediaType"].as_str()).collect();
    assert_eq!(media_types, vec![OCI_WASM_LAYER_MEDIA_TYPE, OCI_SIG_LAYER_MEDIA_TYPE, OCI_MANIFEST_LAYER_MEDIA_TYPE, OCI_PROVENANCE_LAYER_MEDIA_TYPE]);
    assert_eq!(m_json["annotations"]["org.opencontainers.image.title"], "plug");
  }

  // 2. Pull with ML-DSA-65 verification succeeds with trusted key and writes all sidecars.
  let pulled_1 = dir.join("out1/plug.wasm");
  let pull_out1 = run_oci_pull(&OciPullOptions {
    reference: reference.clone(),
    out_path: Some(ps(&pulled_1)),
    trust_keys: vec![ps(&pk_path)],
    cache_dir: Some(ps(&cache_dir)),
    insecure_http: true,
    ..Default::default()
  })
  .await
  .unwrap();
  assert!(pull_out1.verified && pull_out1.cache_hits == 0 && pull_out1.sidecars.len() == 3);
  assert_eq!(std::fs::read(&pulled_1).unwrap(), VALID_COMPONENT_WASM_A);
  assert_eq!(std::fs::read(dir.join("out1/plug.wasm.sig")).unwrap(), sig_bytes);
  assert_eq!(std::fs::read(dir.join("out1/plug.wasm.postcard")).unwrap(), manifest_bytes);
  assert_eq!(std::fs::read(dir.join("out1/plug.wasm.intoto.json")).unwrap(), prov_bytes);
  let gets_after_first = state.lock().unwrap().blob_gets;
  assert_eq!(gets_after_first, 4);

  // 3. Second pull hits digest-pinned cache for all 4 layers without any new registry blob GETs.
  let pulled_2 = dir.join("out2/plug.wasm");
  let pull_out2 = run_oci_pull(&OciPullOptions {
    reference: format!("{reg_host}/org/plug@{}", push_out.digest),
    out_path: Some(ps(&pulled_2)),
    trust_keys: vec![ps(&pk_path)],
    cache_dir: Some(ps(&cache_dir)),
    insecure_http: true,
    ..Default::default()
  })
  .await
  .unwrap();
  assert!(pull_out2.verified && pull_out2.cache_hits == 4);
  assert_eq!(state.lock().unwrap().blob_gets, gets_after_first);

  // 4. Pull with untrusted key fails closed before writing output.
  let pulled_bad = dir.join("out_bad/plug.wasm");
  let bad_err = run_oci_pull(&OciPullOptions {
    reference: reference.clone(),
    out_path: Some(ps(&pulled_bad)),
    trust_keys: vec![ps(&wrong_pk_path)],
    cache_dir: Some(ps(&cache_dir)),
    insecure_http: true,
    ..Default::default()
  })
  .await
  .unwrap_err();
  assert!(bad_err.contains("ML-DSA-65 signature verification failed"), "unexpected verify error: {bad_err}");
  assert!(!pulled_bad.exists());

  // 5. Non-same-origin loopback blob redirect must be blocked (SSRF protection).
  let cdn_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let cdn_addr = cdn_listener.local_addr().unwrap();
  let seen_auth = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
  let cdn_state = Arc::clone(&state);
  let cdn_auth = Arc::clone(&seen_auth);
  let cdn_handle = tokio::spawn(async move {
    loop {
      let Ok((mut stream, _)) = cdn_listener.accept().await else { break };
      let st = Arc::clone(&cdn_state);
      let sa = Arc::clone(&cdn_auth);
      tokio::spawn(async move {
        let Some((_m, target, headers, _b)) = read_http_request(&mut stream).await else { return };
        sa.lock().unwrap().push(headers.get("authorization").cloned());
        let dig = target.trim_start_matches('/');
        let maybe_bytes = st.lock().unwrap().blobs.get(dig).cloned();
        if let Some(bytes) = maybe_bytes {
          write_http_response(&mut stream, "200 OK", &[], &bytes).await;
        } else {
          write_http_response(&mut stream, "404 Not Found", &[], b"").await;
        }
      });
    }
  });
  state.lock().unwrap().redirect_blob_to = Some(format!("http://127.0.0.1:{}", cdn_addr.port()));
  let pulled_cdn = dir.join("out_cdn/plug.wasm");
  let cdn_err =
    run_oci_pull(&OciPullOptions { reference, out_path: Some(ps(&pulled_cdn)), cache_dir: Some(ps(dir.join("empty-cache"))), insecure_http: true, allow_unsigned_wasm: true, ..Default::default() })
      .await
      .unwrap_err();
  assert!(cdn_err.to_ascii_lowercase().contains("loopback"), "non-same-origin loopback redirect must be blocked: {cdn_err}");
  assert!(seen_auth.lock().unwrap().is_empty(), "blocked loopback redirect target must never be contacted");

  cdn_handle.abort();
  reg_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn bench_oci_sha256_and_transfer() {
  use std::time::Instant;
  let data_64m = vec![0x5au8; 64 * 1024 * 1024];
  let mut sha_times = Vec::with_capacity(5);
  let mut last_hash = [0u8; 32];
  for _ in 0..5 {
    let t0 = Instant::now();
    last_hash = cordis_cli::sha256_bytes(&data_64m);
    sha_times.push(t0.elapsed().as_secs_f64() * 1000.0);
  }
  sha_times.sort_by(f64::total_cmp);
  eprintln!("BENCH sha256_64mib: min={:.2}ms median={:.2}ms ({:.1} MiB/s) digest={:02x?}", sha_times[0], sha_times[2], 64.0 / (sha_times[2] / 1000.0), &last_hash[..4]);

  let dir = TestProject::new("oci-bench");
  let mut wasm_payload = VALID_COMPONENT_WASM_A.to_vec();
  wasm_payload.resize(4 * 1024 * 1024, 0u8);
  let wasm_path = dir.write_file("plug.wasm", &wasm_payload);
  dir.write_file("plug.wasm.sig", vec![0x11u8; 64 * 1024]);
  dir.write_file("plug.wasm.postcard", vec![0x22u8; 64 * 1024]);
  dir.write_file("plug.wasm.intoto.json", vec![0x33u8; 64 * 1024]);

  let mut push_times = Vec::with_capacity(5);
  let mut pull_cold_times = Vec::with_capacity(5);
  let mut pull_warm_times = Vec::with_capacity(5);
  for i in 0..5 {
    let state = Arc::new(Mutex::new(MockRegistryState::default()));
    let (reg_host, reg_handle) = spawn_mock_oci_registry(Arc::clone(&state)).await;
    let reference = format!("{reg_host}/org/plug:v{i}");
    let t0 = Instant::now();
    run_oci_push(&OciPushOptions { wasm_path: ps(&wasm_path), reference: reference.clone(), insecure_http: true, ..Default::default() }).await.unwrap();
    push_times.push(t0.elapsed().as_secs_f64() * 1000.0);

    let cache_dir = dir.join(format!("cache-{i}"));
    let out_cold = dir.join(format!("cold-{i}/plug.wasm"));
    let t1 = Instant::now();
    run_oci_pull(&OciPullOptions {
      reference: reference.clone(),
      out_path: Some(ps(&out_cold)),
      cache_dir: Some(ps(&cache_dir)),
      insecure_http: true,
      allow_unsigned_wasm: true,
      ..Default::default()
    })
    .await
    .unwrap();
    pull_cold_times.push(t1.elapsed().as_secs_f64() * 1000.0);

    let out_warm = dir.join(format!("warm-{i}/plug.wasm"));
    let t2 = Instant::now();
    run_oci_pull(&OciPullOptions { reference, out_path: Some(ps(&out_warm)), cache_dir: Some(ps(&cache_dir)), insecure_http: true, allow_unsigned_wasm: true, ..Default::default() }).await.unwrap();
    pull_warm_times.push(t2.elapsed().as_secs_f64() * 1000.0);
    reg_handle.abort();
  }
  push_times.sort_by(f64::total_cmp);
  pull_cold_times.sort_by(f64::total_cmp);
  pull_warm_times.sort_by(f64::total_cmp);
  eprintln!("BENCH oci_push_4layers: min={:.2}ms median={:.2}ms", push_times[0], push_times[2]);
  eprintln!("BENCH oci_pull_cold_4layers: min={:.2}ms median={:.2}ms", pull_cold_times[0], pull_cold_times[2]);
  eprintln!("BENCH oci_pull_warm_4layers: min={:.2}ms median={:.2}ms", pull_warm_times[0], pull_warm_times[2]);
}

#[tokio::test]
async fn oci_security_ssrf_cross_origin_auth_and_deferred_basic() {
  let dir = TestProject::new("oci-security");
  let wasm_path = dir.write_file("plug.wasm", VALID_COMPONENT_WASM_A);

  // 1. Non-same-origin loopback Bearer realm and upload Location must be rejected (SSRF protection).
  let realm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let realm_port = realm_listener.local_addr().unwrap().port();
  let realm_auth_seen = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
  let realm_auth_c = Arc::clone(&realm_auth_seen);
  let realm_handle = tokio::spawn(async move {
    loop {
      let Ok((mut s, _)) = realm_listener.accept().await else { break };
      let seen = Arc::clone(&realm_auth_c);
      tokio::spawn(async move {
        let Some((_m, _t, hdrs, _b)) = read_http_request(&mut s).await else { return };
        seen.lock().unwrap().push(hdrs.get("authorization").cloned());
        write_http_response(&mut s, "200 OK", &[("Content-Type", "application/json".into())], br#"{"token":"cross-tok"}"#).await;
      });
    }
  });

  let upload_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let upload_port = upload_listener.local_addr().unwrap().port();
  let upload_auth_seen = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
  let upload_auth_c = Arc::clone(&upload_auth_seen);
  let upload_handle = tokio::spawn(async move {
    loop {
      let Ok((mut s, _)) = upload_listener.accept().await else { break };
      let seen = Arc::clone(&upload_auth_c);
      tokio::spawn(async move {
        let Some((method, _target, hdrs, _b)) = read_http_request(&mut s).await else { return };
        seen.lock().unwrap().push((method, hdrs.get("authorization").cloned()));
        write_http_response(&mut s, "201 Created", &[], b"").await;
      });
    }
  });

  let reg_mode = Arc::new(std::sync::atomic::AtomicU8::new(0));
  let reg_mode_c = Arc::clone(&reg_mode);
  let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let reg_port = reg_listener.local_addr().unwrap().port();
  let reg_host = format!("127.0.0.1:{reg_port}");
  let reg_handle = tokio::spawn(async move {
    loop {
      let Ok((mut s, _)) = reg_listener.accept().await else { break };
      let mode = reg_mode_c.load(std::sync::atomic::Ordering::Relaxed);
      tokio::spawn(async move {
        let Some((method, target, _hdrs, _body)) = read_http_request(&mut s).await else { return };
        let path = target.split('?').next().unwrap_or(&target);
        if mode == 0 {
          let chal = format!("Bearer realm=\"http://127.0.0.1:{realm_port}/token\",service=\"test\"");
          write_http_response(&mut s, "401 Unauthorized", &[("WWW-Authenticate", chal)], b"").await;
        } else if method == "HEAD" && path.starts_with("/v2/org/plug/blobs/") {
          write_http_response(&mut s, "404 Not Found", &[], b"").await;
        } else if method == "POST" && path == "/v2/org/plug/blobs/uploads/" {
          write_http_response(&mut s, "202 Accepted", &[("Location", format!("http://127.0.0.1:{upload_port}/upload/u1"))], b"").await;
        } else {
          write_http_response(&mut s, "404 Not Found", &[], b"").await;
        }
      });
    }
  });

  let realm_err = run_oci_push(&OciPushOptions { wasm_path: ps(&wasm_path), reference: format!("{reg_host}/org/plug:v1"), insecure_http: true, ..Default::default() }).await.unwrap_err();
  assert!(realm_err.to_ascii_lowercase().contains("loopback"), "non-same-origin loopback Bearer realm must be rejected: {realm_err}");
  assert!(realm_auth_seen.lock().unwrap().is_empty(), "blocked loopback Bearer realm must never be contacted");

  reg_mode.store(1, std::sync::atomic::Ordering::Relaxed);
  let upload_err = run_oci_push(&OciPushOptions { wasm_path: ps(&wasm_path), reference: format!("{reg_host}/org/plug:v2"), insecure_http: true, ..Default::default() }).await.unwrap_err();
  assert!(upload_err.to_ascii_lowercase().contains("loopback"), "non-same-origin loopback upload Location must be rejected: {upload_err}");
  assert!(upload_auth_seen.lock().unwrap().is_empty(), "blocked loopback upload server must never be contacted");

  realm_handle.abort();
  upload_handle.abort();
  reg_handle.abort();

  // 3. Deferred Basic auth: first request omits Authorization; 401 Basic triggers Basic on retry and subsequent requests.
  #[cfg(feature = "builder")]
  {
    let basic_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let basic_host = format!("127.0.0.1:{}", basic_listener.local_addr().unwrap().port());
    let basic_seen = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let basic_seen_c = Arc::clone(&basic_seen);
    let basic_handle = tokio::spawn(async move {
      loop {
        let Ok((mut s, _)) = basic_listener.accept().await else { break };
        let seen = Arc::clone(&basic_seen_c);
        tokio::spawn(async move {
          let Some((method, target, hdrs, body)) = read_http_request(&mut s).await else { return };
          let auth = hdrs.get("authorization").cloned();
          seen.lock().unwrap().push(auth.clone());
          let expected = format!("Basic {}", base64_encode_basic("alice", "s3cr3t"));
          if auth.as_deref() != Some(expected.as_str()) {
            write_http_response(&mut s, "401 Unauthorized", &[("WWW-Authenticate", "Basic realm=\"cordis-test\"".into())], b"").await;
            return;
          }
          let path = target.split('?').next().unwrap_or(&target);
          if method == "HEAD" && path.starts_with("/v2/org/plug/blobs/") {
            write_http_response(&mut s, "200 OK", &[], b"").await;
          } else if method == "PUT" && path.starts_with("/v2/org/plug/manifests/") {
            write_http_response(&mut s, "201 Created", &[("Docker-Content-Digest", sha256_digest(&body))], b"").await;
          } else {
            write_http_response(&mut s, "404 Not Found", &[], b"").await;
          }
        });
      }
    });
    let wasm_str = ps(&wasm_path);
    let ref_str = format!("{basic_host}/org/plug:v1");
    let output = tokio::task::spawn_blocking(move || {
      use std::io::Write;
      use std::process::{Command, Stdio};
      let mut child = Command::new(env!("CARGO_BIN_EXE_cordis"))
        .args(["oci", "push", "--insecure-http", "--username", "alice", "--password-stdin", &ref_str, &wasm_str])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
      child.stdin.take().unwrap().write_all(b"s3cr3t\n").unwrap();
      child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    assert!(output.status.success(), "basic push failed: {}", String::from_utf8_lossy(&output.stderr));
    let seen = basic_seen.lock().unwrap();
    assert!(seen.len() >= 3, "expected initial unauthenticated request + Basic retry + manifest PUT: {seen:?}");
    assert!(seen[0].is_none(), "first request must NOT send Basic credentials before 401 Basic challenge: {seen:?}");
    assert!(seen.last().unwrap().as_deref().is_some_and(|a| a.starts_with("Basic ")), "subsequent requests must send Basic auth: {seen:?}");
    basic_handle.abort();
  }

  // 4. SSRF protection: private / link-local IP targets in 307 redirect, Bearer realm, and upload Location are blocked.
  let ssrf_mode = Arc::new(std::sync::atomic::AtomicU8::new(0));
  let ssrf_mode_c = Arc::clone(&ssrf_mode);
  let ssrf_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let ssrf_host = format!("127.0.0.1:{}", ssrf_listener.local_addr().unwrap().port());
  let ssrf_handle = tokio::spawn(async move {
    loop {
      let Ok((mut s, _)) = ssrf_listener.accept().await else { break };
      let mode = ssrf_mode_c.load(std::sync::atomic::Ordering::Relaxed);
      tokio::spawn(async move {
        let Some((method, target, _hdrs, _body)) = read_http_request(&mut s).await else { return };
        match mode {
          0 => {
            let chal = "Bearer realm=\"http://169.254.169.254/latest/meta-data/\",service=\"evil\"".to_owned();
            write_http_response(&mut s, "401 Unauthorized", &[("WWW-Authenticate", chal)], b"").await;
          }
          1 => {
            if method == "HEAD" {
              write_http_response(&mut s, "404 Not Found", &[], b"").await;
            } else {
              write_http_response(&mut s, "202 Accepted", &[("Location", "http://169.254.169.254/upload".into())], b"").await;
            }
          }
          _ => {
            if target.contains("/manifests/") {
              let manifest = format!(
                r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.empty.v1+json","digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2}},"layers":[{{"mediaType":"{OCI_WASM_LAYER_MEDIA_TYPE}","digest":"{}","size":{}}}]}}"#,
                sha256_digest(VALID_COMPONENT_WASM_A),
                VALID_COMPONENT_WASM_A.len()
              );
              write_http_response(&mut s, "200 OK", &[("Content-Type", "application/vnd.oci.image.manifest.v1+json".into())], manifest.as_bytes()).await;
            } else {
              write_http_response(&mut s, "307 Temporary Redirect", &[("Location", "http://169.254.169.254/latest/meta-data/".into())], b"").await;
            }
          }
        }
      });
    }
  });

  // Mode 0: Bearer realm pointing at link-local metadata IP is blocked.
  let err0 = run_oci_push(&OciPushOptions { wasm_path: ps(&wasm_path), reference: format!("{ssrf_host}/org/plug:v1"), insecure_http: true, ..Default::default() }).await.unwrap_err();
  assert!(err0.to_ascii_lowercase().contains("private") || err0.to_ascii_lowercase().contains("block") || err0.contains("169.254.169.254"), "expected SSRF block on Bearer realm, got: {err0}");

  // Mode 1: Upload Location pointing at link-local metadata IP is blocked.
  ssrf_mode.store(1, std::sync::atomic::Ordering::Relaxed);
  let err1 = run_oci_push(&OciPushOptions { wasm_path: ps(&wasm_path), reference: format!("{ssrf_host}/org/plug:v1"), insecure_http: true, ..Default::default() }).await.unwrap_err();
  assert!(err1.to_ascii_lowercase().contains("private") || err1.to_ascii_lowercase().contains("block") || err1.contains("169.254.169.254"), "expected SSRF block on upload Location, got: {err1}");

  // Mode 2: 307 blob redirect pointing at link-local metadata IP is blocked.
  ssrf_mode.store(2, std::sync::atomic::Ordering::Relaxed);
  let err2 = run_oci_pull(&OciPullOptions {
    reference: format!("{ssrf_host}/org/plug:v1"),
    out_path: Some(ps(dir.join("ssrf-out.wasm"))),
    cache_dir: Some(ps(dir.join("ssrf-cache"))),
    insecure_http: true,
    allow_unsigned_wasm: true,
    ..Default::default()
  })
  .await
  .unwrap_err();
  assert!(err2.to_ascii_lowercase().contains("private") || err2.to_ascii_lowercase().contains("block") || err2.contains("169.254.169.254"), "expected SSRF block on 307 redirect, got: {err2}");

  ssrf_handle.abort();
}

fn base64_encode_basic(user: &str, pass: &str) -> String {
  const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let raw = format!("{user}:{pass}");
  let bytes = raw.as_bytes();
  let mut out = String::new();
  let mut i = 0;
  while i < bytes.len() {
    let b0 = bytes[i];
    let b1 = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
    let b2 = if i + 2 < bytes.len() { bytes[i + 2] } else { 0 };
    let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
    out.push(TABLE[((n >> 18) & 63) as usize] as char);
    out.push(TABLE[((n >> 12) & 63) as usize] as char);
    out.push(if i + 1 < bytes.len() { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
    out.push(if i + 2 < bytes.len() { TABLE[(n & 63) as usize] as char } else { '=' });
    i += 3;
  }
  out
}

#[tokio::test]
async fn oci_concurrent_single_flight_token_sidecar_discovery_and_auth_flag_validation() {
  let dir = TestProject::new("oci-sidecar-and-auth");

  // 1. Auth flag validation at both CLI parse_args and programmatic run_oci_push/run_oci_pull (without reading stdin).
  for bad_cli in [
    &["oci", "push", "--password-stdin", "--token-env", "TOK", "--username", "u", "a.wasm", "reg.example/org/p:v1"][..],
    &["oci", "pull", "--password-stdin", "--token-env", "TOK", "--username", "u", "reg.example/org/p:v1"][..],
    &["oci", "push", "--password-stdin", "a.wasm", "reg.example/org/p:v1"][..],
    &["oci", "pull", "--password-stdin", "--username", "   ", "reg.example/org/p:v1"][..],
  ] {
    let err = parse_args(&sv(bad_cli), WorkerConfig::default()).unwrap_err();
    assert!(matches!(err, cordis_cli::CliError::Syntax(_)), "expected syntax error for {bad_cli:?}, got {err:?}");
  }
  let e_mut_push = run_oci_push(&OciPushOptions {
    wasm_path: "a.wasm".into(),
    reference: "127.0.0.1:9/org/p:v1".into(),
    username: Some("u".into()),
    password_stdin: true,
    token_env: Some("TOK".into()),
    insecure_http: true,
    ..Default::default()
  })
  .await
  .unwrap_err();
  assert!(e_mut_push.contains("cannot use") && e_mut_push.contains("--token-env"), "unexpected error: {e_mut_push}");
  let e_no_user = run_oci_pull(&OciPullOptions { reference: "127.0.0.1:9/org/p:v1".into(), password_stdin: true, insecure_http: true, ..Default::default() }).await.unwrap_err();
  assert!(e_no_user.contains("--username"), "unexpected error: {e_no_user}");
  let e_blank_user =
    run_oci_pull(&OciPullOptions { reference: "127.0.0.1:9/org/p:v1".into(), username: Some("  ".into()), password_stdin: true, insecure_http: true, ..Default::default() }).await.unwrap_err();
  assert!(e_blank_user.contains("--username"), "unexpected error: {e_blank_user}");

  // 2. `<stem>.manifest.postcard` auto-discovery, `<wasm>.postcard` precedence, and single-flight `/token` across concurrent 4-layer push/pull.
  let state = Arc::new(Mutex::new(MockRegistryState::default()));
  let (reg_host, reg_handle) = spawn_mock_oci_registry(Arc::clone(&state)).await;

  let wasm_path = dir.write_file("plug.wasm", VALID_COMPONENT_WASM_A);
  let stem_manifest = encode_postcard(&WasmPluginManifest::new("stem-plug")).unwrap();
  dir.write_file("plug.manifest.postcard", &stem_manifest);
  dir.write_file("plug.wasm.sig", b"sig-bytes");
  dir.write_file("plug.wasm.intoto.json", b"prov-bytes");

  let push_stem = run_oci_push(&OciPushOptions { wasm_path: ps(&wasm_path), reference: format!("{reg_host}/org/plug:stem"), insecure_http: true, ..Default::default() }).await.unwrap();
  assert!(push_stem.sidecars.contains(&"manifest".to_owned()), "expected <stem>.manifest.postcard auto-discovery: {:?}", push_stem.sidecars);
  assert_eq!(state.lock().unwrap().token_hits, 1, "concurrent 4-layer push must coalesce /token into 1 single-flight request");
  assert!(state.lock().unwrap().blobs.contains_key(&sha256_digest(&stem_manifest)));

  // Adding `<wasm>.postcard` must take precedence over `<stem>.manifest.postcard`.
  let wasm_postcard = encode_postcard(&WasmPluginManifest::new("wasm-plug")).unwrap();
  dir.write_file("plug.wasm.postcard", &wasm_postcard);
  let push_prec = run_oci_push(&OciPushOptions { wasm_path: ps(&wasm_path), reference: format!("{reg_host}/org/plug:prec"), insecure_http: true, ..Default::default() }).await.unwrap();
  assert!(push_prec.sidecars.contains(&"manifest".to_owned()));
  assert!(state.lock().unwrap().blobs.contains_key(&sha256_digest(&wasm_postcard)));

  // Concurrent 4-layer pull must also coalesce `/token` into 1 request.
  state.lock().unwrap().token_hits = 0;
  let pulled = dir.join("pulled-prec/plug.wasm");
  let pull_res = run_oci_pull(&OciPullOptions {
    reference: format!("{reg_host}/org/plug:prec"),
    out_path: Some(ps(&pulled)),
    cache_dir: Some(ps(dir.join("cache-prec"))),
    insecure_http: true,
    allow_unsigned_wasm: true,
    ..Default::default()
  })
  .await
  .unwrap();
  assert_eq!(pull_res.sidecars.len(), 3);
  assert_eq!(std::fs::read(dir.join("pulled-prec/plug.wasm.postcard")).unwrap(), wasm_postcard);
  assert_eq!(state.lock().unwrap().token_hits, 1, "concurrent 4-layer pull must issue only 1 /token request");

  reg_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oci_pull_verifies_schema_digest_size_provenance_and_cli_flags() {
  // 1. CLI parsing for new verification & provenance flags on `cordis oci pull`.
  let pull_act = parse_args(
    &sv(&[
      "oci", "pull", "ghcr.io/org/plug:v1", "--trust-key", "pub.pk", "--require-provenance", "--provenance-builder", "https://ci.example/b1", "--provenance-build-type", "https://ci.example/t1",
      "--allow-unsigned-wasm",
    ]),
    WorkerConfig::default(),
  )
  .unwrap();
  assert!(matches!(
    pull_act,
    CliAction::Oci(OciAction::Pull(ref o))
      if o.require_provenance
        && o.allow_unsigned_wasm
        && o.provenance_builders == vec!["https://ci.example/b1"]
        && o.provenance_build_types == vec!["https://ci.example/t1"]
  ));

  let dir = TestProject::new("oci-pull-verify");
  let kg = gen_key(&dir, "trusted", KeygenRole::WasmPlugin, None, true).unwrap();
  let pk_path = kg.trust_store_path.clone().unwrap();
  let wasm_path = dir.write_file("src/plug.wasm", VALID_COMPONENT_WASM_A);
  let manifest = WasmPluginManifest::new("plug");
  let manifest_path = dir.write_file("src/plug.wasm.postcard", encode_postcard(&manifest).unwrap());
  let builder_id = "https://ci.example.com/builders/oci@v1";
  let build_type = "https://cordis.dev/build/oci@v1";
  run_sign_wasm(&SignWasmOptions {
    wasm_path: ps(&wasm_path),
    secret_key_path: ps(&kg.secret_key_path),
    plugin_name: Some("plug".into()),
    manifest_path: Some(ps(&manifest_path)),
    provenance: true,
    builder_id: Some(builder_id.into()),
    build_type: Some(build_type.into()),
    ..Default::default()
  })
  .unwrap();

  let state = Arc::new(Mutex::new(MockRegistryState::default()));
  let (reg_host, reg_handle) = spawn_mock_oci_registry(Arc::clone(&state)).await;
  let reference = format!("{reg_host}/org/plug:v1");
  run_oci_push(&OciPushOptions { wasm_path: ps(&wasm_path), reference: reference.clone(), insecure_http: true, ..Default::default() }).await.unwrap();

  // 2. Fail-closed unsigned pull when neither `--trust-key` nor `--allow-unsigned-wasm` is set.
  let out_unsigned = dir.join("unsigned/plug.wasm");
  let err = run_oci_pull(&OciPullOptions { reference: reference.clone(), out_path: Some(ps(&out_unsigned)), insecure_http: true, ..Default::default() }).await.unwrap_err();
  assert!(err.contains("--trust-key") && err.contains("--allow-unsigned-wasm"), "unexpected unsigned error: {err}");
  assert!(!out_unsigned.exists());

  // 3. Matching provenance policy succeeds.
  let out_ok = dir.join("ok/plug.wasm");
  let ok = run_oci_pull(&OciPullOptions {
    reference: reference.clone(),
    out_path: Some(ps(&out_ok)),
    trust_keys: vec![ps(&pk_path)],
    require_provenance: true,
    provenance_builders: vec![builder_id.into()],
    provenance_build_types: vec![build_type.into()],
    cache_dir: Some(ps(dir.join("cache-ok"))),
    insecure_http: true,
    ..Default::default()
  })
  .await
  .unwrap();
  assert!(ok.verified && out_ok.is_file() && dir.join("ok/plug.wasm.intoto.json").is_file());

  // 4. Wrong provenance builder fails closed BEFORE writing files to disk.
  let out_wrong_builder = dir.join("wrong-builder/plug.wasm");
  let err = run_oci_pull(&OciPullOptions {
    reference: reference.clone(),
    out_path: Some(ps(&out_wrong_builder)),
    trust_keys: vec![ps(&pk_path)],
    require_provenance: true,
    provenance_builders: vec!["https://ci.example.com/builders/other@v1".into()],
    cache_dir: Some(ps(dir.join("cache-wb"))),
    insecure_http: true,
    ..Default::default()
  })
  .await
  .unwrap_err();
  assert!(err.contains("provenance"), "unexpected provenance policy error: {err}");
  assert!(!out_wrong_builder.exists() && !dir.join("wrong-builder/plug.wasm.intoto.json").exists());

  // 5. Unverified/forged provenance sidecar fails closed BEFORE writing to disk.
  let forged_dir = dir.join("forged-src");
  std::fs::create_dir_all(&forged_dir).unwrap();
  let forged_wasm = dir.write_file("forged-src/plug.wasm", VALID_COMPONENT_WASM_A);
  run_sign_wasm(&SignWasmOptions { wasm_path: ps(&forged_wasm), secret_key_path: ps(&kg.secret_key_path), plugin_name: Some("plug".into()), ..Default::default() }).unwrap();
  dir.write_file("forged-src/plug.wasm.intoto.json", br#"{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[]}"#);
  let forged_ref = format!("{reg_host}/org/plug:forged");
  run_oci_push(&OciPushOptions { wasm_path: ps(&forged_wasm), reference: forged_ref.clone(), insecure_http: true, ..Default::default() }).await.unwrap();
  let out_forged = dir.join("out-forged/plug.wasm");
  let err = run_oci_pull(&OciPullOptions {
    reference: forged_ref,
    out_path: Some(ps(&out_forged)),
    trust_keys: vec![ps(&pk_path)],
    cache_dir: Some(ps(dir.join("cache-forged"))),
    insecure_http: true,
    ..Default::default()
  })
  .await
  .unwrap_err();
  assert!(err.contains("provenance"), "unexpected forged provenance error: {err}");
  assert!(!out_forged.exists() && !dir.join("out-forged/plug.wasm.intoto.json").exists());

  // 6. Manifest `Docker-Content-Digest` mismatch rejected.
  state.lock().unwrap().override_manifest_digest = Some("sha256:0000000000000000000000000000000000000000000000000000000000000000".into());
  let out_bad_mdig = dir.join("bad-mdig/plug.wasm");
  let err = run_oci_pull(&OciPullOptions { reference: reference.clone(), out_path: Some(ps(&out_bad_mdig)), allow_unsigned_wasm: true, insecure_http: true, ..Default::default() }).await.unwrap_err();
  assert!(err.contains("Docker-Content-Digest") && err.contains("mismatch"), "unexpected manifest digest error: {err}");
  state.lock().unwrap().override_manifest_digest = None;

  // 7. Blob `Docker-Content-Digest` mismatch rejected.
  state.lock().unwrap().override_blob_digest = Some("sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".into());
  let out_bad_bdig = dir.join("bad-bdig/plug.wasm");
  let err = run_oci_pull(&OciPullOptions {
    reference: reference.clone(),
    out_path: Some(ps(&out_bad_bdig)),
    allow_unsigned_wasm: true,
    cache_dir: Some(ps(dir.join("cache-bad-bdig"))),
    insecure_http: true,
    ..Default::default()
  })
  .await
  .unwrap_err();
  assert!(err.contains("Docker-Content-Digest") && err.contains("mismatch"), "unexpected blob digest error: {err}");
  state.lock().unwrap().override_blob_digest = None;

  // 8. Descriptor `layer.size` mismatch rejected.
  let bad_size_manifest = format!(
    r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.empty.v1+json","digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2}},"layers":[{{"mediaType":"{OCI_WASM_LAYER_MEDIA_TYPE}","digest":"{}","size":{}}}]}}"#,
    sha256_digest(VALID_COMPONENT_WASM_A),
    VALID_COMPONENT_WASM_A.len() + 7
  );
  state.lock().unwrap().manifests.insert("bad-size".into(), bad_size_manifest.into_bytes());
  let out_bad_size = dir.join("bad-size/plug.wasm");
  let err = run_oci_pull(&OciPullOptions {
    reference: format!("{reg_host}/org/plug:bad-size"),
    out_path: Some(ps(&out_bad_size)),
    allow_unsigned_wasm: true,
    cache_dir: Some(ps(dir.join("cache-bad-size"))),
    insecure_http: true,
    ..Default::default()
  })
  .await
  .unwrap_err();
  assert!(err.contains("size mismatch"), "unexpected size mismatch error: {err}");
  assert!(!out_bad_size.exists());

  // 9. OCI Image Index and invalid schemaVersion rejected cleanly.
  let index_manifest = r#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":2}]}"#;
  state.lock().unwrap().manifests.insert("idx".into(), index_manifest.as_bytes().to_vec());
  let err = run_oci_pull(&OciPullOptions { reference: format!("{reg_host}/org/plug:idx"), allow_unsigned_wasm: true, insecure_http: true, ..Default::default() }).await.unwrap_err();
  assert!(err.to_ascii_lowercase().contains("image index"), "unexpected image index error: {err}");

  let v1_manifest = r#"{"schemaVersion":1,"layers":[]}"#;
  state.lock().unwrap().manifests.insert("v1-schema".into(), v1_manifest.as_bytes().to_vec());
  let err = run_oci_pull(&OciPullOptions { reference: format!("{reg_host}/org/plug:v1-schema"), allow_unsigned_wasm: true, insecure_http: true, ..Default::default() }).await.unwrap_err();
  assert!(err.contains("schemaVersion"), "unexpected schemaVersion error: {err}");

  // 10. Stale SLSA provenance rejected on OCI pull when --provenance-max-age or --provenance-min-finished-on is set.
  let stale_dir = dir.join("stale-prov");
  std::fs::create_dir_all(&stale_dir).unwrap();
  let stale_wasm = stale_dir.join("plug.wasm");
  std::fs::write(&stale_wasm, VALID_COMPONENT_WASM_A).unwrap();
  run_sign_wasm(&SignWasmOptions { wasm_path: ps(&stale_wasm), secret_key_path: ps(&kg.secret_key_path), plugin_name: Some("plug".into()), ..Default::default() }).unwrap();
  let stale_prov = cordis_package_wasm::sign_wasm_slsa_provenance_at(
    &cordis_cli::load_secret_key(&kg.secret_key_path).unwrap(),
    VALID_COMPONENT_WASM_A,
    "plug",
    cordis_package_wasm::DEFAULT_SLSA_BUILDER_ID,
    cordis_package_wasm::DEFAULT_SLSA_BUILD_TYPE,
    std::collections::BTreeMap::new(),
    Vec::new(),
    Some(1_000_000),
  )
  .unwrap();
  std::fs::write(stale_dir.join("plug.wasm.intoto.json"), stale_prov.to_json().unwrap()).unwrap();
  let stale_ref = format!("{reg_host}/org/plug:stale-prov");
  run_oci_push(&OciPushOptions { wasm_path: ps(&stale_wasm), reference: stale_ref.clone(), insecure_http: true, ..Default::default() }).await.unwrap();
  let out_stale = dir.join("out-stale/plug.wasm");
  let err_stale = run_oci_pull(&OciPullOptions {
    reference: stale_ref.clone(),
    out_path: Some(ps(&out_stale)),
    trust_keys: vec![ps(&pk_path)],
    require_provenance: true,
    provenance_max_age_secs: Some(60),
    cache_dir: Some(ps(dir.join("cache-stale"))),
    insecure_http: true,
    ..Default::default()
  })
  .await
  .unwrap_err();
  assert!(err_stale.contains("exceeds max_age_secs 60"), "unexpected stale OCI pull max_age error: {err_stale}");
  assert!(!out_stale.exists());

  let err_min = run_oci_pull(&OciPullOptions {
    reference: stale_ref,
    out_path: Some(ps(&out_stale)),
    trust_keys: vec![ps(&pk_path)],
    provenance_min_finished_on_unix_secs: Some(2_000_000),
    cache_dir: Some(ps(dir.join("cache-stale-min"))),
    insecure_http: true,
    ..Default::default()
  })
  .await
  .unwrap_err();
  assert!(err_min.contains("precedes policy minimum"), "unexpected stale OCI pull min_finished_on error: {err_min}");
  assert!(!out_stale.exists());

  reg_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oci_chunked_upload_empty_blob_omits_content_range() {
  let dir = TestProject::new("oci-empty-blob-chunked");
  let wasm_path = dir.write_file("plug.wasm", VALID_COMPONENT_WASM_A);
  // 0-byte sidecar triggers the body_len == 0 chunked PATCH fallback path.
  let empty_sig = dir.write_file("plug.wasm.sig", b"");

  let patch_records = Arc::new(Mutex::new(Vec::<(usize, Option<String>, Option<String>)>::new()));
  let uploads = Arc::new(Mutex::new(std::collections::HashMap::<String, Vec<u8>>::new()));
  let next_id = Arc::new(Mutex::new(0u64));
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let host = format!("127.0.0.1:{port}");

  let rec_c = Arc::clone(&patch_records);
  let up_c = Arc::clone(&uploads);
  let id_c = Arc::clone(&next_id);
  let handle = tokio::spawn(async move {
    loop {
      let Ok((mut stream, _)) = listener.accept().await else { break };
      let rec = Arc::clone(&rec_c);
      let ups = Arc::clone(&up_c);
      let ids = Arc::clone(&id_c);
      tokio::spawn(async move {
        let Some((method, target, headers, body)) = read_http_request(&mut stream).await else { return };
        let (path, _query) = target.split_once('?').unwrap_or((&target, ""));
        let (status, resp_headers): (&str, Vec<(&str, String)>) = if path.starts_with("/v2/org/plug/blobs/sha256:") && method == "HEAD" {
          ("404 Not Found", Vec::new())
        } else if path == "/v2/org/plug/blobs/uploads/" && method == "POST" {
          let uid = {
            let mut n = ids.lock().unwrap();
            *n += 1;
            format!("u{}", *n)
          };
          ups.lock().unwrap().insert(uid.clone(), Vec::new());
          ("202 Accepted", vec![("Location", format!("/v2/org/plug/blobs/uploads/{uid}"))])
        } else if let Some(uid) = path.strip_prefix("/v2/org/plug/blobs/uploads/") {
          if method == "PUT" {
            let mut g = ups.lock().unwrap();
            let key = format!("patched:{uid}");
            if !g.contains_key(&key) {
              ("405 Method Not Allowed", Vec::new())
            } else {
              let data = g.remove(uid).unwrap_or_default();
              g.remove(&key);
              let dig = sha256_digest(&data);
              ("201 Created", vec![("Docker-Content-Digest", dig)])
            }
          } else if method == "PATCH" {
            rec.lock().unwrap().push((body.len(), headers.get("content-range").cloned(), headers.get("content-length").cloned()));
            let mut g = ups.lock().unwrap();
            g.entry(uid.to_owned()).or_default().extend_from_slice(&body);
            g.insert(format!("patched:{uid}"), Vec::new());
            ("202 Accepted", vec![("Location", format!("/v2/org/plug/blobs/uploads/{uid}"))])
          } else {
            ("405 Method Not Allowed", Vec::new())
          }
        } else if path.starts_with("/v2/org/plug/manifests/") && method == "PUT" {
          let dig = sha256_digest(&body);
          ("201 Created", vec![("Docker-Content-Digest", dig)])
        } else {
          ("404 Not Found", Vec::new())
        };
        write_http_response(&mut stream, status, &resp_headers, b"").await;
      });
    }
  });

  let out = run_oci_push(&OciPushOptions { wasm_path: ps(&wasm_path), sig_path: Some(ps(&empty_sig)), reference: format!("{host}/org/plug:empty-test"), insecure_http: true, ..Default::default() })
    .await
    .expect("OCI push with 0-byte blob must succeed via chunked PATCH+PUT fallback");
  assert_eq!(out.sidecars, vec!["signature"]);

  let recs = patch_records.lock().unwrap();
  let zero_rec = recs.iter().find(|(len, _, _)| *len == 0).expect("expected a 0-byte PATCH request");
  assert_eq!(zero_rec.1, None, "0-byte PATCH must NOT send Content-Range (especially not 0-0), got: {zero_rec:?}");
  assert_eq!(zero_rec.2.as_deref(), Some("0"), "0-byte PATCH must send Content-Length: 0");

  let expected_wasm_range = format!("0-{}", VALID_COMPONENT_WASM_A.len() - 1);
  let wasm_rec = recs.iter().find(|(len, _, _)| *len == VALID_COMPONENT_WASM_A.len()).expect("expected a WASM PATCH request");
  assert_eq!(wasm_rec.1.as_deref(), Some(expected_wasm_range.as_str()));

  handle.abort();
}

#[tokio::test]
async fn oci_pull_rejects_cross_repo_plugin_swap_under_tuf_delegation() {
  use cordis_integrity::{KeyRoles, PathDelegation, TrustStore};
  let state = Arc::new(Mutex::new(MockRegistryState::default()));
  let (host, handle) = spawn_mock_oci_registry(Arc::clone(&state)).await;
  let dir = TestProject::new("oci-tuf-swap");

  let kp = MlDsa65Keypair::generate().unwrap();
  let sk_path = dir.join("delegated.sk");
  wr(&sk_path, kp.secret_key().try_to_bytes().unwrap());
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&sk_path, std::fs::Permissions::from_mode(0o600)).unwrap();
  }
  let mut store = TrustStore::new();
  store.insert_with_roles(kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  store
    .add_delegation(PathDelegation {
      name: "only-allowed".into(),
      roles: KeyRoles::WASM_PLUGIN,
      key_ids: vec![kp.public_key().key_id()],
      path_patterns: vec!["allowed-plugin".into()],
      path_hash_prefixes: vec![],
      terminating: true,
    })
    .unwrap();
  let store_path = dir.join("trust.store");
  wr(&store_path, store.to_postcard().unwrap());

  // Sign a plugin whose manifest claims `allowed-plugin`.
  let wasm_path = dir.join("allowed-plugin.wasm");
  wr(&wasm_path, VALID_COMPONENT_WASM_A);
  let manifest = WasmPluginManifest::new("allowed-plugin");
  let manifest_path = dir.join("allowed-plugin.wasm.postcard");
  wr(&manifest_path, encode_postcard(&manifest).unwrap());
  run_sign_wasm(&SignWasmOptions {
    wasm_path: ps(&wasm_path),
    secret_key_path: ps(&sk_path),
    manifest_path: Some(ps(&manifest_path)),
    plugin_name: Some("allowed-plugin".into()),
    ..Default::default()
  })
  .unwrap();

  // Push the `allowed-plugin`-named artifact into `org/plug:v1` (simulating a cross-repo swap).
  run_oci_push(&OciPushOptions { wasm_path: ps(&wasm_path), manifest_path: Some(ps(&manifest_path)), reference: format!("{host}/org/plug:v1"), insecure_http: true, ..Default::default() })
    .await
    .unwrap();

  // Pulling from `org/plug:v1` must FAIL when the trust store only delegates `allowed-plugin`,
  // because delegation binds to repo identity `plug`, not the untrusted manifest name `allowed-plugin`.
  let swap_err = run_oci_pull(&OciPullOptions {
    reference: format!("{host}/org/plug:v1"),
    out_path: Some(ps(dir.join("victim.wasm"))),
    trust_keys: vec![ps(&store_path)],
    insecure_http: true,
    ..Default::default()
  })
  .await
  .unwrap_err();
  assert!(swap_err.contains("delegation") || swap_err.contains("signature") || swap_err.contains("not authorized"), "unexpected swap error: {swap_err}");

  // Sign and push a matching `plug` artifact to `org/plug:v2` and verify pulling with a `plug` delegation SUCCEEDS.
  let plug_wasm_path = dir.join("plug.wasm");
  wr(&plug_wasm_path, VALID_COMPONENT_WASM_A);
  let plug_manifest = WasmPluginManifest::new("plug");
  let plug_manifest_path = dir.join("plug.wasm.postcard");
  wr(&plug_manifest_path, encode_postcard(&plug_manifest).unwrap());
  run_sign_wasm(&SignWasmOptions {
    wasm_path: ps(&plug_wasm_path),
    secret_key_path: ps(&sk_path),
    manifest_path: Some(ps(&plug_manifest_path)),
    plugin_name: Some("plug".into()),
    ..Default::default()
  })
  .unwrap();
  run_oci_push(&OciPushOptions { wasm_path: ps(&plug_wasm_path), manifest_path: Some(ps(&plug_manifest_path)), reference: format!("{host}/org/plug:v2"), insecure_http: true, ..Default::default() })
    .await
    .unwrap();

  let mut ok_store = TrustStore::new();
  ok_store.insert_with_roles(kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  ok_store
    .add_delegation(PathDelegation {
      name: "allow-plug".into(),
      roles: KeyRoles::WASM_PLUGIN,
      key_ids: vec![kp.public_key().key_id()],
      path_patterns: vec!["plug".into()],
      path_hash_prefixes: vec![],
      terminating: true,
    })
    .unwrap();
  let ok_store_path = dir.join("trust-ok.store");
  wr(&ok_store_path, ok_store.to_postcard().unwrap());
  let ok = run_oci_pull(&OciPullOptions {
    reference: format!("{host}/org/plug:v2"),
    out_path: Some(ps(dir.join("ok.wasm"))),
    trust_keys: vec![ps(&ok_store_path)],
    insecure_http: true,
    ..Default::default()
  })
  .await
  .expect("pulling from delegated repository must succeed");
  assert!(std::path::Path::new(&ok.wasm_path).is_file());

  handle.abort();
}

#[tokio::test]
async fn run_oci_direct_cli_parse_and_execute() {
  use cordis_cli::{CliError, RunWasmOptions, run_wasm_command_with_io};
  // 1. CLI parser routes `cordis run oci://...` to RunWasm with OCI options and guest args.
  let act =
    parse_args(&sv(&["run", "--insecure-http", "--allow-unsigned-wasm", "--cache-dir", "/tmp/oci-cache", "oci://127.0.0.1:5000/org/hello:v1", "--", "--flag", "arg1"]), WorkerConfig::default())
      .unwrap();
  match act {
    CliAction::RunWasm(o) => {
      assert_eq!(o.wasm_path, "oci://127.0.0.1:5000/org/hello:v1");
      assert!(o.oci_insecure_http);
      assert!(o.allow_unsigned_wasm);
      assert_eq!(o.oci_cache_dir.as_deref(), Some("/tmp/oci-cache"));
      assert_eq!(o.guest_args, sv(&["--flag", "arg1"]));
    }
    other => panic!("expected RunWasm for oci:// target, got {other:?}"),
  }
  // OCI-only options are rejected for local .wasm and cordis.yml targets.
  assert!(matches!(parse_args(&sv(&["run", "--insecure-http", "./tool.wasm"]), WorkerConfig::default()), Err(CliError::Syntax(_))));
  assert!(matches!(parse_args(&sv(&["run", "--insecure-http", "./cordis.yml"]), WorkerConfig::default()), Err(CliError::Syntax(_))));

  // 2. End-to-end pull-and-run of a WASI CLI component via `oci://` against local mock registry.
  let state = Arc::new(Mutex::new(MockRegistryState::default()));
  let (host, handle) = spawn_mock_oci_registry(state).await;
  let dir = TempDir::new("cordis-run-oci-direct");
  let wasm_path = dir.path().join("hello.wasm");
  let cli_wasm = wat::parse_str(
    r#"(component
      (core module $m
        (func (export "run") (result i32) (i32.const 0))
      )
      (core instance $i (instantiate $m))
      (func $run (result (result)) (canon lift (core func $i "run")))
      (instance $cli (export "run" (func $run)))
      (export "wasi:cli/run@0.2.0" (instance $cli))
    )"#,
  )
  .unwrap();
  wr(&wasm_path, &cli_wasm);

  let sk_path = dir.path().join("oci.sk");
  let pk_path = dir.path().join("oci.pk");
  keygen(&sk_path, &pk_path, true).unwrap();
  run_sign_wasm(&SignWasmOptions { wasm_path: ps(&wasm_path), secret_key_path: ps(&sk_path), plugin_name: Some("plug".into()), ..Default::default() }).unwrap();

  let oci_ref = format!("{host}/org/plug:v1");
  run_oci_push(&OciPushOptions { wasm_path: ps(&wasm_path), reference: oci_ref.clone(), insecure_http: true, ..Default::default() }).await.unwrap();

  // Signed direct OCI run with trust key succeeds.
  let out = run_wasm_command_with_io(
    &RunWasmOptions {
      wasm_path: format!("oci://{oci_ref}"),
      trust_keys: vec![ps(&pk_path)],
      allow_unsigned_wasm: false,
      oci_insecure_http: true,
      oci_cache_dir: Some(ps(dir.path().join("cache"))),
      ..Default::default()
    },
    None,
    None,
  )
  .await
  .expect("signed direct oci:// run must succeed");
  assert_eq!(out.exit_code, 0);

  // Unsigned direct OCI run without trust key or --allow-unsigned-wasm fails closed.
  let err = run_wasm_command_with_io(&RunWasmOptions { wasm_path: format!("oci://{oci_ref}"), allow_unsigned_wasm: false, oci_insecure_http: true, ..Default::default() }, None, None)
    .await
    .expect_err("direct oci:// run without trust key must fail closed");
  assert!(err.contains("--trust-key") || err.contains("unsigned"), "unexpected error: {err}");

  handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oci_upload_resolves_relative_location_against_start_url() {
  let dir = TestProject::new("oci-relative-location");
  let wasm_path = dir.write_file("plug.wasm", VALID_COMPONENT_WASM_A);

  let blobs = Arc::new(Mutex::new(FxHashMap::<String, Vec<u8>>::default()));
  let uploads = Arc::new(Mutex::new(FxHashMap::<String, Vec<u8>>::default()));
  let seen_upload_paths = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
  let next_id = Arc::new(Mutex::new(0usize));
  let chunked = Arc::new(std::sync::atomic::AtomicBool::new(false));

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let host = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());

  let blobs_c = Arc::clone(&blobs);
  let uploads_c = Arc::clone(&uploads);
  let seen_c = Arc::clone(&seen_upload_paths);
  let next_id_c = Arc::clone(&next_id);
  let chunked_c = Arc::clone(&chunked);
  let handle = tokio::spawn(async move {
    loop {
      let Ok((mut stream, _)) = listener.accept().await else { break };
      let blobs = Arc::clone(&blobs_c);
      let uploads = Arc::clone(&uploads_c);
      let seen = Arc::clone(&seen_c);
      let next_id = Arc::clone(&next_id_c);
      let chunked = Arc::clone(&chunked_c);
      tokio::spawn(async move {
        let Some((method, target, _headers, body)) = read_http_request(&mut stream).await else { return };
        let (path, query) = target.split_once('?').unwrap_or((&target, ""));
        let (status, resp_headers): (&str, Vec<(&str, String)>) = if method == "HEAD" && path.starts_with("/v2/org/plug/blobs/") {
          ("404 Not Found", Vec::new())
        } else if method == "POST" && path == "/v2/org/plug/blobs/uploads/" {
          let uid = {
            let mut n = next_id.lock().unwrap();
            *n += 1;
            format!("upload-uuid-{}", *n)
          };
          uploads.lock().unwrap().insert(uid.clone(), Vec::new());
          // Bare non-root-relative UUID (no leading `/`) must resolve against `/v2/org/plug/blobs/uploads/`.
          ("202 Accepted", vec![("Location", uid)])
        } else if let Some(uid) = path.strip_prefix("/v2/org/plug/blobs/uploads/") {
          seen.lock().unwrap().push((method.clone(), path.to_owned()));
          if method == "PUT" {
            let mut u = uploads.lock().unwrap();
            if chunked.load(std::sync::atomic::Ordering::Relaxed) && !uid.ends_with("-final") {
              ("405 Method Not Allowed", Vec::new())
            } else {
              let mut data = u.remove(uid).unwrap_or_default();
              data.extend_from_slice(&body);
              let digest = query.split('&').find_map(|p| p.strip_prefix("digest=")).map(|s| s.replace("%3A", ":").replace("%3a", ":")).unwrap_or_else(|| sha256_digest(&data));
              blobs.lock().unwrap().insert(digest.clone(), data);
              ("201 Created", vec![("Docker-Content-Digest", digest)])
            }
          } else if method == "PATCH" {
            let mut u = uploads.lock().unwrap();
            let mut data = u.remove(uid).unwrap_or_default();
            data.extend_from_slice(&body);
            let next_uid = format!("{uid}-final");
            u.insert(next_uid.clone(), data);
            ("202 Accepted", vec![("Location", next_uid)])
          } else {
            ("405 Method Not Allowed", Vec::new())
          }
        } else if method == "PUT" && path.starts_with("/v2/org/plug/manifests/") {
          ("201 Created", vec![("Docker-Content-Digest", sha256_digest(&body))])
        } else {
          ("404 Not Found", Vec::new())
        };
        write_http_response(&mut stream, status, &resp_headers, b"").await;
      });
    }
  });

  // 1. Monolithic PUT resolves bare UUID Location against start_url.
  let out1 = run_oci_push(&OciPushOptions { wasm_path: ps(&wasm_path), reference: format!("{host}/org/plug:v1"), insecure_http: true, ..Default::default() })
    .await
    .expect("OCI push with bare relative Location must succeed");
  assert_eq!(out1.layers_uploaded, 2);
  assert!(blobs.lock().unwrap().contains_key(&sha256_digest(VALID_COMPONENT_WASM_A)));

  // 2. Chunked PATCH + relative Location + final PUT also resolves under `/v2/org/plug/blobs/uploads/`.
  blobs.lock().unwrap().clear();
  chunked.store(true, std::sync::atomic::Ordering::Relaxed);
  let out2 = run_oci_push(&OciPushOptions { wasm_path: ps(&wasm_path), reference: format!("{host}/org/plug:v2"), insecure_http: true, ..Default::default() })
    .await
    .expect("OCI chunked push with bare relative Location must succeed");
  assert_eq!(out2.layers_uploaded, 2);
  assert!(blobs.lock().unwrap().contains_key(&sha256_digest(VALID_COMPONENT_WASM_A)));

  let recorded = seen_upload_paths.lock().unwrap();
  assert!(recorded.iter().any(|(m, p)| m == "PUT" && p.starts_with("/v2/org/plug/blobs/uploads/upload-uuid-")), "expected PUT under start_url path, got: {recorded:?}");
  assert!(recorded.iter().any(|(m, p)| m == "PATCH" && p.starts_with("/v2/org/plug/blobs/uploads/upload-uuid-")), "expected PATCH under start_url path, got: {recorded:?}");
  assert!(recorded.iter().any(|(m, p)| m == "PUT" && p.ends_with("-final")), "expected final PUT to relative PATCH Location, got: {recorded:?}");

  handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oci_concurrent_upload_enforces_pull_vs_pull_push_bearer_scopes() {
  use tokio::sync::Notify;

  let dir = TestProject::new("oci-bearer-scope");
  let wasm_path = dir.write_file("plug.wasm", VALID_COMPONENT_WASM_A);
  let sig_bytes = b"mock-signature-payload";
  dir.write_file("plug.wasm.sig", sig_bytes);

  let config_digest = sha256_digest(b"{}");
  let wasm_digest = sha256_digest(VALID_COMPONENT_WASM_A);
  let sig_digest = sha256_digest(sig_bytes);

  let blobs = Arc::new(Mutex::new(FxHashMap::<String, Vec<u8>>::default()));
  let uploads = Arc::new(Mutex::new(FxHashMap::<String, Vec<u8>>::default()));
  let next_id = Arc::new(Mutex::new(0usize));
  let pull_token_hits = Arc::new(Mutex::new(0usize));
  let push_token_hits = Arc::new(Mutex::new(0usize));
  let pull_token_in_flight = Arc::new(Notify::new());
  let post_401_sent = Arc::new(Notify::new());
  let push_token_issued = Arc::new(Notify::new());

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let host = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
  let host_c = host.clone();

  let blobs_c = Arc::clone(&blobs);
  let uploads_c = Arc::clone(&uploads);
  let next_id_c = Arc::clone(&next_id);
  let pull_hits_c = Arc::clone(&pull_token_hits);
  let push_hits_c = Arc::clone(&push_token_hits);
  let pull_in_flight_c = Arc::clone(&pull_token_in_flight);
  let post_401_c = Arc::clone(&post_401_sent);
  let push_issued_c = Arc::clone(&push_token_issued);
  let cfg_dig_c = config_digest.clone();
  let sig_dig_c = sig_digest.clone();

  let handle = tokio::spawn(async move {
    loop {
      let Ok((mut stream, _)) = listener.accept().await else { break };
      let reg_host = host_c.clone();
      let blobs = Arc::clone(&blobs_c);
      let uploads = Arc::clone(&uploads_c);
      let next_id = Arc::clone(&next_id_c);
      let pull_hits = Arc::clone(&pull_hits_c);
      let push_hits = Arc::clone(&push_hits_c);
      let pull_in_flight = Arc::clone(&pull_in_flight_c);
      let post_401 = Arc::clone(&post_401_c);
      let push_issued = Arc::clone(&push_issued_c);
      let cfg_dig = cfg_dig_c.clone();
      let sig_dig = sig_dig_c.clone();
      tokio::spawn(async move {
        let Some((method, target, headers, body)) = read_http_request(&mut stream).await else { return };
        let (path, query) = target.split_once('?').unwrap_or((&target, ""));
        if path == "/token" {
          let is_push = query.contains("push");
          if is_push {
            *push_hits.lock().unwrap() += 1;
            push_issued.notify_one();
            write_http_response(&mut stream, "200 OK", &[("Content-Type", "application/json".into())], br#"{"token":"tok-pull-push"}"#).await;
          } else {
            *pull_hits.lock().unwrap() += 1;
            // Signal HEAD(config) to proceed to POST while this pull-only refresh holds refresh_lock.
            pull_in_flight.notify_one();
            // Wait until POST(config) has received its 401 (pull,push) before returning tok-pull.
            post_401.notified().await;
            write_http_response(&mut stream, "200 OK", &[("Content-Type", "application/json".into())], br#"{"token":"tok-pull"}"#).await;
          }
          return;
        }

        let auth = headers.get("authorization").map(String::as_str);
        if method == "HEAD"
          && let Some(dig) = path.strip_prefix("/v2/org/plug/blobs/")
        {
          if dig == cfg_dig && auth.is_none() {
            // Wait until wasm's pull-only /token request is in-flight, then let config proceed straight to POST without a token.
            pull_in_flight.notified().await;
            write_http_response(&mut stream, "404 Not Found", &[], b"").await;
            return;
          }
          if dig == sig_dig && auth.is_none() {
            // Wait until tok-pull-push has been issued, then challenge sig with pull-only scope to verify reuse without downgrade.
            push_issued.notified().await;
            let chal = format!("Bearer realm=\"http://{reg_host}/token\",service=\"mock-reg\",scope=\"repository:org/plug:pull\"");
            write_http_response(&mut stream, "401 Unauthorized", &[("WWW-Authenticate", chal)], b"").await;
            return;
          }
          if !matches!(auth, Some("Bearer tok-pull" | "Bearer tok-pull-push")) {
            let chal = format!("Bearer realm=\"http://{reg_host}/token\",service=\"mock-reg\",scope=\"repository:org/plug:pull\"");
            write_http_response(&mut stream, "401 Unauthorized", &[("WWW-Authenticate", chal)], b"").await;
            return;
          }
          let status = if blobs.lock().unwrap().contains_key(dig) { "200 OK" } else { "404 Not Found" };
          write_http_response(&mut stream, status, &[], b"").await;
          return;
        }

        // All mutating endpoints strictly require the `pull,push` token.
        if auth != Some("Bearer tok-pull-push") {
          let chal = format!("Bearer realm=\"http://{reg_host}/token\",service=\"mock-reg\",scope=\"repository:org/plug:pull,push\"");
          write_http_response(&mut stream, "401 Unauthorized", &[("WWW-Authenticate", chal)], b"").await;
          if method == "POST" && auth.is_none() {
            post_401.notify_one();
          }
          return;
        }

        let (status, resp_headers): (&str, Vec<(&str, String)>) = if method == "POST" && path == "/v2/org/plug/blobs/uploads/" {
          let uid = {
            let mut n = next_id.lock().unwrap();
            *n += 1;
            format!("s{}", *n)
          };
          uploads.lock().unwrap().insert(uid.clone(), Vec::new());
          ("202 Accepted", vec![("Location", format!("/v2/org/plug/blobs/uploads/{uid}"))])
        } else if let Some(uid) = path.strip_prefix("/v2/org/plug/blobs/uploads/") {
          if method == "PUT" {
            let mut data = uploads.lock().unwrap().remove(uid).unwrap_or_default();
            data.extend_from_slice(&body);
            let digest = query.split('&').find_map(|p| p.strip_prefix("digest=")).map(|s| s.replace("%3A", ":").replace("%3a", ":")).unwrap_or_else(|| sha256_digest(&data));
            blobs.lock().unwrap().insert(digest.clone(), data);
            ("201 Created", vec![("Docker-Content-Digest", digest)])
          } else {
            ("405 Method Not Allowed", Vec::new())
          }
        } else if method == "PUT" && path.starts_with("/v2/org/plug/manifests/") {
          ("201 Created", vec![("Docker-Content-Digest", sha256_digest(&body))])
        } else {
          ("404 Not Found", Vec::new())
        };
        write_http_response(&mut stream, status, &resp_headers, b"").await;
      });
    }
  });

  let out = run_oci_push(&OciPushOptions { wasm_path: ps(&wasm_path), reference: format!("{host}/org/plug:v1"), insecure_http: true, ..Default::default() })
    .await
    .expect("concurrent OCI push across pull and pull,push scopes must succeed");
  assert_eq!(out.layers_uploaded, 3);
  assert_eq!(*pull_token_hits.lock().unwrap(), 1, "pull,push cached token must satisfy subsequent pull challenge without extra /token call");
  assert_eq!(*push_token_hits.lock().unwrap(), 1, "concurrent push operations must coalesce pull,push /token exchange into 1 call");
  {
    let b = blobs.lock().unwrap();
    assert!(b.contains_key(&config_digest) && b.contains_key(&wasm_digest) && b.contains_key(&sig_digest));
  }

  handle.abort();
}

#[tokio::test]
async fn oci_pull_rejects_duplicate_layers_and_supports_plugin_name_override() {
  use cordis_integrity::{KeyRoles, MlDsa65Keypair, PathDelegation, TrustStore};
  let dir = TestProject::new("oci-dup-and-plugin-name");

  // 1. CLI parsing for `--plugin-name` on `oci pull`.
  let parsed = parse_args(&sv(&["oci", "pull", "--plugin-name", "custom-plug", "127.0.0.1:5000/org/plug:v1"]), WorkerConfig::default()).unwrap();
  match parsed {
    CliAction::Oci(OciAction::Pull(opts)) => assert_eq!(opts.plugin_name.as_deref(), Some("custom-plug")),
    other => panic!("expected OciPull, got {other:?}"),
  }

  // 2. Duplicate layer rejection in a single pass.
  let wasm_digest = sha256_digest(VALID_COMPONENT_WASM_A);
  let dup_manifest = format!(
    r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.empty.v1+json","digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2}},"layers":[{{"mediaType":"{OCI_WASM_LAYER_MEDIA_TYPE}","digest":"{wasm_digest}","size":{len}}},{{"mediaType":"{OCI_WASM_LAYER_MEDIA_TYPE}","digest":"{wasm_digest}","size":{len}}}]}}"#,
    len = VALID_COMPONENT_WASM_A.len()
  );
  let dup_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let dup_host = format!("127.0.0.1:{}", dup_listener.local_addr().unwrap().port());
  let dup_body = dup_manifest.into_bytes();
  let dup_handle = tokio::spawn(async move {
    loop {
      let Ok((mut s, _)) = dup_listener.accept().await else { break };
      let body = dup_body.clone();
      tokio::spawn(async move {
        let Some((_m, _t, _h, _b)) = read_http_request(&mut s).await else { return };
        write_http_response(&mut s, "200 OK", &[("Content-Type", "application/vnd.oci.image.manifest.v1+json".into())], &body).await;
      });
    }
  });
  let dup_err = run_oci_pull(&OciPullOptions {
    reference: format!("{dup_host}/org/plug:dup"),
    out_path: Some(ps(dir.join("dup.wasm"))),
    cache_dir: Some(ps(dir.join("dup-cache"))),
    insecure_http: true,
    allow_unsigned_wasm: true,
    ..Default::default()
  })
  .await
  .unwrap_err();
  assert!(dup_err.contains("duplicate"), "expected duplicate layer rejection, got: {dup_err}");
  dup_handle.abort();

  // 3. `--plugin-name` override satisfies TUF path delegation when OCI repo tail differs.
  let state = Arc::new(Mutex::new(MockRegistryState::default()));
  let (reg_host, reg_handle) = spawn_mock_oci_registry(Arc::clone(&state)).await;
  let wasm_path = dir.write_file("plug.wasm", VALID_COMPONENT_WASM_A);
  let kp = MlDsa65Keypair::generate().unwrap();
  let sk_path = dir.write_file("k.sk", kp.secret_key().try_to_bytes().unwrap());
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&sk_path, std::fs::Permissions::from_mode(0o600)).unwrap();
  }
  run_sign_wasm(&SignWasmOptions { wasm_path: ps(&wasm_path), secret_key_path: ps(&sk_path), plugin_name: Some("delegated-name".into()), ..Default::default() }).unwrap();

  let mut store = TrustStore::new();
  store.insert_with_roles(kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  store
    .add_delegation(PathDelegation {
      name: "only-delegated".into(),
      roles: KeyRoles::WASM_PLUGIN,
      key_ids: vec![kp.public_key().key_id()],
      path_patterns: vec!["delegated-name".into()],
      path_hash_prefixes: vec![],
      terminating: true,
    })
    .unwrap();
  let store_path = dir.write_file("trust.store", store.to_postcard().unwrap());

  let reference = format!("{reg_host}/org/plug:v1");
  run_oci_push(&OciPushOptions { wasm_path: ps(&wasm_path), reference: reference.clone(), insecure_http: true, ..Default::default() }).await.unwrap();

  // Without `--plugin-name`, repo tail "plug" does not match delegation for "delegated-name".
  let err_no_override = run_oci_pull(&OciPullOptions {
    reference: reference.clone(),
    out_path: Some(ps(dir.join("no-override.wasm"))),
    trust_keys: vec![ps(&store_path)],
    cache_dir: Some(ps(dir.join("c1"))),
    insecure_http: true,
    ..Default::default()
  })
  .await
  .unwrap_err();
  assert!(err_no_override.contains("delegat") || err_no_override.contains("trust") || err_no_override.contains("signature"), "unexpected err: {err_no_override}");

  // With `--plugin-name delegated-name`, TUF delegation succeeds.
  let ok_override = run_oci_pull(&OciPullOptions {
    reference,
    out_path: Some(ps(dir.join("with-override.wasm"))),
    trust_keys: vec![ps(&store_path)],
    plugin_name: Some("delegated-name".into()),
    cache_dir: Some(ps(dir.join("c2"))),
    insecure_http: true,
    ..Default::default()
  })
  .await
  .expect("pull with matching --plugin-name override must succeed");
  assert!(ok_override.verified);
  reg_handle.abort();
}

#[tokio::test]
async fn oci_push_normalizes_yaml_and_json_manifests_and_enforces_redirect_limits() {
  let dir = TestProject::new("oci-manifest-norm-and-redirects");
  let state = Arc::new(Mutex::new(MockRegistryState::default()));
  let (reg_host, reg_handle) = spawn_mock_oci_registry(Arc::clone(&state)).await;
  let wasm_path = dir.write_file("plug.wasm", VALID_COMPONENT_WASM_A);

  // 1. YAML manifest normalized to canonical postcard on push.
  let yaml_manifest = dir.write_file("plug.manifest.yml", "name: yaml-plug\nallowed_events:\n  - demo:evt\n");
  let push_yaml =
    run_oci_push(&OciPushOptions { wasm_path: ps(&wasm_path), manifest_path: Some(ps(&yaml_manifest)), reference: format!("{reg_host}/org/plug:yaml"), insecure_http: true, ..Default::default() })
      .await
      .expect("YAML manifest must normalize to postcard on push");
  assert!(push_yaml.sidecars.contains(&"manifest".to_owned()));

  let pulled_yaml = dir.join("out-yaml/plug.wasm");
  run_oci_pull(&OciPullOptions {
    reference: format!("{reg_host}/org/plug:yaml"),
    out_path: Some(ps(&pulled_yaml)),
    cache_dir: Some(ps(dir.join("cache-yaml"))),
    insecure_http: true,
    allow_unsigned_wasm: true,
    ..Default::default()
  })
  .await
  .unwrap();
  let decoded_yaml: WasmPluginManifest = cordis_package_wasm::decode_postcard(&std::fs::read(dir.join("out-yaml/plug.wasm.postcard")).unwrap()).unwrap();
  assert_eq!(decoded_yaml.name, "yaml-plug");

  // 2. JSON manifest normalized to canonical postcard on push.
  let json_manifest = dir.write_file("plug.manifest.json", r#"{"name":"json-plug","allowed_events":["demo:evt"]}"#);
  run_oci_push(&OciPushOptions { wasm_path: ps(&wasm_path), manifest_path: Some(ps(&json_manifest)), reference: format!("{reg_host}/org/plug:json"), insecure_http: true, ..Default::default() })
    .await
    .expect("JSON manifest must normalize to postcard on push");
  let pulled_json = dir.join("out-json/plug.wasm");
  run_oci_pull(&OciPullOptions {
    reference: format!("{reg_host}/org/plug:json"),
    out_path: Some(ps(&pulled_json)),
    cache_dir: Some(ps(dir.join("cache-json"))),
    insecure_http: true,
    allow_unsigned_wasm: true,
    ..Default::default()
  })
  .await
  .unwrap();
  let decoded_json: WasmPluginManifest = cordis_package_wasm::decode_postcard(&std::fs::read(dir.join("out-json/plug.wasm.postcard")).unwrap()).unwrap();
  assert_eq!(decoded_json.name, "json-plug");
  reg_handle.abort();

  // 3. Same-origin loopback 307 redirect succeeds, while >10 redirects hit the bounded hop limit.
  let wasm_digest = sha256_digest(VALID_COMPONENT_WASM_A);
  let manifest_json = format!(
    r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.empty.v1+json","digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2}},"layers":[{{"mediaType":"{OCI_WASM_LAYER_MEDIA_TYPE}","digest":"{wasm_digest}","size":{}}}]}}"#,
    VALID_COMPONENT_WASM_A.len()
  );
  let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let redir_host = format!("127.0.0.1:{}", redir_listener.local_addr().unwrap().port());
  let manifest_bytes = manifest_json.into_bytes();
  let redir_handle = tokio::spawn(async move {
    loop {
      let Ok((mut s, _)) = redir_listener.accept().await else { break };
      let mb = manifest_bytes.clone();
      tokio::spawn(async move {
        let Some((_m, target, _h, _b)) = read_http_request(&mut s).await else { return };
        if target.contains("/manifests/ok") {
          write_http_response(&mut s, "200 OK", &[("Content-Type", "application/vnd.oci.image.manifest.v1+json".into())], &mb).await;
        } else if target.contains("/manifests/loop") {
          write_http_response(&mut s, "307 Temporary Redirect", &[("Location", "/v2/org/plug/manifests/loop".into())], b"").await;
        } else if target.contains("/blobs/sha256:") {
          write_http_response(&mut s, "307 Temporary Redirect", &[("Location", "/same-origin-blob".into())], b"").await;
        } else if target == "/same-origin-blob" {
          write_http_response(&mut s, "200 OK", &[], VALID_COMPONENT_WASM_A).await;
        } else {
          write_http_response(&mut s, "404 Not Found", &[], b"").await;
        }
      });
    }
  });

  let ok_pull = run_oci_pull(&OciPullOptions {
    reference: format!("{redir_host}/org/plug:ok"),
    out_path: Some(ps(dir.join("redir-ok/plug.wasm"))),
    cache_dir: Some(ps(dir.join("cache-redir-ok"))),
    insecure_http: true,
    allow_unsigned_wasm: true,
    ..Default::default()
  })
  .await
  .expect("same-origin loopback redirect must succeed");
  assert_eq!(ok_pull.wasm_bytes, VALID_COMPONENT_WASM_A.len());

  let loop_err = run_oci_pull(&OciPullOptions {
    reference: format!("{redir_host}/org/plug:loop"),
    out_path: Some(ps(dir.join("redir-loop/plug.wasm"))),
    cache_dir: Some(ps(dir.join("cache-redir-loop"))),
    insecure_http: true,
    allow_unsigned_wasm: true,
    ..Default::default()
  })
  .await
  .unwrap_err();
  assert!(loop_err.contains("redirect") && loop_err.contains("10"), "expected >10 redirect limit error, got: {loop_err}");
  redir_handle.abort();
}
