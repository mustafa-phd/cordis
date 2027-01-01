use crate::common::*;
use cordis_cli::{
  AuthChallenge, CliAction, OCI_MANIFEST_LAYER_MEDIA_TYPE, OCI_PROVENANCE_LAYER_MEDIA_TYPE, OCI_SIG_LAYER_MEDIA_TYPE, OCI_WASM_LAYER_MEDIA_TYPE, OciAction, OciPullOptions, OciPushOptions,
  OciReference, Shell, WorkerConfig, encode_postcard, generate_completions, load_docker_auth_map, parse_args, parse_www_authenticate, run_oci_pull, run_oci_push, sha256_digest,
};
use cordis_integrity::{FxHashMap, MlDsa65Keypair, PostcardCodec};
use cordis_package_wasm::{WasmPluginManifest, sign_wasm_artifact};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Default)]
struct MockRegistryState {
  blobs: FxHashMap<String, Vec<u8>>,
  uploads: FxHashMap<String, Vec<u8>>,
  manifests: FxHashMap<String, Vec<u8>>,
  blob_gets: usize,
  redirect_blob_to: Option<String>,
  next_upload_id: usize,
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
  let mut resp = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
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
                ("200 OK", vec![("Docker-Content-Digest", dig.to_owned())], b)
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
                let dig = sha256_digest(&m);
                ("200 OK", vec![("Content-Type", "application/vnd.oci.image.manifest.v1+json".into()), ("Docker-Content-Digest", dig)], m)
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
  let kp = MlDsa65Keypair::generate().unwrap();
  let wrong_kp = MlDsa65Keypair::generate().unwrap();
  let pk_path = dir.write_file("trusted.pk", kp.public_key().to_postcard().unwrap());
  let wrong_pk_path = dir.write_file("wrong.pk", wrong_kp.public_key().to_postcard().unwrap());

  // Prepare a signed WASM component with manifest + signature + provenance sidecars.
  let wasm_path = dir.write_file("src/plug.wasm", VALID_COMPONENT_WASM_A);
  let manifest = WasmPluginManifest::new("plug");
  let sig = sign_wasm_artifact(kp.secret_key(), VALID_COMPONENT_WASM_A, Some("plug".into()), Some(&manifest)).unwrap();
  let manifest_bytes = encode_postcard(&manifest).unwrap();
  let sig_bytes = encode_postcard(&sig).unwrap();
  let prov_bytes = br#"{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[]}"#;
  dir.write_file("src/plug.wasm.postcard", &manifest_bytes);
  dir.write_file("src/plug.wasm.sig", &sig_bytes);
  dir.write_file("src/plug.wasm.intoto.json", prov_bytes);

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

  // 5. Cross-origin blob redirect must strip the Authorization header.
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
  let pull_cdn = run_oci_pull(&OciPullOptions { reference, out_path: Some(ps(&pulled_cdn)), cache_dir: Some(ps(dir.join("empty-cache"))), insecure_http: true, ..Default::default() }).await.unwrap();
  assert_eq!(pull_cdn.wasm_bytes, VALID_COMPONENT_WASM_A.len());
  let observed = seen_auth.lock().unwrap();
  assert!(!observed.is_empty() && observed.iter().all(Option::is_none), "cross-origin redirect must strip Authorization header: {observed:?}");

  cdn_handle.abort();
  reg_handle.abort();
}
