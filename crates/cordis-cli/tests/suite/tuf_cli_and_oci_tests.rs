use crate::common::{TestProject, VALID_COMPONENT_WASM, assert_err_contains, gen_key, ps, sv};
use cordis_cli::{
  CliAction, KeygenRole, TrustAction, TrustAddOptions, TrustCommandOutput, TrustInitOptions, TrustInspectTufOptions, TrustSignSnapshotOptions, TrustSignTargetsOptions, TrustSignTimestampOptions,
  TrustVerifyTufOptions, WorkerConfig, parse_args, run_trust,
};
use cordis_integrity::{KeyRoles, current_unix_secs};

#[test]
fn cli_parses_tuf_flags_and_trust_subcommands() {
  for (raw, exp) in [("timestamp", KeygenRole::Timestamp), ("snapshot", KeygenRole::Snapshot), ("targets", KeygenRole::Targets)] {
    assert!(matches!(parse_args(&sv(&["keygen", "--role", raw]), WorkerConfig::default()).unwrap(), CliAction::Keygen(o) if o.role == exp));
  }

  let CliAction::Run(run_opts) = parse_args(&sv(&["run", "--require-tuf", "--tuf-state", "state.postcard", "--tuf-targets-threshold", "2"]), WorkerConfig::default()).unwrap() else {
    panic!("expected Run");
  };
  assert!(run_opts.config.require_tuf);
  assert_eq!(run_opts.config.tuf_state.as_deref(), Some("state.postcard"));
  assert_eq!(run_opts.config.tuf_targets_threshold, Some(2));

  assert!(matches!(
    parse_args(
      &sv(&["trust", "sign-targets", "t.store", "--version", "1", "--expires-at", "9999", "--out", "targets.postcard", "--target", "p.wasm", "--key", "k.sk"]),
      WorkerConfig::default(),
    )
    .unwrap(),
    CliAction::Trust(TrustAction::SignTargets(ref o)) if o.store_path == "t.store" && o.version == 1 && o.expires_at == 9999 && o.targets == vec!["p.wasm"]
  ));
  assert!(matches!(
    parse_args(
      &sv(&["trust", "sign-snapshot", "t.store", "--version", "2", "--expires-at", "9999", "--out", "snap.postcard", "--tuf-targets", "targets.postcard", "--key", "k.sk"]),
      WorkerConfig::default(),
    )
    .unwrap(),
    CliAction::Trust(TrustAction::SignSnapshot(ref o)) if o.store_path == "t.store" && o.version == 2 && o.targets_files == vec!["targets.postcard"]
  ));
  assert!(matches!(
    parse_args(
      &sv(&["trust", "sign-timestamp", "t.store", "--version", "3", "--expires-at", "9999", "--out", "ts.postcard", "--tuf-snapshot", "snap.postcard", "--key", "k.sk"]),
      WorkerConfig::default(),
    )
    .unwrap(),
    CliAction::Trust(TrustAction::SignTimestamp(ref o)) if o.store_path == "t.store" && o.version == 3 && o.snapshot_path == "snap.postcard"
  ));
  assert!(matches!(
    parse_args(
      &sv(&[
        "trust",
        "verify-tuf",
        "t.store",
        "--tuf-timestamp",
        "ts.postcard",
        "--tuf-snapshot",
        "snap.postcard",
        "--tuf-targets",
        "targets.postcard",
        "--tuf-state",
        "state.postcard",
        "--tuf-targets-threshold",
        "2",
      ]),
      WorkerConfig::default(),
    )
    .unwrap(),
    CliAction::Trust(TrustAction::VerifyTuf(ref o)) if o.store_path == "t.store" && o.state_path.as_deref() == Some("state.postcard") && o.targets_threshold == 2
  ));
  assert!(matches!(
    parse_args(&sv(&["trust", "inspect-tuf", "ts.postcard", "--json"]), WorkerConfig::default()).unwrap(),
    CliAction::Trust(TrustAction::InspectTuf(ref o)) if o.path == "ts.postcard" && o.json
  ));
}

#[test]
fn trust_tuf_sign_inspect_verify_and_rollback_expiry_mix_and_match_rejection() {
  let dir = TestProject::new("trust-tuf-e2e");
  let store_path = dir.path().join("trust.postcard");
  let state_path = dir.path().join("tuf-state.postcard");
  let wasm_v1 = dir.write_file("plugin.wasm", VALID_COMPONENT_WASM);
  let mut wasm_v2_bytes = VALID_COMPONENT_WASM.to_vec();
  wasm_v2_bytes.extend_from_slice(&[0x00, 0x01, 0x00]);
  let wasm_v2 = dir.write_file("plugin-v2.wasm", &wasm_v2_bytes);

  // Provision role-scoped keys for root, timestamp, snapshot, targets.
  let root_kg = gen_key(&dir, "root", KeygenRole::Root, None, true).unwrap();
  let ts_kg = gen_key(&dir, "ts", KeygenRole::Timestamp, None, true).unwrap();
  let snap_kg = gen_key(&dir, "snap", KeygenRole::Snapshot, None, true).unwrap();
  let tgt_kg = gen_key(&dir, "tgt", KeygenRole::Targets, None, true).unwrap();
  assert_eq!(cordis_package_wasm::load_trust_store_from_path(ts_kg.trust_store_path.as_ref().unwrap()).unwrap().roles(&ts_kg.key_id), Some(KeyRoles::TIMESTAMP));
  assert_eq!(cordis_package_wasm::load_trust_store_from_path(snap_kg.trust_store_path.as_ref().unwrap()).unwrap().roles(&snap_kg.key_id), Some(KeyRoles::SNAPSHOT));
  assert_eq!(cordis_package_wasm::load_trust_store_from_path(tgt_kg.trust_store_path.as_ref().unwrap()).unwrap().roles(&tgt_kg.key_id), Some(KeyRoles::TARGETS));

  // Build combined TrustStore via `cordis trust init` (with root key) + `cordis trust add`.
  run_trust(&TrustAction::Init(TrustInitOptions {
    store_path: ps(&store_path),
    public_key_path: Some(ps(&root_kg.public_key_path)),
    role: Some("root".into()),
    not_before: None,
    key_expires_at: None,
    signer_name: Some("root-signer".into()),
    force: true,
    json: false,
  }))
  .unwrap();
  for (pk, role) in [(&ts_kg.public_key_path, "timestamp"), (&snap_kg.public_key_path, "snapshot"), (&tgt_kg.public_key_path, "targets")] {
    run_trust(&TrustAction::Add(TrustAddOptions {
      store_path: ps(&store_path),
      public_key_path: ps(pk),
      role: Some(role.into()),
      not_before: None,
      key_expires_at: None,
      signer_name: None,
      root_key_path: Some(ps(&root_kg.secret_key_path)),
      key_env: None,
      password_stdin: false,
      expires_at: None,
      out_path: None,
      json: false,
    }))
    .unwrap();
  }

  let future = current_unix_secs("test").unwrap() + 86_400;

  // Sign v1 chain: targets -> snapshot -> timestamp.
  let tgt_v1 = dir.path().join("targets-v1.postcard");
  let snap_v1 = dir.path().join("snapshot-v1.postcard");
  let ts_v1 = dir.path().join("timestamp-v1.postcard");
  run_trust(&TrustAction::SignTargets(TrustSignTargetsOptions {
    store_path: ps(&store_path),
    out_path: ps(&tgt_v1),
    role_name: "targets".into(),
    version: 1,
    expires_at: future,
    targets: vec![ps(&wasm_v1)],
    signing_keys: vec![ps(&tgt_kg.secret_key_path)],
    key_env: None,
    password_stdin: false,
    json: false,
  }))
  .unwrap();
  run_trust(&TrustAction::SignSnapshot(TrustSignSnapshotOptions {
    store_path: ps(&store_path),
    out_path: ps(&snap_v1),
    version: 1,
    expires_at: future,
    targets_files: vec![ps(&tgt_v1)],
    signing_key_path: Some(ps(&snap_kg.secret_key_path)),
    key_env: None,
    password_stdin: false,
    json: false,
  }))
  .unwrap();
  run_trust(&TrustAction::SignTimestamp(TrustSignTimestampOptions {
    store_path: ps(&store_path),
    out_path: ps(&ts_v1),
    version: 1,
    expires_at: future,
    snapshot_path: ps(&snap_v1),
    signing_key_path: Some(ps(&ts_kg.secret_key_path)),
    key_env: None,
    password_stdin: false,
    json: false,
  }))
  .unwrap();

  // Inspect all three metadata files.
  for (p, kind) in [(&ts_v1, "timestamp"), (&snap_v1, "snapshot"), (&tgt_v1, "targets")] {
    let TrustCommandOutput::InspectTuf(info) = run_trust(&TrustAction::InspectTuf(TrustInspectTufOptions { path: ps(p), json: false })).unwrap() else {
      panic!("expected InspectTuf");
    };
    assert_eq!(info.kind, kind);
    assert_eq!(info.version, Some(1));
  }

  // Verify v1 against plugin.wasm and persist state.
  let TrustCommandOutput::VerifyTuf(v1_out) = run_trust(&TrustAction::VerifyTuf(TrustVerifyTufOptions {
    store_path: ps(&store_path),
    timestamp_path: ps(&ts_v1),
    snapshot_path: ps(&snap_v1),
    targets_path: Some(ps(&tgt_v1)),
    target_files: vec![ps(&wasm_v1)],
    state_path: Some(ps(&state_path)),
    targets_threshold: 1,
    now: None,
    json: false,
  }))
  .unwrap() else {
    panic!("expected VerifyTuf");
  };
  assert_eq!((v1_out.timestamp_version, v1_out.snapshot_version, v1_out.targets_version), (1, 1, Some(1)));
  assert_eq!(v1_out.targets_verified, 1);

  // Inspect persisted state file.
  let TrustCommandOutput::InspectTuf(st_info) = run_trust(&TrustAction::InspectTuf(TrustInspectTufOptions { path: ps(&state_path), json: false })).unwrap() else {
    panic!("expected InspectTuf for state");
  };
  assert_eq!(st_info.kind, "state");

  // Sign & verify v2 chain.
  let tgt_v2 = dir.path().join("targets-v2.postcard");
  let snap_v2 = dir.path().join("snapshot-v2.postcard");
  let ts_v2 = dir.path().join("timestamp-v2.postcard");
  run_trust(&TrustAction::SignTargets(TrustSignTargetsOptions {
    store_path: ps(&store_path),
    out_path: ps(&tgt_v2),
    role_name: "targets".into(),
    version: 2,
    expires_at: future,
    targets: vec![ps(&wasm_v2)],
    signing_keys: vec![ps(&tgt_kg.secret_key_path)],
    key_env: None,
    password_stdin: false,
    json: false,
  }))
  .unwrap();
  run_trust(&TrustAction::SignSnapshot(TrustSignSnapshotOptions {
    store_path: ps(&store_path),
    out_path: ps(&snap_v2),
    version: 2,
    expires_at: future,
    targets_files: vec![ps(&tgt_v2)],
    signing_key_path: Some(ps(&snap_kg.secret_key_path)),
    key_env: None,
    password_stdin: false,
    json: false,
  }))
  .unwrap();
  run_trust(&TrustAction::SignTimestamp(TrustSignTimestampOptions {
    store_path: ps(&store_path),
    out_path: ps(&ts_v2),
    version: 2,
    expires_at: future,
    snapshot_path: ps(&snap_v2),
    signing_key_path: Some(ps(&ts_kg.secret_key_path)),
    key_env: None,
    password_stdin: false,
    json: false,
  }))
  .unwrap();
  run_trust(&TrustAction::VerifyTuf(TrustVerifyTufOptions {
    store_path: ps(&store_path),
    timestamp_path: ps(&ts_v2),
    snapshot_path: ps(&snap_v2),
    targets_path: Some(ps(&tgt_v2)),
    target_files: vec![ps(&wasm_v2)],
    state_path: Some(ps(&state_path)),
    targets_threshold: 1,
    now: None,
    json: false,
  }))
  .unwrap();

  // Rollback: re-verifying v1 against persisted v2 state must fail.
  assert_err_contains(
    run_trust(&TrustAction::VerifyTuf(TrustVerifyTufOptions {
      store_path: ps(&store_path),
      timestamp_path: ps(&ts_v1),
      snapshot_path: ps(&snap_v1),
      targets_path: Some(ps(&tgt_v1)),
      target_files: vec![ps(&wasm_v1)],
      state_path: Some(ps(&state_path)),
      targets_threshold: 1,
      now: None,
      json: false,
    })),
    "rolls back",
  );

  // Mix-and-match: v2 timestamp + v1 snapshot must fail.
  assert_err_contains(
    run_trust(&TrustAction::VerifyTuf(TrustVerifyTufOptions {
      store_path: ps(&store_path),
      timestamp_path: ps(&ts_v2),
      snapshot_path: ps(&snap_v1),
      targets_path: Some(ps(&tgt_v2)),
      target_files: Vec::new(),
      state_path: None,
      targets_threshold: 1,
      now: None,
      json: false,
    })),
    "snapshot",
  );

  // Expired timestamp (expires_at = 1) must fail.
  let ts_exp = dir.path().join("timestamp-exp.postcard");
  run_trust(&TrustAction::SignTimestamp(TrustSignTimestampOptions {
    store_path: ps(&store_path),
    out_path: ps(&ts_exp),
    version: 3,
    expires_at: 1,
    snapshot_path: ps(&snap_v2),
    signing_key_path: Some(ps(&ts_kg.secret_key_path)),
    key_env: None,
    password_stdin: false,
    json: false,
  }))
  .unwrap();
  assert_err_contains(
    run_trust(&TrustAction::VerifyTuf(TrustVerifyTufOptions {
      store_path: ps(&store_path),
      timestamp_path: ps(&ts_exp),
      snapshot_path: ps(&snap_v2),
      targets_path: Some(ps(&tgt_v2)),
      target_files: Vec::new(),
      state_path: None,
      targets_threshold: 1,
      now: None,
      json: false,
    })),
    "expired",
  );
}

#[cfg(all(feature = "http", feature = "json"))]
mod oci_tuf_tests {
  use super::*;
  use cordis_cli::{OciAction, OciPullOptions, OciPushOptions, run_oci_pull, run_oci_push, sha256_digest};
  use cordis_integrity::FxHashMap;
  use std::sync::{Arc, Mutex};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  #[derive(Default)]
  struct MiniOciState {
    blobs: FxHashMap<String, Vec<u8>>,
    uploads: FxHashMap<String, Vec<u8>>,
    manifests: FxHashMap<String, Vec<u8>>,
    next_uid: usize,
  }

  async fn spawn_mini_oci() -> (String, tokio::task::JoinHandle<()>) {
    let state = Arc::new(Mutex::new(MiniOciState::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let handle = tokio::spawn(async move {
      loop {
        let Ok((mut stream, _)) = listener.accept().await else { break };
        let st = Arc::clone(&state);
        tokio::spawn(async move {
          let mut buf = Vec::with_capacity(4096);
          let mut tmp = [0u8; 4096];
          let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
              break pos + 4;
            }
            let Ok(n) = stream.read(&mut tmp).await else { return };
            if n == 0 {
              return;
            }
            buf.extend_from_slice(&tmp[..n]);
          };
          let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
          let mut lines = head.lines();
          let Some(req_line) = lines.next() else { return };
          let mut parts = req_line.split_whitespace();
          let (Some(method), Some(target)) = (parts.next(), parts.next()) else { return };
          let mut cl = 0usize;
          for line in lines {
            if let Some((k, v)) = line.split_once(':')
              && k.trim().eq_ignore_ascii_case("content-length")
            {
              cl = v.trim().parse().unwrap_or(0);
            }
          }
          let mut body = buf[header_end..].to_vec();
          while body.len() < cl {
            let Ok(n) = stream.read(&mut tmp).await else { return };
            if n == 0 {
              break;
            }
            body.extend_from_slice(&tmp[..n]);
          }
          body.truncate(cl);
          let (path, query) = target.split_once('?').unwrap_or((target, ""));
          let (status, hdrs, rbody): (&str, Vec<(&str, String)>, Vec<u8>) = {
            let mut g = st.lock().unwrap();
            if path == "/v2/org/plug/blobs/uploads/" && method == "POST" {
              g.next_uid += 1;
              let uid = format!("u{}", g.next_uid);
              g.uploads.insert(uid.clone(), Vec::new());
              ("202 Accepted", vec![("Location", format!("/v2/org/plug/blobs/uploads/{uid}"))], Vec::new())
            } else if let Some(uid) = path.strip_prefix("/v2/org/plug/blobs/uploads/") {
              if method == "PUT" {
                let mut data = g.uploads.remove(uid).unwrap_or_default();
                data.extend_from_slice(&body);
                let dig = query.split('&').find_map(|p| p.strip_prefix("digest=")).map(|s| s.replace("%3A", ":").replace("%3a", ":")).unwrap_or_else(|| sha256_digest(&data));
                g.blobs.insert(dig.clone(), data);
                ("201 Created", vec![("Docker-Content-Digest", dig)], Vec::new())
              } else {
                ("405 Method Not Allowed", Vec::new(), Vec::new())
              }
            } else if let Some(dig) = path.strip_prefix("/v2/org/plug/blobs/") {
              if method == "HEAD" {
                if let Some(b) = g.blobs.get(dig) {
                  ("200 OK", vec![("Content-Length", b.len().to_string()), ("Docker-Content-Digest", dig.to_owned())], Vec::new())
                } else {
                  ("404 Not Found", Vec::new(), Vec::new())
                }
              } else if method == "GET" {
                if let Some(b) = g.blobs.get(dig).cloned() { ("200 OK", vec![("Docker-Content-Digest", dig.to_owned())], b) } else { ("404 Not Found", Vec::new(), Vec::new()) }
              } else {
                ("405 Method Not Allowed", Vec::new(), Vec::new())
              }
            } else if let Some(mref) = path.strip_prefix("/v2/org/plug/manifests/") {
              if method == "PUT" {
                let dig = sha256_digest(&body);
                g.manifests.insert(mref.to_owned(), body.clone());
                g.manifests.insert(dig.clone(), body);
                ("201 Created", vec![("Docker-Content-Digest", dig)], Vec::new())
              } else if method == "GET" {
                if let Some(m) = g.manifests.get(mref).cloned() {
                  ("200 OK", vec![("Content-Type", "application/vnd.oci.image.manifest.v1+json".into()), ("Docker-Content-Digest", sha256_digest(&m))], m)
                } else {
                  ("404 Not Found", Vec::new(), Vec::new())
                }
              } else {
                ("405 Method Not Allowed", Vec::new(), Vec::new())
              }
            } else {
              ("404 Not Found", Vec::new(), Vec::new())
            }
          };
          let has_cl = hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
          let mut resp = if has_cl { format!("HTTP/1.1 {status}\r\nConnection: close\r\n") } else { format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n", rbody.len()) };
          for (k, v) in hdrs {
            resp.push_str(&format!("{k}: {v}\r\n"));
          }
          resp.push_str("\r\n");
          let _ = stream.write_all(resp.as_bytes()).await;
          if !rbody.is_empty() {
            let _ = stream.write_all(&rbody).await;
          }
        });
      }
    });
    (host, handle)
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn oci_push_and_pull_enforces_tuf_freshness_and_rollback() {
    assert!(matches!(
      parse_args(&sv(&["oci", "pull", "127.0.0.1:5000/org/plug:v1", "--require-tuf", "--tuf-state", "st.postcard", "--tuf-targets-threshold", "2"]), WorkerConfig::default()).unwrap(),
      CliAction::Oci(OciAction::Pull(ref o)) if o.require_tuf && o.tuf_state.as_deref() == Some("st.postcard") && o.tuf_targets_threshold == Some(2)
    ));

    let (host, server) = spawn_mini_oci().await;
    let dir = TestProject::new("oci-tuf-e2e");
    let store_path = dir.path().join("trust.postcard");
    let state_path = dir.path().join("tuf-state.postcard");

    let root_kg = gen_key(&dir, "root", KeygenRole::Root, None, true).unwrap();
    let wasm_kg = gen_key(&dir, "wasm", KeygenRole::WasmPlugin, None, true).unwrap();
    let ts_kg = gen_key(&dir, "ts", KeygenRole::Timestamp, None, true).unwrap();
    let snap_kg = gen_key(&dir, "snap", KeygenRole::Snapshot, None, true).unwrap();
    let tgt_kg = gen_key(&dir, "tgt", KeygenRole::Targets, None, true).unwrap();

    run_trust(&TrustAction::Init(TrustInitOptions {
      store_path: ps(&store_path),
      public_key_path: Some(ps(&root_kg.public_key_path)),
      role: Some("root".into()),
      not_before: None,
      key_expires_at: None,
      signer_name: None,
      force: true,
      json: false,
    }))
    .unwrap();
    for (pk, role) in [(&wasm_kg.public_key_path, "wasm-plugin"), (&ts_kg.public_key_path, "timestamp"), (&snap_kg.public_key_path, "snapshot"), (&tgt_kg.public_key_path, "targets")] {
      run_trust(&TrustAction::Add(TrustAddOptions {
        store_path: ps(&store_path),
        public_key_path: ps(pk),
        role: Some(role.into()),
        not_before: None,
        key_expires_at: None,
        signer_name: None,
        root_key_path: Some(ps(&root_kg.secret_key_path)),
        key_env: None,
        password_stdin: false,
        expires_at: None,
        out_path: None,
        json: false,
      }))
      .unwrap();
    }

    let future = current_unix_secs("oci-tuf-test").unwrap() + 86_400;
    let wasm_v1 = dir.write_file("plug.wasm", VALID_COMPONENT_WASM);
    let mut wasm_v2_bytes = VALID_COMPONENT_WASM.to_vec();
    wasm_v2_bytes.extend_from_slice(&[0x00, 0x02, 0x00]);
    let wasm_v2 = dir.write_file("v2/plug.wasm", &wasm_v2_bytes);
    let sig_v1 = dir.path().join("plug.wasm.sig");
    let sig_v2 = dir.path().join("v2/plug.wasm.sig");
    for (w, s) in [(&wasm_v1, &sig_v1), (&wasm_v2, &sig_v2)] {
      cordis_cli::run_sign_wasm(&cordis_cli::SignWasmOptions {
        wasm_path: ps(w),
        secret_key_path: ps(&wasm_kg.secret_key_path),
        out_path: Some(ps(s)),
        plugin_name: Some("plug".into()),
        ..Default::default()
      })
      .unwrap();
    }

    let sign_chain = |ver: u64, wasm: &std::path::Path, pfx: &str| {
      let tgt = dir.path().join(format!("{pfx}-targets.postcard"));
      let snap = dir.path().join(format!("{pfx}-snapshot.postcard"));
      let ts = dir.path().join(format!("{pfx}-timestamp.postcard"));
      run_trust(&TrustAction::SignTargets(TrustSignTargetsOptions {
        store_path: ps(&store_path),
        out_path: ps(&tgt),
        role_name: "targets".into(),
        version: ver,
        expires_at: future,
        targets: vec![ps(wasm)],
        signing_keys: vec![ps(&tgt_kg.secret_key_path)],
        key_env: None,
        password_stdin: false,
        json: false,
      }))
      .unwrap();
      run_trust(&TrustAction::SignSnapshot(TrustSignSnapshotOptions {
        store_path: ps(&store_path),
        out_path: ps(&snap),
        version: ver,
        expires_at: future,
        targets_files: vec![ps(&tgt)],
        signing_key_path: Some(ps(&snap_kg.secret_key_path)),
        key_env: None,
        password_stdin: false,
        json: false,
      }))
      .unwrap();
      run_trust(&TrustAction::SignTimestamp(TrustSignTimestampOptions {
        store_path: ps(&store_path),
        out_path: ps(&ts),
        version: ver,
        expires_at: future,
        snapshot_path: ps(&snap),
        signing_key_path: Some(ps(&ts_kg.secret_key_path)),
        key_env: None,
        password_stdin: false,
        json: false,
      }))
      .unwrap();
      (ts, snap, tgt)
    };

    let (ts1, snap1, tgt1) = sign_chain(1, &wasm_v1, "v1");
    let (ts2, snap2, tgt2) = sign_chain(2, &wasm_v2, "v2");

    // Push v1 and v2 with TUF layers, plus a bare v0 without TUF layers.
    let ref_v1 = format!("{host}/org/plug:v1");
    let ref_v2 = format!("{host}/org/plug:v2");
    let ref_bare = format!("{host}/org/plug:bare");
    for (r, w, tuf) in [(&ref_v1, &wasm_v1, Some((&ts1, &snap1, &tgt1))), (&ref_v2, &wasm_v2, Some((&ts2, &snap2, &tgt2))), (&ref_bare, &wasm_v1, None)] {
      run_oci_push(&OciPushOptions {
        reference: r.clone(),
        wasm_path: ps(w),
        tuf_timestamp_path: tuf.map(|(ts, _, _)| ps(ts)),
        tuf_snapshot_path: tuf.map(|(_, s, _)| ps(s)),
        tuf_targets_path: tuf.map(|(_, _, tg)| ps(tg)),
        insecure_http: true,
        ..OciPushOptions::default()
      })
      .await
      .unwrap();
    }

    // Pull v1 with require_tuf=true -> succeeds and writes sidecars + state.
    let out_v1 = dir.path().join("pulled-v1/plug.wasm");
    let p1 = run_oci_pull(&OciPullOptions {
      reference: ref_v1.clone(),
      out_path: Some(ps(&out_v1)),
      trust_keys: vec![ps(&store_path)],
      allow_unsigned_wasm: true,
      require_tuf: true,
      tuf_state: Some(ps(&state_path)),
      tuf_targets_threshold: Some(1),
      insecure_http: true,
      ..OciPullOptions::default()
    })
    .await
    .unwrap();
    assert!(p1.tuf_verified);
    assert!(out_v1.parent().unwrap().join("timestamp.postcard").is_file());

    // Pull v2 -> advances persisted state to v2.
    let out_v2 = dir.path().join("pulled-v2/plug.wasm");
    let p2 = run_oci_pull(&OciPullOptions {
      reference: ref_v2,
      out_path: Some(ps(&out_v2)),
      trust_keys: vec![ps(&store_path)],
      allow_unsigned_wasm: true,
      require_tuf: true,
      tuf_state: Some(ps(&state_path)),
      tuf_targets_threshold: Some(1),
      insecure_http: true,
      ..OciPullOptions::default()
    })
    .await
    .unwrap();
    assert!(p2.tuf_verified);

    // Re-pulling v1 against persisted v2 state must be rejected as rollback!
    let out_rb = dir.path().join("pulled-rb/plug.wasm");
    let rb = run_oci_pull(&OciPullOptions {
      reference: ref_v1,
      out_path: Some(ps(&out_rb)),
      trust_keys: vec![ps(&store_path)],
      allow_unsigned_wasm: true,
      require_tuf: true,
      tuf_state: Some(ps(&state_path)),
      tuf_targets_threshold: Some(1),
      insecure_http: true,
      ..OciPullOptions::default()
    })
    .await;
    assert_err_contains(rb, "rolls back");

    // Pulling bare artifact without TUF layers when require_tuf=true must fail!
    let out_bare = dir.path().join("pulled-bare/plug.wasm");
    let bare = run_oci_pull(&OciPullOptions {
      reference: ref_bare,
      out_path: Some(ps(&out_bare)),
      trust_keys: vec![ps(&store_path)],
      allow_unsigned_wasm: true,
      require_tuf: true,
      tuf_state: Some(ps(&state_path)),
      tuf_targets_threshold: Some(1),
      insecure_http: true,
      ..OciPullOptions::default()
    })
    .await;
    assert_err_contains(bare, "TUF");

    server.abort();
  }
}
