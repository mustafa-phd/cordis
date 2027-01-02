use crate::common::{TestProject, VALID_COMPONENT_WASM, assert_err_contains, gen_key, has_all, has_none, ps, sv, wr};
use cordis_cli::{
  BuiltinTemplate, CliAction, CliError, ConfigOutput, InMemorySqlLimits, KeygenRole, PluginLang, RunWasmOptions, SignWasmOptions, StoreAction, TestOptions, TrustAction, TrustAddOptions,
  TrustDelegateAddOptions, TrustInitOptions, TrustSignSnapshotOptions, TrustSignTargetsOptions, TrustSignTimestampOptions, WorkerConfig, format_test_report, parse_args, parse_cli_value,
  run_sign_wasm, run_store, run_test, run_trust, run_wasm_command, show_command_help, sql_store_with_limits,
};
use cordis_integrity::current_unix_secs;
use cordis_package_wasm::{SqlError, SqlValue};

// ============================================================================
// 1. TUF signing with delegations & multi-key --password-stdin
// ============================================================================

#[test]
fn trust_sign_targets_respects_path_scoped_delegation() {
  let dir = TestProject::new("tuf-delegated-sign-targets");
  let store_path = dir.path().join("trust.postcard");
  let allowed_wasm = dir.write_file("plugins/alpha.wasm", VALID_COMPONENT_WASM);
  let disallowed_wasm = dir.write_file("other/beta.wasm", VALID_COMPONENT_WASM);

  let root_kg = gen_key(&dir, "root", KeygenRole::Root, None, true).unwrap();
  let deleg_kg = gen_key(&dir, "deleg", KeygenRole::Targets, None, true).unwrap();

  run_trust(&TrustAction::Init(TrustInitOptions {
    store_path: ps(&store_path),
    public_key_path: Some(ps(&root_kg.public_key_path)),
    role: Some("root".into()),
    not_before: None,
    key_expires_at: None,
    signer_name: Some("root".into()),
    force: true,
    json: false,
  }))
  .unwrap();

  run_trust(&TrustAction::Add(TrustAddOptions {
    store_path: ps(&store_path),
    public_key_path: ps(&deleg_kg.public_key_path),
    role: Some("targets".into()),
    not_before: None,
    key_expires_at: None,
    signer_name: Some("delegated-targets".into()),
    root_key_path: Some(ps(&root_kg.secret_key_path)),
    key_env: None,
    password_stdin: false,
    expires_at: None,
    out_path: None,
    json: false,
  }))
  .unwrap();

  run_trust(&TrustAction::DelegateAdd(TrustDelegateAddOptions {
    store_path: ps(&store_path),
    name: "plugins-only".into(),
    role: Some("targets".into()),
    key_ids: vec![deleg_kg.key_id.to_string()],
    path_patterns: vec!["plugins/*.wasm".into()],
    path_hash_prefixes: vec![],
    terminating: true,
    root_key_path: Some(ps(&root_kg.secret_key_path)),
    key_env: None,
    password_stdin: false,
    expires_at: None,
    out_path: None,
    json: false,
  }))
  .unwrap();

  let exp = current_unix_secs("test").unwrap() + 3600;
  // Target path matching `plugins/*.wasm` succeeds with the delegated key.
  let ok_out = dir.path().join("ok.targets.postcard");
  run_trust(&TrustAction::SignTargets(TrustSignTargetsOptions {
    store_path: ps(&store_path),
    version: 1,
    expires_at: exp,
    role_name: "targets".into(),
    out_path: ps(&ok_out),
    targets: vec![format!("plugins/alpha.wasm={}", ps(&allowed_wasm))],
    signing_keys: vec![ps(&deleg_kg.secret_key_path)],
    key_env: None,
    password_stdin: false,
    json: false,
  }))
  .expect("delegated key must sign target matching its path delegation");
  assert!(ok_out.exists());

  // Target path outside `plugins/*.wasm` must be rejected.
  let bad_out = dir.path().join("bad.targets.postcard");
  let err = run_trust(&TrustAction::SignTargets(TrustSignTargetsOptions {
    store_path: ps(&store_path),
    version: 1,
    expires_at: exp,
    role_name: "targets".into(),
    out_path: ps(&bad_out),
    targets: vec![format!("other/beta.wasm={}", ps(&disallowed_wasm))],
    signing_keys: vec![ps(&deleg_kg.secret_key_path)],
    key_env: None,
    password_stdin: false,
    json: false,
  }))
  .expect_err("delegated key must be rejected for target outside its path delegation");
  assert!(err.contains("not authorized") || err.contains("delegation") || err.contains("TARGETS"), "unexpected error: {err}");
}

#[test]
fn trust_sign_targets_multi_key_password_stdin_reads_once() {
  use std::io::Write as _;
  use std::process::{Command, Stdio};

  let dir = TestProject::new("tuf-multi-key-stdin");
  let store_path = dir.path().join("trust.postcard");
  let wasm_path = dir.write_file("plug.wasm", VALID_COMPONENT_WASM);
  let passphrase = "shared-tuf-passphrase-123";

  let bin = env!("CARGO_BIN_EXE_cordis");
  let gen_enc = |pfx: &str| -> (std::path::PathBuf, std::path::PathBuf) {
    let sk = dir.path().join(format!("{pfx}.sk"));
    let pk = dir.path().join(format!("{pfx}.pk"));
    let mut child = Command::new(bin)
      .args(["keygen", "--role", "targets", "--encrypt", "--password-stdin", "--force", "--out-secret", &ps(&sk), "--out-public", &ps(&pk)])
      .stdin(Stdio::piped())
      .stdout(Stdio::piped())
      .stderr(Stdio::piped())
      .spawn()
      .expect("spawn cordis keygen");
    child.stdin.take().unwrap().write_all(format!("{passphrase}\n").as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "keygen {pfx} failed: {}", String::from_utf8_lossy(&out.stderr));
    (sk, pk)
  };

  let root_kg = gen_key(&dir, "root", KeygenRole::Root, None, true).unwrap();
  let (sk1, pk1) = gen_enc("t1");
  let (sk2, pk2) = gen_enc("t2");

  run_trust(&TrustAction::Init(TrustInitOptions {
    store_path: ps(&store_path),
    public_key_path: Some(ps(&root_kg.public_key_path)),
    role: Some("root".into()),
    not_before: None,
    key_expires_at: None,
    signer_name: Some("root".into()),
    force: true,
    json: false,
  }))
  .unwrap();
  for (pk, name) in [(&pk1, "t1"), (&pk2, "t2")] {
    run_trust(&TrustAction::Add(TrustAddOptions {
      store_path: ps(&store_path),
      public_key_path: ps(pk),
      role: Some("targets".into()),
      not_before: None,
      key_expires_at: None,
      signer_name: Some(name.into()),
      root_key_path: Some(ps(&root_kg.secret_key_path)),
      key_env: None,
      password_stdin: false,
      expires_at: None,
      out_path: None,
      json: false,
    }))
    .unwrap();
  }

  let out_targets = dir.path().join("multi.targets.postcard");
  let exp = (current_unix_secs("test").unwrap() + 3600).to_string();
  let mut child = Command::new(bin)
    .args([
      "trust",
      "sign-targets",
      &ps(&store_path),
      "--version",
      "1",
      "--expires-at",
      &exp,
      "--out",
      &ps(&out_targets),
      "--target",
      &ps(&wasm_path),
      "--key",
      &ps(&sk1),
      "--key",
      &ps(&sk2),
      "--password-stdin",
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .expect("spawn cordis trust sign-targets");
  // Supply a single passphrase line for both encrypted keys.
  child.stdin.take().unwrap().write_all(format!("{passphrase}\n").as_bytes()).unwrap();
  let out = child.wait_with_output().unwrap();
  assert!(out.status.success(), "multi-key --password-stdin sign-targets failed: {}", String::from_utf8_lossy(&out.stderr));
  assert!(out_targets.exists());
}

// ============================================================================
// 2. UTF-8 panics in ISO date validator & in-memory SQL parser
// ============================================================================

#[test]
fn iso_date_validator_rejects_multibyte_utf8_and_leading_plus_without_panic() {
  assert!(parse_cli_value("date", "2026-04-15").is_ok());
  for bad in ["éééé-01-01", "2026-é-01", "2026-01-é", "🎉🎉🎉🎉-01-01", "+202-01-01", "2026-+1-01", "2026-01-+1", "2026-00-01", "2026-13-01", "2026-01-32", "2026-01-00"] {
    let err = parse_cli_value("date", bad).expect_err(&format!("date {bad:?} must be rejected"));
    assert!(err.contains("ISO date") || err.contains("date"), "unexpected error for {bad:?}: {err}");
  }
}

#[tokio::test]
async fn in_memory_sql_handles_utf8_queries_and_boundary_cases_without_panic() {
  let store = sql_store_with_limits(InMemorySqlLimits::default());
  let conn = store.open("boundary").await.unwrap();

  // Multi-byte UTF-8 crossing byte offsets 6 and 14 must return structured errors, never panic.
  for q in ["éééééé", "ééééééééééééééé", "SELECT éééééé", "CREATE éééééééé", "INSERT éééééééé", "DELETE éééééééé", "UPDATE éééééééé", "DROP éééééééé"]
  {
    let err = store.execute(&conn, q, &[]).await.expect_err(&format!("invalid UTF-8 SQL {q:?} must error"));
    assert!(matches!(err, SqlError::InvalidQuery(_)), "unexpected error variant for {q:?}: {err:?}");
  }

  // Malformed DDL without a table name must fail cleanly; unclosed/empty column lists degrade safely without panic.
  for ddl in ["CREATE TABLE", "CREATE TABLE ", "CREATE TABLE ()", "CREATE TABLE IF NOT EXISTS ()"] {
    let err = store.execute(&conn, ddl, &[]).await.expect_err(&format!("malformed DDL {ddl:?} must error"));
    assert!(matches!(err, SqlError::InvalidQuery(_)), "expected InvalidQuery for {ddl:?}, got {err:?}");
  }
  store.execute(&conn, "CREATE TABLE schemaless_unclosed (", &[]).await.unwrap();
  store.execute(&conn, "CREATE TABLE schemaless_empty ()", &[]).await.unwrap();

  // Quoted / permissive identifiers work cleanly.
  store.execute(&conn, r#"CREATE TABLE "my-table" ("col-1" INTEGER, "col-2" TEXT)"#, &[]).await.unwrap();
  store.execute(&conn, r#"INSERT INTO "my-table" ("col-1", "col-2") VALUES (?, ?)"#, &[SqlValue::S64(7), SqlValue::Text("ok".into())]).await.unwrap();
  let rs = store.query(&conn, r#"SELECT * FROM "my-table""#, &[]).await.unwrap();
  assert_eq!(rs.rows.len(), 1);

  // Missing parameters must return a structured error.
  let missing_err = store.execute(&conn, r#"INSERT INTO "my-table" ("col-1", "col-2") VALUES (?, ?)"#, &[SqlValue::S64(8)]).await.expect_err("missing SQL parameter must fail");
  assert!(matches!(missing_err, SqlError::InvalidQuery(_)), "unexpected error for missing param: {missing_err:?}");
}

// ============================================================================
// 3. In-memory SQL SqlTableOverlay::Appended concurrent delete safety
// ============================================================================

#[tokio::test]
async fn in_memory_sql_tx_appended_rows_survive_concurrent_base_table_delete() {
  let store = sql_store_with_limits(InMemorySqlLimits { max_connections: 4, max_transactions: 4, max_tables: 4, max_rows_per_table: 10, max_total_rows: 10, max_tx_ops: 10 });
  let conn = store.open("concurrent-del").await.unwrap();
  // Create a schemaless base table via direct INSERT (without CREATE TABLE).
  store.execute(&conn, "INSERT INTO notes VALUES (?, ?)", &[SqlValue::S64(1), SqlValue::Text("base".into())]).await.unwrap();

  let tx = store.begin(&conn).await.unwrap();
  // Stage an appended row inside the transaction (creates SqlTableOverlay::Appended).
  store.tx_execute(&tx, "INSERT INTO notes VALUES (?, ?)", &[SqlValue::S64(2), SqlValue::Text("staged".into())]).await.unwrap();

  // Concurrently delete all rows from the schemaless base table (which removes the base table).
  store.execute(&conn, "DELETE FROM notes", &[]).await.unwrap();

  // Inside the transaction, staged appended row must still be visible and commit cleanly.
  let in_tx = store.tx_query(&tx, "SELECT * FROM notes", &[]).await.expect("tx_query must still see appended row after concurrent base drop");
  assert_eq!(in_tx.rows.len(), 1);
  assert_eq!(in_tx.rows[0][0], SqlValue::S64(2));

  store.commit(&tx).await.expect("commit of appended row after concurrent base drop must succeed");
  let after = store.query(&conn, "SELECT * FROM notes", &[]).await.unwrap();
  assert_eq!(after.rows.len(), 1);
  assert_eq!(after.rows[0][0], SqlValue::S64(2));
}

// ============================================================================
// 4. OCI pull TUF fail-closed, composed WASM TUF sidecars, crash-consistency
// ============================================================================

#[cfg(all(feature = "http", feature = "json"))]
#[tokio::test]
async fn oci_pull_explicit_tuf_flags_fail_closed_without_require_tuf() {
  use cordis_cli::{OciPullOptions, run_oci_pull};
  let dir = TestProject::new("oci-tuf-fail-closed");
  let out = dir.path().join("out.wasm");

  // Passing any explicit TUF flag without --require-tuf and without --trust-store must fail closed.
  for (label, mut opts) in [
    (
      "tuf_timestamp_path",
      OciPullOptions { reference: "127.0.0.1:1/org/plug:v1".into(), out_path: Some(ps(&out)), tuf_timestamp_path: Some(ps(dir.path().join("ts.postcard"))), insecure_http: true, ..Default::default() },
    ),
    (
      "tuf_snapshot_path",
      OciPullOptions {
        reference: "127.0.0.1:1/org/plug:v1".into(),
        out_path: Some(ps(&out)),
        tuf_snapshot_path: Some(ps(dir.path().join("snap.postcard"))),
        insecure_http: true,
        ..Default::default()
      },
    ),
    (
      "tuf_targets_path",
      OciPullOptions {
        reference: "127.0.0.1:1/org/plug:v1".into(),
        out_path: Some(ps(&out)),
        tuf_targets_path: Some(ps(dir.path().join("targets.postcard"))),
        insecure_http: true,
        ..Default::default()
      },
    ),
    ("tuf_target_path", OciPullOptions { reference: "127.0.0.1:1/org/plug:v1".into(), out_path: Some(ps(&out)), tuf_target_path: Some("plug.wasm".into()), insecure_http: true, ..Default::default() }),
  ] {
    opts.require_tuf = false;
    opts.trust_keys.clear();
    let err = run_oci_pull(&opts).await.expect_err(&format!("{label} without trust store must fail closed"));
    assert!(err.contains("TUF") || err.contains("trust") || err.contains("key"), "expected TUF/trust-store error for {label}, got: {err}");
  }
}

#[cfg(all(feature = "http", feature = "json"))]
#[tokio::test]
async fn oci_pull_rejects_oversized_manifest_tampered_blob_and_preserves_existing_file() {
  use cordis_cli::{OCI_WASM_LAYER_MEDIA_TYPE, OciPullOptions, run_oci_pull, sha256_digest};
  use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
  use tokio::net::TcpListener;

  let dir = TestProject::new("oci-fault-tests");
  let existing_out = dir.path().join("existing.wasm");
  wr(&existing_out, b"original-untouched-content");

  // 1. Body digest tampering: server advertises sha256 of VALID_COMPONENT_WASM but serves corrupted bytes.
  let advertised_digest = sha256_digest(VALID_COMPONENT_WASM);
  let manifest_body = format!(
    r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.cordis.wasm.config.v1+json","digest":"{}","size":2}},"layers":[{{"mediaType":"{}","digest":"{}","size":{}}}]}}"#,
    sha256_digest(b"{}"),
    OCI_WASM_LAYER_MEDIA_TYPE,
    advertised_digest,
    VALID_COMPONENT_WASM.len()
  );

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let manifest_clone = manifest_body.clone();
  let srv = tokio::spawn(async move {
    for _ in 0..4 {
      let Ok((mut stream, _)) = listener.accept().await else { break };
      let mut buf = [0u8; 4096];
      let n = stream.read(&mut buf).await.unwrap_or(0);
      let req = String::from_utf8_lossy(&buf[..n]);
      let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
      let (status, ct, body): (&str, &str, Vec<u8>) = if path.contains("/manifests/") {
        ("200 OK", "application/vnd.oci.image.manifest.v1+json", manifest_clone.as_bytes().to_vec())
      } else if path.contains("/blobs/") {
        // Tampered payload!
        ("200 OK", "application/octet-stream", b"\x00asm\x0d\x00\x01\xff".to_vec())
      } else {
        ("404 Not Found", "text/plain", b"not found".to_vec())
      };
      let resp = format!("HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
      let _ = stream.write_all(resp.as_bytes()).await;
      let _ = stream.write_all(&body).await;
    }
  });

  let err = run_oci_pull(&OciPullOptions {
    reference: format!("127.0.0.1:{}/org/plug:v1", addr.port()),
    out_path: Some(ps(&existing_out)),
    insecure_http: true,
    allow_unsigned_wasm: true,
    cache_dir: Some(ps(dir.path().join("oci-cache-1"))),
    ..Default::default()
  })
  .await
  .expect_err("tampered blob body must be rejected");
  assert!(err.contains("digest") || err.contains("mismatch") || err.contains("tamper"), "expected digest mismatch error, got: {err}");
  // Crash-consistency: existing file must remain untouched and no .tmp files left behind.
  assert_eq!(std::fs::read(&existing_out).unwrap(), b"original-untouched-content");
  let leftovers: Vec<_> = std::fs::read_dir(dir.path()).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().contains(".tmp")).collect();
  assert!(leftovers.is_empty(), "temp files must be cleaned up after failed pull: {leftovers:?}");
  srv.abort();

  // 2. Oversized manifest (> 4 MiB MAX_OCI_MANIFEST_BYTES) must be rejected.
  let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr2 = listener2.local_addr().unwrap();
  let srv2 = tokio::spawn(async move {
    if let Ok((mut stream, _)) = listener2.accept().await {
      let mut buf = [0u8; 4096];
      let _ = stream.read(&mut buf).await;
      let big = vec![b' '; 5 * 1024 * 1024];
      let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/vnd.oci.image.manifest.v1+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", big.len());
      let _ = stream.write_all(resp.as_bytes()).await;
      let _ = stream.write_all(&big).await;
    }
  });
  let err2 = run_oci_pull(&OciPullOptions {
    reference: format!("127.0.0.1:{}/org/plug:big", addr2.port()),
    out_path: Some(ps(dir.path().join("big.wasm"))),
    insecure_http: true,
    allow_unsigned_wasm: true,
    cache_dir: Some(ps(dir.path().join("oci-cache-2"))),
    ..Default::default()
  })
  .await
  .expect_err("oversized OCI manifest must be rejected");
  assert!(err2.contains("size") || err2.contains("exceed") || err2.contains("limit") || err2.contains("large"), "expected manifest size limit error, got: {err2}");
  srv2.abort();

  // 3. Invalid CA cert triggers immediate local fail-closed without network.
  let err3 = run_oci_pull(&OciPullOptions {
    reference: "registry.example.com/org/plug:v1".into(),
    out_path: Some(ps(dir.path().join("https.wasm"))),
    insecure_http: false,
    allow_unsigned_wasm: true,
    ca_cert: Some(ps(dir.path().join("missing-ca.pem"))),
    ..Default::default()
  })
  .await
  .expect_err("missing CA cert must fail closed");
  assert!(err3.contains("CA") || err3.contains("read") || err3.contains("No such file"), "unexpected error: {err3}");
}

#[tokio::test]
async fn composed_wasm_run_loads_dependency_tuf_sidecars_with_full_filename() {
  let dir = TestProject::new("composed-wasm-dep-tuf");
  let store_path = dir.path().join("trust.postcard");
  let state_path = dir.path().join("tuf-state.postcard");

  // Compile minimal leaf dependency + root WASI CLI component that imports leaf.
  let leaf_wat = r#"(component
    (core module $m (func (export "val") (result i32) (i32.const 7)))
    (core instance $i (instantiate $m))
    (func $f (result u32) (canon lift (core func $i "val")))
    (instance $e (export "val" (func $f)))
    (export "acme:tufdep/leaf@0.1.0" (instance $e))
  )"#;
  let root_wat = r#"(component
    (import "acme:tufdep/leaf@0.1.0" (instance $leaf (export "val" (func (result u32)))))
    (alias export $leaf "val" (func $leaf_val))
    (core func $c_val (canon lower (func $leaf_val)))
    (core module $m
      (import "l" "val" (func $v (result i32)))
      (func (export "run") (result i32) (drop (call $v)) (i32.const 0)))
    (core instance $i (instantiate $m (with "l" (instance (export "val" (func $c_val))))))
    (func $run (result (result)) (canon lift (core func $i "run")))
    (instance $cli_run (export "run" (func $run)))
    (export "wasi:cli/run@0.2.0" (instance $cli_run))
  )"#;

  let leaf_wasm = dir.write_file("leaf.wasm", wat::parse_str(leaf_wat).unwrap());
  let root_wasm = dir.write_file("root.wasm", wat::parse_str(root_wat).unwrap());

  let root_kg = gen_key(&dir, "root", KeygenRole::Root, None, true).unwrap();
  let ts_kg = gen_key(&dir, "ts", KeygenRole::Timestamp, None, true).unwrap();
  let snap_kg = gen_key(&dir, "snap", KeygenRole::Snapshot, None, true).unwrap();
  let tgt_kg = gen_key(&dir, "tgt", KeygenRole::Targets, None, true).unwrap();
  let plug_kg = gen_key(&dir, "plug", KeygenRole::default(), None, true).unwrap();

  run_trust(&TrustAction::Init(TrustInitOptions {
    store_path: ps(&store_path),
    public_key_path: Some(ps(&root_kg.public_key_path)),
    role: Some("root".into()),
    not_before: None,
    key_expires_at: None,
    signer_name: Some("root".into()),
    force: true,
    json: false,
  }))
  .unwrap();
  for (kg, role, name) in [(&ts_kg, "timestamp", "ts"), (&snap_kg, "snapshot", "snap"), (&tgt_kg, "targets", "tgt"), (&plug_kg, "wasm-plugin", "plug")] {
    run_trust(&TrustAction::Add(TrustAddOptions {
      store_path: ps(&store_path),
      public_key_path: ps(&kg.public_key_path),
      role: Some(role.into()),
      not_before: None,
      key_expires_at: None,
      signer_name: Some(name.into()),
      root_key_path: Some(ps(&root_kg.secret_key_path)),
      key_env: None,
      password_stdin: false,
      expires_at: None,
      out_path: None,
      json: false,
    }))
    .unwrap();
  }

  // Sign both root.wasm and leaf.wasm with ML-DSA-65 plugin key.
  for (wasm, name) in [(&root_wasm, "root"), (&leaf_wasm, "leaf")] {
    run_sign_wasm(&SignWasmOptions { wasm_path: ps(wasm), secret_key_path: ps(&plug_kg.secret_key_path), plugin_name: Some(name.into()), ..Default::default() }).unwrap();
  }

  // Sign TUF targets containing both `root.wasm` and `leaf.wasm` (matching `cordis trust sign-targets` default naming).
  let exp = current_unix_secs("test").unwrap() + 3600;
  let targets_path = dir.path().join("targets.postcard");
  let snap_path = dir.path().join("snapshot.postcard");
  let ts_path = dir.path().join("timestamp.postcard");

  run_trust(&TrustAction::SignTargets(TrustSignTargetsOptions {
    store_path: ps(&store_path),
    version: 1,
    expires_at: exp,
    role_name: "targets".into(),
    out_path: ps(&targets_path),
    targets: vec![ps(&root_wasm), ps(&leaf_wasm)],
    signing_keys: vec![ps(&tgt_kg.secret_key_path)],
    key_env: None,
    password_stdin: false,
    json: false,
  }))
  .unwrap();
  run_trust(&TrustAction::SignSnapshot(TrustSignSnapshotOptions {
    store_path: ps(&store_path),
    version: 1,
    expires_at: exp,
    out_path: ps(&snap_path),
    targets_files: vec![ps(&targets_path)],
    signing_key_path: Some(ps(&snap_kg.secret_key_path)),
    key_env: None,
    password_stdin: false,
    json: false,
  }))
  .unwrap();
  run_trust(&TrustAction::SignTimestamp(TrustSignTimestampOptions {
    store_path: ps(&store_path),
    version: 1,
    expires_at: exp,
    out_path: ps(&ts_path),
    snapshot_path: ps(&snap_path),
    signing_key_path: Some(ps(&ts_kg.secret_key_path)),
    key_env: None,
    password_stdin: false,
    json: false,
  }))
  .unwrap();

  let out = run_wasm_command(&RunWasmOptions {
    wasm_path: ps(&root_wasm),
    deps: vec![ps(&leaf_wasm)],
    trust_keys: vec![ps(&store_path)],
    require_tuf: true,
    tuf_state: Some(ps(&state_path)),
    ..Default::default()
  })
  .await
  .expect("composed WASM with signed dependency + TUF sidecars must run successfully");
  assert_eq!(out.exit_code, 0);
}

// ============================================================================
// 5. Store CLI UX & JSON schema
// ============================================================================

#[test]
fn store_cli_help_option_validation_and_blob_get_json_schema() {
  // Subcommand help renders for store, store kv, store blob.
  let store_help = show_command_help("store").expect("store help");
  has_all(&store_help, &["kv", "blob"]);
  let kv_help = show_command_help("store kv").expect("store kv help");
  has_all(&kv_help, &["list", "get", "set", "delete"]);
  let blob_help = show_command_help("store blob").expect("store blob help");
  has_all(&blob_help, &["list", "get", "put", "delete"]);

  // Invalid / mismatched flags must be rejected with CliError::Syntax.
  let err = parse_args(&sv(&["store", "blob", "get", "my-container", "obj.txt", "--bucket", "wrong"]), WorkerConfig::default()).expect_err("mismatched --bucket on store blob get must error");
  assert!(matches!(err, CliError::Syntax(_)), "expected CliError::Syntax, got {err:?}");

  let err2 = parse_args(&sv(&["store", "kv", "get", "k", "--unknown-flag"]), WorkerConfig::default()).expect_err("unknown flag on store kv get must error");
  assert!(matches!(err2, CliError::Syntax(_)), "expected CliError::Syntax, got {err2:?}");

  // Blob get JSON schema emits `container` and `object` (not `bucket`/`key`) and handles missing cleanly.
  let dir = TestProject::new("store-blob-json");
  let store_dir = ps(dir.path().join("blobs"));

  run_store(&StoreAction::BlobPut { store_dir: store_dir.clone(), container: "assets".into(), object: "hello.txt".into(), value: Some("world".into()), file: None, json: false }).unwrap();

  let ConfigOutput::Text(found_json) = run_store(&StoreAction::BlobGet { store_dir: store_dir.clone(), container: "assets".into(), object: "hello.txt".into(), out_path: None, json: true }).unwrap()
  else {
    panic!("expected Text JSON output");
  };
  let v: serde_json::Value = serde_json::from_str(&found_json).unwrap();
  assert_eq!(v["container"], "assets");
  assert_eq!(v["object"], "hello.txt");
  assert_eq!(v["found"], true);
  assert_eq!(v["value"], "world");
  assert!(v.get("bucket").is_none(), "blob get JSON must not emit KV `bucket` field: {found_json}");
  assert!(v.get("key").is_none(), "blob get JSON must not emit KV `key` field: {found_json}");

  // Missing object in `--json` mode returns `found: false`.
  let ConfigOutput::Text(missing_json) = run_store(&StoreAction::BlobGet { store_dir: store_dir.clone(), container: "assets".into(), object: "nope.txt".into(), out_path: None, json: true }).unwrap()
  else {
    panic!("expected Text JSON output for missing object");
  };
  let mv: serde_json::Value = serde_json::from_str(&missing_json).unwrap();
  assert_eq!(mv["container"], "assets");
  assert_eq!(mv["object"], "nope.txt");
  assert_eq!(mv["found"], false);

  // Missing container in `--json` mode also returns `found: false`.
  let ConfigOutput::Text(missing_c_json) =
    run_store(&StoreAction::BlobGet { store_dir: store_dir.clone(), container: "no-such-container".into(), object: "nope.txt".into(), out_path: None, json: true }).unwrap()
  else {
    panic!("expected Text JSON output for missing container");
  };
  let mcv: serde_json::Value = serde_json::from_str(&missing_c_json).unwrap();
  assert_eq!(mcv["found"], false);

  // Missing object in text mode returns a clear error.
  assert_err_contains(run_store(&StoreAction::BlobGet { store_dir, container: "assets".into(), object: "nope.txt".into(), out_path: None, json: false }), "not found");
}

// ============================================================================
// 6. Scaffolds: SHARED_WASI_CLOUD_DTS, JS/TS messaging disposal, C/C++ frees
// ============================================================================

#[test]
fn scaffold_templates_match_canonical_wit_and_free_resources() {
  // TypeScript wasi-cloud d.ts matches canonical WIT contracts.
  let ts_cloud = PluginLang::Ts.template_files(BuiltinTemplate::WasiCloud);
  let dts = ts_cloud.iter().find(|f| f.path.ends_with("wit.d.ts")).expect("src/wit.d.ts");
  has_all(
    dts.contents,
    &[
      "tag: 'bool'", "tag: 's64'", "tag: 'f64'", "typeName", "static incomingValueConsumeSync", "'upstream'", "'not-found'", "tag: 'binary'", "wasi:otel/types@0.2.0-rc.2",
      "wasi:otel/tracing@0.2.0-rc.2", "wasi:otel/metrics@0.2.0-rc.2", "wasi:otel/logs@0.2.0-rc.2",
    ],
  );
  let sql_section = dts.contents.split("declare module 'cordis:sql/store@0.1.0'").nth(1).and_then(|s| s.split("declare module ").next()).expect("cordis:sql/store section");
  has_none(sql_section, &["tag: 'boolean'", "tag: 'int'", "tag: 'float'"]);

  // JS and TS wasi-messaging-handler templates dispose message resource.
  for lang in [PluginLang::Js, PluginLang::Ts] {
    let files = lang.template_files(BuiltinTemplate::WasiMessagingHandler);
    let src = files.iter().find(|f| f.path.starts_with("src/") && !f.path.ends_with(".d.ts")).expect("messaging src file");
    has_all(src.contents, &["message[Symbol.dispose]()"]);
  }

  // C and C++ wasm-plugin and wasi-cloud templates free owned Component Model byte lists & strings.
  for lang in [PluginLang::C, PluginLang::Cpp] {
    let wp = lang.template_files(BuiltinTemplate::WasmPlugin);
    let wp_src = wp.iter().find(|f| f.path.starts_with("src/")).expect("c/cpp wasm-plugin src");
    has_all(wp_src.contents, &["plugin_list_u8_free", "plugin_string_free"]);

    let wc = lang.template_files(BuiltinTemplate::WasiCloud);
    let wc_src = wc.iter().find(|f| f.path.starts_with("src/")).expect("c/cpp wasi-cloud src");
    has_all(wc_src.contents, &["wasi_cloud_plugin_list_u8_free", "wasi_cloud_plugin_string_free"]);
  }
}

// ============================================================================
// 7. `cordis test` subcommand parsing, filtering, and reporting
// ============================================================================

#[tokio::test]
async fn cordis_test_subcommand_parses_filters_and_reports() {
  let CliAction::Test(opts) = parse_args(&sv(&["test", "--plugin", "alpha", "--filter", "smoke", "--jobs", "2", "--no-fail-fast", "--json"]), WorkerConfig::default()).unwrap() else {
    panic!("expected CliAction::Test");
  };
  assert_eq!(opts.plugins, vec!["alpha"]);
  assert_eq!(opts.filter.as_deref(), Some("smoke"));
  assert_eq!(opts.jobs, Some(2));
  assert!(opts.no_fail_fast);
  assert!(opts.json);

  let dir = TestProject::new("cordis-test-cmd");
  let cfg = dir.write_file("cordis.yml", "plugins: {}\n");

  // Empty config produces an empty passing report.
  let report = run_test(&TestOptions { path: ps(&cfg), json: true, ..Default::default() }, None).await.unwrap();
  assert_eq!(report.total, 0);
  assert_eq!(report.passed, 0);
  assert_eq!(report.failed, 0);
  let text = format_test_report(&report);
  assert!(text.contains("no testable plugins") || text.contains("0 passed"), "unexpected report text: {text}");

  // Unknown --plugin filter returns a clear error.
  let err = run_test(&TestOptions { path: ps(&cfg), plugins: vec!["nonexistent".into()], ..Default::default() }, None).await.expect_err("unknown plugin filter must fail");
  assert!(err.contains("nonexistent"), "expected unknown plugin name in error, got: {err}");
}
