use crate::common;

use std::collections::BTreeMap;

use cordis_cli::WorkerConfig;
use cordis_cli::cli::{KeygenOptions, SignLedgerOptions, VerifyLedgerOptions};
use cordis_cli::runtime::worker::{NativeRuntime, build_logger};
use cordis_cli::{CliAction, parse_args};
use cordis_cli::{run_keygen, run_sign_ledger, run_verify_ledger};
use cordis_integrity::IntegrityLedger;

use common::{TempDir, build_static_plugin_wasm};

fn args(xs: &[&str]) -> Vec<String> {
  xs.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn cli_parses_ledger_out_and_verify_ledger_flags() {
  let run_act = parse_args(&args(&["run", "cordis.yml", "--ledger-out", "out/run.ledger.postcard"]), WorkerConfig::default()).expect("parse run --ledger-out");
  match run_act {
    CliAction::Run(opts) => {
      assert_eq!(opts.config.ledger_out.as_deref(), Some("out/run.ledger.postcard"));
    }
    other => panic!("expected Run action, got: {other:?}"),
  }

  let dev_act = parse_args(&args(&["dev", "cordis.yml", "--ledger-out", "dev.ledger.postcard"]), WorkerConfig::default()).expect("parse dev --ledger-out");
  match dev_act {
    CliAction::Dev(opts) => {
      assert_eq!(opts.config.ledger_out.as_deref(), Some("dev.ledger.postcard"));
    }
    other => panic!("expected Dev action, got: {other:?}"),
  }

  // Empty --ledger-out must be rejected.
  assert!(parse_args(&args(&["run", "--ledger-out", "  "]), WorkerConfig::default()).is_err(), "empty --ledger-out must fail parsing");

  // verify-ledger with optional --sig and repeatable --trust-key.
  let verify_act =
    parse_args(&args(&["verify-ledger", "runtime.ledger.postcard", "--sig", "custom.sig", "--trust-key", "k1.pk", "--trust-key", "k2.pk"]), WorkerConfig::default()).expect("parse verify-ledger");
  assert_eq!(
    verify_act,
    CliAction::VerifyLedger(VerifyLedgerOptions { ledger_path: "runtime.ledger.postcard".into(), sig_path: Some("custom.sig".into()), trust_keys: vec!["k1.pk".into(), "k2.pk".into()] })
  );

  // verify-ledger without positional <ledger> must fail.
  assert!(parse_args(&args(&["verify-ledger"]), WorkerConfig::default()).is_err(), "verify-ledger without ledger path must fail");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_persists_unified_ledger_on_shutdown_and_verify_ledger_validates_and_rejects_tampering() {
  let dir = TempDir::new("ledger-e2e");
  let cfg_path = dir.path().join("cordis.yml");
  let wasm_path = dir.path().join("hello.wasm");
  let ledger_path = dir.path().join("nested").join("runtime.ledger.postcard");

  std::fs::write(&wasm_path, build_static_plugin_wasm(b"ok", b"ev")).unwrap();
  std::fs::write(&cfg_path, "- id: hello\n  name: ./hello.wasm\n").unwrap();

  let mut cfg = WorkerConfig {
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    path: cfg_path.to_string_lossy().into_owned(),
    allow_unsigned_wasm: true,
    ledger_out: Some(ledger_path.to_string_lossy().into_owned()),
    ..WorkerConfig::default()
  };
  cfg.env.no_env = true;

  let svc = build_logger(&cfg).expect("build_logger");
  let penv = BTreeMap::new();
  let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot runtime");

  assert_eq!(rt.ledger_out(), Some(ledger_path.as_path()));
  assert!(!ledger_path.exists(), "ledger should not be written before shutdown");

  // Clean shutdown persists the unified ledger atomically.
  rt.shutdown().await;
  assert!(ledger_path.is_file(), "shutdown must persist ledger to {}", ledger_path.display());

  // 1. Persisted ledger decodes and contains include + wasm lifecycle events.
  let raw = std::fs::read(&ledger_path).expect("read persisted ledger");
  let decoded = IntegrityLedger::from_postcard_verified(&raw).expect("valid postcard ledger");
  let kinds: Vec<&str> = decoded.iter().map(|e| e.kind.as_str()).collect();
  assert!(kinds.contains(&"include.read"), "unified ledger must include include.read, got: {kinds:?}");
  assert!(kinds.contains(&"include.wasm.load"), "unified ledger must include include.wasm.load, got: {kinds:?}");
  assert!(kinds.contains(&"include.wasm.unload"), "unified ledger must include include.wasm.unload on shutdown, got: {kinds:?}");

  // 2. Unsigned `verify-ledger` succeeds and reports entry count + head hash.
  let unsigned_out =
    run_verify_ledger(&VerifyLedgerOptions { ledger_path: ledger_path.to_string_lossy().into_owned(), sig_path: None, trust_keys: Vec::new() }).expect("unsigned verify-ledger must succeed");
  assert_eq!(unsigned_out.entry_count, decoded.total_count());
  assert_eq!(unsigned_out.head_hash, decoded.head());
  assert!(unsigned_out.signature_path.is_none());
  assert!(unsigned_out.signer_key_id.is_none());
  assert!(unsigned_out.to_string().contains("Verified integrity ledger"));

  // 3. Generate keypair and sign the persisted ledger with `run_sign_ledger`.
  let sk_path = dir.path().join("audit.sk");
  let pk_path = dir.path().join("audit.pk");
  let kg = run_keygen(&KeygenOptions { out_secret: sk_path.to_string_lossy().into_owned(), out_public: pk_path.to_string_lossy().into_owned(), force: true }).expect("keygen");

  // Fail closed when --trust-key is provided before any .sig exists.
  let missing_sig_err = run_verify_ledger(&VerifyLedgerOptions { ledger_path: ledger_path.to_string_lossy().into_owned(), sig_path: None, trust_keys: vec![pk_path.to_string_lossy().into_owned()] })
    .expect_err("missing .sig with --trust-key must fail closed");
  assert!(missing_sig_err.contains("read checkpoint"), "got: {missing_sig_err}");

  let signed = run_sign_ledger(&SignLedgerOptions { ledger_path: ledger_path.to_string_lossy().into_owned(), secret_key_path: sk_path.to_string_lossy().into_owned(), out_path: None })
    .expect("sign persisted ledger");
  assert!(signed.signature_path.is_file());

  // 4. Signed `verify-ledger` with trusted public key succeeds.
  let verified = run_verify_ledger(&VerifyLedgerOptions { ledger_path: ledger_path.to_string_lossy().into_owned(), sig_path: None, trust_keys: vec![pk_path.to_string_lossy().into_owned()] })
    .expect("signed verify-ledger must succeed");
  assert_eq!(verified.entry_count, signed.entry_count);
  assert_eq!(verified.head_hash, signed.head_hash);
  assert_eq!(verified.signer_key_id, Some(kg.key_id));
  assert_eq!(verified.signature_path.as_deref(), Some(signed.signature_path.as_path()));
  assert!(verified.to_string().contains("Verified integrity ledger and checkpoint"));

  // 5. Passing --sig without --trust-key fails closed.
  let no_key_err =
    run_verify_ledger(&VerifyLedgerOptions { ledger_path: ledger_path.to_string_lossy().into_owned(), sig_path: Some(signed.signature_path.to_string_lossy().into_owned()), trust_keys: Vec::new() })
      .expect_err("--sig without --trust-key must fail closed");
  assert!(no_key_err.contains("--trust-key"), "got: {no_key_err}");

  // 6. Untrusted public key fails closed.
  let other_sk = dir.path().join("other.sk");
  let other_pk = dir.path().join("other.pk");
  run_keygen(&KeygenOptions { out_secret: other_sk.to_string_lossy().into_owned(), out_public: other_pk.to_string_lossy().into_owned(), force: true }).expect("other keygen");
  let untrusted_err = run_verify_ledger(&VerifyLedgerOptions { ledger_path: ledger_path.to_string_lossy().into_owned(), sig_path: None, trust_keys: vec![other_pk.to_string_lossy().into_owned()] })
    .expect_err("untrusted key must fail verification");
  assert!(untrusted_err.contains("untrusted"), "got: {untrusted_err}");

  // 7. Tampering with a byte in the checkpoint .sig fails verification.
  let bad_sig_path = dir.path().join("tampered.sig");
  let mut bad_sig = std::fs::read(&signed.signature_path).unwrap();
  let last_idx = bad_sig.len() - 1;
  bad_sig[last_idx] ^= 0x01;
  std::fs::write(&bad_sig_path, &bad_sig).unwrap();
  assert!(
    run_verify_ledger(&VerifyLedgerOptions {
      ledger_path: ledger_path.to_string_lossy().into_owned(),
      sig_path: Some(bad_sig_path.to_string_lossy().into_owned()),
      trust_keys: vec![pk_path.to_string_lossy().into_owned()],
    })
    .is_err(),
    "tampered checkpoint signature must be rejected"
  );

  // 8. Tampering with a byte in the ledger fails both unsigned and signed verification.
  let bad_ledger_path = dir.path().join("tampered.ledger.postcard");
  let mut bad_ledger = raw.clone();
  let mid = bad_ledger.len() / 2;
  bad_ledger[mid] ^= 0x01;
  std::fs::write(&bad_ledger_path, &bad_ledger).unwrap();
  assert!(
    run_verify_ledger(&VerifyLedgerOptions { ledger_path: bad_ledger_path.to_string_lossy().into_owned(), sig_path: None, trust_keys: Vec::new() }).is_err(),
    "tampered ledger must be rejected in unsigned mode"
  );
  assert!(
    run_verify_ledger(&VerifyLedgerOptions {
      ledger_path: bad_ledger_path.to_string_lossy().into_owned(),
      sig_path: Some(signed.signature_path.to_string_lossy().into_owned()),
      trust_keys: vec![pk_path.to_string_lossy().into_owned()],
    })
    .is_err(),
    "tampered ledger must be rejected in signed mode"
  );

  // 9. Multi-key --trust-key succeeds when any provided trusted key matches the signer.
  let multi_verified = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ledger_path.to_string_lossy().into_owned(),
    sig_path: Some(signed.signature_path.to_string_lossy().into_owned()),
    trust_keys: vec![other_pk.to_string_lossy().into_owned(), pk_path.to_string_lossy().into_owned()],
  })
  .expect("multi-key --trust-key verification must succeed when signer is in trust set");
  assert_eq!(multi_verified.signer_key_id, Some(kg.key_id));
}

#[tokio::test]
async fn keygen_rollback_raw_secret_key_loading_and_unsupported_version_rejection() {
  use cordis_cli::runtime::diagnostics::integrity::{load_secret_key, load_secret_key_async};
  use cordis_integrity::{ML_DSA_65_SECRET_KEY_LEN, MlDsa65Keypair};

  let dir = TempDir::new("keygen-boundary");

  // 1. Rollback: if public-key write fails with force=false (e.g. out_public already exists),
  //    the newly created secret key must be removed.
  let sk_rollback = dir.path().join("rollback.sk");
  let pk_existing = dir.path().join("existing.pk");
  std::fs::write(&pk_existing, b"already-here").unwrap();
  let rollback_err = run_keygen(&KeygenOptions { out_secret: sk_rollback.to_string_lossy().into_owned(), out_public: pk_existing.to_string_lossy().into_owned(), force: false })
    .expect_err("keygen with force=false must fail when public key path already exists");
  assert!(rollback_err.contains("refusing to overwrite existing public key"), "unexpected error: {rollback_err}");
  assert!(!sk_rollback.exists(), "secret key must be rolled back when public key write fails");

  // 2. Raw ML_DSA_65_SECRET_KEY_LEN (4032-byte) secret key loads via both sync and async loaders.
  let kp = MlDsa65Keypair::generate().expect("generate keypair");
  let raw_bytes = kp.secret_key().try_to_bytes().expect("secret key bytes");
  assert_eq!(raw_bytes.len(), ML_DSA_65_SECRET_KEY_LEN);
  let raw_sk_path = dir.path().join("raw.sk");
  std::fs::write(&raw_sk_path, &raw_bytes).unwrap();

  let loaded_sync = load_secret_key(&raw_sk_path).expect("sync load of raw 4032-byte secret key");
  let loaded_async = load_secret_key_async(&raw_sk_path).await.expect("async load of raw 4032-byte secret key");
  assert_eq!(loaded_sync.try_to_bytes().expect("sync bytes"), raw_bytes);
  assert_eq!(loaded_async.try_to_bytes().expect("async bytes"), raw_bytes);

  // 3. Unsupported secret-key envelope version must be rejected cleanly by both loaders.
  #[derive(serde::Serialize)]
  struct BadVersionEnvelope {
    version: u16,
    secret_key_bytes: Vec<u8>,
  }
  let bad_env_bytes = postcard::to_allocvec(&BadVersionEnvelope { version: 99, secret_key_bytes: raw_bytes.to_vec() }).unwrap();
  assert_ne!(bad_env_bytes.len(), ML_DSA_65_SECRET_KEY_LEN);
  let bad_env_path = dir.path().join("bad-version.sk");
  std::fs::write(&bad_env_path, &bad_env_bytes).unwrap();

  let sync_err = load_secret_key(&bad_env_path).expect_err("sync loader must reject unsupported version");
  assert!(sync_err.contains("unsupported secret key version 99"), "got: {sync_err}");
  let async_err = load_secret_key_async(&bad_env_path).await.expect_err("async loader must reject unsupported version");
  assert!(async_err.contains("unsupported secret key version 99"), "got: {async_err}");
}

#[test]
fn verify_ledger_enforces_trust_store_validity_windows_and_revocation() {
  use std::time::{SystemTime, UNIX_EPOCH};

  use cordis_integrity::{MlDsa65Keypair, TrustStore};

  let dir = TempDir::new("ledger-trust-windows");
  let ledger_path = dir.path().join("run.ledger.postcard");
  let sk_path = dir.path().join("signer.sk");
  let pk_path = dir.path().join("signer.pk");

  // Create and persist a minimal valid ledger, then sign it.
  let mut ledger = IntegrityLedger::new();
  ledger.append_postcard("test.event", &"payload").expect("append ledger entry");
  let ledger_bytes = ledger.to_postcard().expect("serialize ledger");
  std::fs::write(&ledger_path, &ledger_bytes).unwrap();

  let kp = MlDsa65Keypair::generate().expect("generate keypair");
  std::fs::write(&sk_path, kp.secret_key().try_to_bytes().expect("sk bytes")).unwrap();
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&sk_path, std::fs::Permissions::from_mode(0o600)).unwrap();
  }
  std::fs::write(&pk_path, kp.public_key().to_bytes()).unwrap();

  let signed =
    run_sign_ledger(&SignLedgerOptions { ledger_path: ledger_path.to_string_lossy().into_owned(), secret_key_path: sk_path.to_string_lossy().into_owned(), out_path: None }).expect("sign ledger");

  let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("system clock after epoch").as_secs();

  // 1. Expired key (`expires_at` in the past) must fail closed.
  let mut expired_store = TrustStore::new();
  expired_store.insert_with_window(kp.public_key().clone(), Some(1), Some(now.saturating_sub(60))).expect("insert expired key");
  let expired_path = dir.path().join("expired.truststore");
  std::fs::write(&expired_path, postcard::to_allocvec(&expired_store).expect("encode expired store")).unwrap();
  let expired_err = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ledger_path.to_string_lossy().into_owned(),
    sig_path: Some(signed.signature_path.to_string_lossy().into_owned()),
    trust_keys: vec![expired_path.to_string_lossy().into_owned()],
  })
  .expect_err("expired trust store key must fail verification");
  assert!(expired_err.to_ascii_lowercase().contains("expired"), "expected expired error, got: {expired_err}");

  // 2. Not-yet-valid key (`not_before` in the future) must fail closed.
  let mut future_store = TrustStore::new();
  future_store.insert_with_window(kp.public_key().clone(), Some(now + 3600), Some(now + 7200)).expect("insert future key");
  let future_path = dir.path().join("future.truststore");
  std::fs::write(&future_path, postcard::to_allocvec(&future_store).expect("encode future store")).unwrap();
  let future_err = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ledger_path.to_string_lossy().into_owned(),
    sig_path: Some(signed.signature_path.to_string_lossy().into_owned()),
    trust_keys: vec![future_path.to_string_lossy().into_owned()],
  })
  .expect_err("not-yet-valid trust store key must fail verification");
  assert!(future_err.to_ascii_lowercase().contains("not yet valid"), "expected not-yet-valid error, got: {future_err}");

  // 3. Revoked key must fail closed.
  let mut revoked_store = TrustStore::new();
  let key_id = revoked_store.insert_with_window(kp.public_key().clone(), Some(now.saturating_sub(60)), Some(now + 3600)).expect("insert key");
  revoked_store.revoke(key_id);
  let revoked_path = dir.path().join("revoked.truststore");
  std::fs::write(&revoked_path, postcard::to_allocvec(&revoked_store).expect("encode revoked store")).unwrap();
  let revoked_err = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ledger_path.to_string_lossy().into_owned(),
    sig_path: Some(signed.signature_path.to_string_lossy().into_owned()),
    trust_keys: vec![revoked_path.to_string_lossy().into_owned()],
  })
  .expect_err("revoked trust store key must fail verification");
  assert!(revoked_err.to_ascii_lowercase().contains("revoked"), "expected revoked error, got: {revoked_err}");

  // 4. Active key within `[not_before, expires_at]` must succeed.
  let mut valid_store = TrustStore::new();
  valid_store.insert_with_window(kp.public_key().clone(), Some(now.saturating_sub(60)), Some(now + 3600)).expect("insert valid key");
  let valid_path = dir.path().join("valid.truststore");
  std::fs::write(&valid_path, postcard::to_allocvec(&valid_store).expect("encode valid store")).unwrap();
  let verified = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ledger_path.to_string_lossy().into_owned(),
    sig_path: Some(signed.signature_path.to_string_lossy().into_owned()),
    trust_keys: vec![valid_path.to_string_lossy().into_owned()],
  })
  .expect("key within valid window must succeed");
  assert_eq!(verified.signer_key_id, Some(key_id));
}
