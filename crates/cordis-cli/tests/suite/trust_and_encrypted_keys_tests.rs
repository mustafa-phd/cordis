use crate::common::{TestProject, VALID_COMPONENT_WASM, assert_err_contains, gen_key, ps, sv, wr};
use cordis_cli::{
  CliAction, DEFAULT_SIGNING_KEY_ENV, EncryptedSecretKeyFileEnvelope, KeyAction, KeyInspectOptions, KeyPasswdOptions, KeyPublicKeyOptions, KeygenOptions, KeygenRole, NEW_KEY_PASSWORD_ENV,
  SECRET_KEY_FILE_VERSION, SECRET_KEY_FILE_VERSION_V2, SecretKeyFileEnvelope, SecretKeySource, Shell, SignWasmOptions, TrustAction, TrustAddOptions, TrustApplyOptions, TrustInitOptions,
  TrustInspectOptions, TrustRevokeOptions, TrustRotateOptions, VerifyLedgerOptions, VerifyWasmOptions, WorkerConfig, decode_postcard, decrypt_secret_key_envelope, encode_postcard,
  encrypt_secret_key_envelope, generate_completions, load_secret_key, load_secret_key_from_bytes, load_secret_key_from_source, parse_args, parse_key_roles, run_key_inspect_with_passphrase,
  run_key_passwd_with_passphrases, run_key_public_key_with_passphrase, run_keygen, run_keygen_with_passphrase, run_sign_ledger_with_key, run_sign_wasm_with_key, run_trust, run_trust_add,
  run_trust_apply, run_trust_init, run_trust_inspect, run_trust_revoke, run_trust_rotate, run_verify_ledger, run_verify_wasm, show_command_help,
};
use cordis_integrity::{IntegrityLedger, KeyRoles, MlDsa65Keypair, PostcardCodec as _, TrustStore, blake3_hash};
#[cfg(feature = "builder")]
use std::path::Path;

#[test]
fn cli_parses_trust_subcommands_key_encryption_and_ci_key_flags() {
  // keygen --encrypt and --password-stdin
  let CliAction::Keygen(k) = parse_args(&sv(&["keygen", "--encrypt", "--role", "root"]), WorkerConfig::default()).unwrap() else {
    panic!("expected Keygen");
  };
  assert!(k.encrypt && !k.password_stdin && k.role == KeygenRole::Root);

  let CliAction::Keygen(k2) = parse_args(&sv(&["keygen", "--password-stdin"]), WorkerConfig::default()).unwrap() else {
    panic!("expected Keygen");
  };
  assert!(k2.encrypt && k2.password_stdin);

  // sign-wasm & sign-ledger with --key-env (bare default, space-separated, inline) and --key -
  let CliAction::SignWasm(sw_def) = parse_args(&sv(&["sign-wasm", "p.wasm", "--key-env"]), WorkerConfig::default()).unwrap() else {
    panic!("expected SignWasm");
  };
  assert_eq!(sw_def.key_env.as_deref(), Some(DEFAULT_SIGNING_KEY_ENV));
  assert!(sw_def.secret_key_path.is_empty());

  let CliAction::SignWasm(sw_named) = parse_args(&sv(&["sign-wasm", "p.wasm", "--key-env", "MY_CI_KEY", "--password-stdin"]), WorkerConfig::default()).unwrap() else {
    panic!("expected SignWasm");
  };
  assert_eq!(sw_named.key_env.as_deref(), Some("MY_CI_KEY"));
  assert!(sw_named.password_stdin);

  let CliAction::SignLedger(sl_stdin) = parse_args(&sv(&["sign-ledger", "audit.ledger", "--key", "-"]), WorkerConfig::default()).unwrap() else {
    panic!("expected SignLedger");
  };
  assert_eq!(sl_stdin.secret_key_path, "-");
  assert!(sl_stdin.key_env.is_none());

  // Mutual exclusion checks
  assert_err_contains(parse_args(&sv(&["sign-wasm", "p.wasm", "--key", "a.sk", "--key-env"]), WorkerConfig::default()), "cannot use `--key` and `--key-env` together");
  assert_err_contains(parse_args(&sv(&["sign-wasm", "p.wasm", "--key", "-", "--password-stdin"]), WorkerConfig::default()), "cannot use `--key -` and `--password-stdin` together");
  assert_err_contains(parse_args(&sv(&["sign-ledger", "a.ledger"]), WorkerConfig::default()), "missing required `--key <path>` or `--key-env [var]`");

  // trust subcommands
  assert!(matches!(
    parse_args(&sv(&["trust", "inspect", "root.trust.postcard", "--json"]), WorkerConfig::default()).unwrap(),
    CliAction::Trust(TrustAction::Inspect(o)) if o.store_path == "root.trust.postcard" && o.json
  ));
  assert!(matches!(
    parse_args(&sv(&["trust", "init", "root.trust.postcard", "--public-key", "root.pk", "--role", "root", "--force"]), WorkerConfig::default()).unwrap(),
    CliAction::Trust(TrustAction::Init(o)) if o.store_path == "root.trust.postcard" && o.public_key_path.as_deref() == Some("root.pk") && o.force
  ));
  assert!(matches!(
    parse_args(&sv(&["trust", "add", "s.trust", "--public-key", "w.pk", "--role", "wasm-plugin", "--root-key", "r.sk", "--expires-at", "999999", "--out", "u.bin"]), WorkerConfig::default()).unwrap(),
    CliAction::Trust(TrustAction::Add(o)) if o.public_key_path == "w.pk" && o.expires_at == Some(999999) && o.out_path.as_deref() == Some("u.bin")
  ));
  assert!(matches!(
    parse_args(&sv(&["trust", "revoke", "s.trust", "--key-id", "abcd", "--root-key", "r.sk", "--expires-at", "12345", "--out", "rev.bin"]), WorkerConfig::default()).unwrap(),
    CliAction::Trust(TrustAction::Revoke(o)) if o.key_id == "abcd" && o.root_key_path.as_deref() == Some("r.sk") && o.out_path.as_deref() == Some("rev.bin")
  ));
  assert!(matches!(
    parse_args(&sv(&["trust", "rotate", "s.trust", "--root-key", "old.sk", "--new-root-key", "new.sk", "--revoke-old", "--out", "rot.bin"]), WorkerConfig::default()).unwrap(),
    CliAction::Trust(TrustAction::Rotate(o)) if o.revoke_old && !o.keep_old && o.new_root_key_path.as_deref() == Some("new.sk")
  ));
  assert!(matches!(
    parse_args(&sv(&["trust", "apply", "s.trust", "rot.bin", "--now", "1000"]), WorkerConfig::default()).unwrap(),
    CliAction::Trust(TrustAction::Apply(o)) if o.store_path == "s.trust" && o.update_path == "rot.bin" && o.now == Some(1000)
  ));
  assert!(matches!(
    parse_args(&sv(&["trust", "apply", "s.trust", "--update", "rot.bin"]), WorkerConfig::default()).unwrap(),
    CliAction::Trust(TrustAction::Apply(o)) if o.update_path == "rot.bin"
  ));

  // trust syntax errors & help
  assert_err_contains(
    parse_args(&sv(&["trust", "rotate", "s.trust", "--root-key", "a", "--new-root-key", "b", "--keep-old", "--revoke-old"]), WorkerConfig::default()),
    "cannot use `--keep-old` and `--revoke-old` together",
  );
  assert_err_contains(parse_args(&sv(&["trust", "bogus", "s.trust"]), WorkerConfig::default()), "unknown trust subcommand");
  for sub in ["inspect", "init", "add", "revoke", "rotate", "apply"] {
    let help = show_command_help(&format!("trust {sub}")).expect("trust subcommand help");
    assert!(help.contains(&format!("cordis trust {sub}")), "{help}");
  }

  // role parser
  assert_eq!(parse_key_roles("root").unwrap(), KeyRoles::ROOT);
  assert_eq!(parse_key_roles("checkpoint,wasm-plugin").unwrap(), KeyRoles::OPERATIONAL);
  assert_eq!(parse_key_roles("witness|root").unwrap(), KeyRoles::WITNESS | KeyRoles::ROOT);
  assert_eq!(parse_key_roles("timestamp").unwrap(), KeyRoles::TIMESTAMP);
  assert_eq!(parse_key_roles("snapshot").unwrap(), KeyRoles::SNAPSHOT);
  assert_eq!(parse_key_roles("timestamp,snapshot").unwrap(), KeyRoles::TIMESTAMP | KeyRoles::SNAPSHOT);
  assert_eq!(KeygenRole::parse("timestamp").unwrap(), KeygenRole::Timestamp);
  assert_eq!(KeygenRole::parse("snapshot").unwrap(), KeygenRole::Snapshot);
  assert_eq!(KeygenRole::Timestamp.to_key_roles(), KeyRoles::TIMESTAMP);
  assert_eq!(KeygenRole::Snapshot.to_key_roles(), KeyRoles::SNAPSHOT);
  assert_err_contains(parse_key_roles("invalid-role"), "unsupported trust key role");
}

#[test]
fn trust_store_timestamp_and_snapshot_roles_roundtrip_and_display() {
  let dir = TestProject::new("trust-tuf-roles");
  let ts_sk = dir.path().join("ts.sk");
  let ts_pk = dir.path().join("ts.pk");
  let ts_out =
    run_keygen(&KeygenOptions { out_secret: ps(&ts_sk), out_public: ps(&ts_pk), role: KeygenRole::Timestamp, out_trust_store: None, encrypt: false, password_stdin: false, force: true, json: false })
      .unwrap();
  assert_eq!(ts_out.role, KeygenRole::Timestamp);
  let ts_store = ts_out.trust_store_path.as_ref().expect("timestamp role emits trust store");
  let ts_insp = run_trust_inspect(&TrustInspectOptions { store_path: ps(ts_store), json: false }).unwrap();
  assert_eq!(ts_insp.active_keys.len(), 1);
  assert_eq!(ts_insp.active_keys[0].roles, vec!["TIMESTAMP"]);
  assert!(ts_insp.to_string().contains("roles=TIMESTAMP"));

  let snap_sk = dir.path().join("snap.sk");
  let snap_pk = dir.path().join("snap.pk");
  let snap_out = run_keygen(&KeygenOptions {
    out_secret: ps(&snap_sk),
    out_public: ps(&snap_pk),
    role: KeygenRole::Snapshot,
    out_trust_store: None,
    encrypt: false,
    password_stdin: false,
    force: true,
    json: false,
  })
  .unwrap();
  assert_eq!(snap_out.role, KeygenRole::Snapshot);
  let snap_store = snap_out.trust_store_path.as_ref().expect("snapshot role emits trust store");
  let snap_insp = run_trust_inspect(&TrustInspectOptions { store_path: ps(snap_store), json: false }).unwrap();
  assert_eq!(snap_insp.active_keys.len(), 1);
  assert_eq!(snap_insp.active_keys[0].roles, vec!["SNAPSHOT"]);
  assert!(snap_insp.to_string().contains("roles=SNAPSHOT"));
}

#[test]
fn trust_store_full_tuf_lifecycle_inspect_add_revoke_rotate_and_apply() {
  let dir = TestProject::new("trust-lifecycle");
  let store_path = dir.path().join("prod.trust.postcard");
  let gen_key = |name: &str, role: KeygenRole| {
    run_keygen(&KeygenOptions {
      out_secret: ps(dir.path().join(format!("{name}.sk"))),
      out_public: ps(dir.path().join(format!("{name}.pk"))),
      role,
      out_trust_store: None,
      encrypt: false,
      password_stdin: false,
      force: true,
      json: false,
    })
    .unwrap()
  };

  let root1 = gen_key("root1", KeygenRole::Root);
  let root2 = gen_key("root2", KeygenRole::Root);
  let plugin_k = gen_key("plugin", KeygenRole::WasmPlugin);
  let witness_k = gen_key("witness", KeygenRole::Operational);

  // 1. Initialize store with root1
  let init_out = run_trust_init(&TrustInitOptions {
    store_path: ps(&store_path),
    public_key_path: Some(ps(&root1.public_key_path)),
    role: Some("root".into()),
    not_before: Some(1_000),
    key_expires_at: Some(9_999_999_999),
    signer_name: None,
    force: false,
    json: false,
  })
  .unwrap();
  assert_eq!((init_out.version, init_out.active_keys, init_out.added_key_id), (0, 1, Some(root1.key_id)));
  // Refuses overwrite without --force
  assert_err_contains(
    run_trust_init(&TrustInitOptions { store_path: ps(&store_path), public_key_path: None, role: None, not_before: None, key_expires_at: None, signer_name: None, force: false, json: false }),
    "refusing to overwrite",
  );

  // 2. Add witness key directly on v0 store with signer_name
  let add_v0 = run_trust_add(&TrustAddOptions {
    store_path: ps(&store_path),
    public_key_path: ps(&witness_k.public_key_path),
    role: Some("witness".into()),
    not_before: None,
    key_expires_at: None,
    signer_name: Some("witness.cordis.dev".into()),
    root_key_path: None,
    key_env: None,
    password_stdin: false,
    expires_at: None,
    out_path: None,
    json: false,
  })
  .unwrap();
  assert!(add_v0.applied && add_v0.version == 0 && add_v0.target_key_id == Some(witness_k.key_id));

  // 3. Signed add (v0 -> v1) for wasm-plugin key via --out + apply
  let add_upd = dir.path().join("v1-add.update");
  let add_v1 = run_trust_add(&TrustAddOptions {
    store_path: ps(&store_path),
    public_key_path: ps(&plugin_k.public_key_path),
    role: Some("wasm-plugin".into()),
    not_before: Some(1_000),
    key_expires_at: Some(9_999_999_999),
    signer_name: None,
    root_key_path: Some(ps(&root1.secret_key_path)),
    key_env: None,
    password_stdin: false,
    expires_at: Some(9_999_999_999),
    out_path: Some(ps(&add_upd)),
    json: false,
  })
  .unwrap();
  assert!(!add_v1.applied && add_v1.version == 1 && add_v1.signer_key_id == Some(root1.key_id));

  let apply_v1 = run_trust_apply(&TrustApplyOptions { store_path: ps(&store_path), update_path: ps(&add_upd), now: Some(2_000), json: false }).unwrap();
  assert_eq!((apply_v1.previous_version, apply_v1.version, apply_v1.active_keys, apply_v1.signer_key_id), (0, 1, 3, root1.key_id));

  // Replaying v1 update must fail (monotonic version / rollback protection)
  assert_err_contains(run_trust_apply(&TrustApplyOptions { store_path: ps(&store_path), update_path: ps(&add_upd), now: Some(2_000), json: false }), "is not greater than current version 1");

  // Unsigned add on version > 0 must be rejected
  assert_err_contains(
    run_trust_add(&TrustAddOptions {
      store_path: ps(&store_path),
      public_key_path: ps(&root2.public_key_path),
      role: Some("operational".into()),
      not_before: None,
      key_expires_at: None,
      signer_name: None,
      root_key_path: None,
      key_env: None,
      password_stdin: false,
      expires_at: None,
      out_path: None,
      json: false,
    }),
    "requires `--root-key <sk>`",
  );

  // 4. Inspect store (both Display and JSON)
  let insp = run_trust_inspect(&TrustInspectOptions { store_path: ps(&store_path), json: true }).unwrap();
  assert_eq!((insp.version, insp.active_keys.len(), insp.revoked_key_ids.len()), (1, 3, 0));
  let witness_entry = insp.active_keys.iter().find(|k| k.key_id == witness_k.key_id).unwrap();
  assert_eq!((witness_entry.roles.as_slice(), witness_entry.signer_name.as_deref()), (&["WITNESS".to_owned()][..], Some("witness.cordis.dev")));
  let disp = insp.to_string();
  assert!(disp.contains("Version    : 1") && disp.contains("witness.cordis.dev") && disp.contains("WASM_PLUGIN"));
  #[cfg(feature = "json")]
  {
    let jv: serde_json::Value = serde_json::to_value(&insp).unwrap();
    assert_eq!(jv["version"], 1);
    assert_eq!(jv["active_keys"].as_array().unwrap().len(), 3);
  }

  // 5. Revoke plugin key (v1 -> v2) via --out + apply
  let rev_upd = dir.path().join("v2-revoke.update");
  let rev = run_trust_revoke(&TrustRevokeOptions {
    store_path: ps(&store_path),
    key_id: plugin_k.key_id.to_hex(),
    root_key_path: Some(ps(&root1.secret_key_path)),
    key_env: None,
    password_stdin: false,
    expires_at: Some(9_999_999_999),
    out_path: Some(ps(&rev_upd)),
    json: false,
  })
  .unwrap();
  assert!(!rev.applied && rev.version == 2 && rev.target_key_id == Some(plugin_k.key_id));

  let apply_v2 = run_trust_apply(&TrustApplyOptions { store_path: ps(&store_path), update_path: ps(&rev_upd), now: Some(2_000), json: false }).unwrap();
  assert_eq!((apply_v2.previous_version, apply_v2.version, apply_v2.active_keys, apply_v2.revoked_keys), (1, 2, 2, 1));

  // Permanent revocation: attempting to re-add revoked plugin key must fail
  assert_err_contains(
    run_trust_add(&TrustAddOptions {
      store_path: ps(&store_path),
      public_key_path: ps(&plugin_k.public_key_path),
      role: Some("wasm-plugin".into()),
      not_before: None,
      key_expires_at: None,
      signer_name: None,
      root_key_path: Some(ps(&root1.secret_key_path)),
      key_env: None,
      password_stdin: false,
      expires_at: Some(9_999_999_999),
      out_path: None,
      json: false,
    }),
    "revoked",
  );

  // 6. Rotate root1 -> root2 with proof-of-possession RootCounterSignature (v2 -> v3)
  let rot_upd = dir.path().join("v3-rotate.update");
  let rot = run_trust_rotate(&TrustRotateOptions {
    store_path: ps(&store_path),
    root_key_path: Some(ps(&root1.secret_key_path)),
    key_env: None,
    new_root_key_path: Some(ps(&root2.secret_key_path)),
    new_root_key_env: None,
    password_stdin: false,
    keep_old: false,
    revoke_old: true,
    not_before: Some(1_000),
    key_expires_at: Some(9_999_999_999),
    signer_name: None,
    expires_at: Some(9_999_999_999),
    out_path: Some(ps(&rot_upd)),
    json: false,
  })
  .unwrap();
  assert_eq!((rot.version, rot.signer_key_id, rot.counter_signer_key_id), (3, Some(root1.key_id), Some(root2.key_id)));

  let apply_v3 = run_trust_apply(&TrustApplyOptions { store_path: ps(&store_path), update_path: ps(&rot_upd), now: Some(2_000), json: false }).unwrap();
  assert_eq!((apply_v3.previous_version, apply_v3.version, apply_v3.signer_key_id, apply_v3.counter_signer_key_id, apply_v3.revoked_keys), (2, 3, root1.key_id, Some(root2.key_id), 2));

  // Verify old root1 is revoked and cannot sign v4, while new root2 CAN sign v4
  let v4_bad = run_trust_revoke(&TrustRevokeOptions {
    store_path: ps(&store_path),
    key_id: witness_k.key_id.to_hex(),
    root_key_path: Some(ps(&root1.secret_key_path)),
    key_env: None,
    password_stdin: false,
    expires_at: Some(9_999_999_999),
    out_path: None,
    json: false,
  });
  assert_err_contains(v4_bad, "revoked");

  let v4_ok = run_trust(&TrustAction::Revoke(TrustRevokeOptions {
    store_path: ps(&store_path),
    key_id: witness_k.key_id.to_hex(),
    root_key_path: Some(ps(&root2.secret_key_path)),
    key_env: None,
    password_stdin: false,
    expires_at: Some(9_999_999_999),
    out_path: None,
    json: false,
  }))
  .unwrap();
  assert!(v4_ok.to_string().contains("Version    : 4"));

  let final_store = TrustStore::from_postcard(&std::fs::read(&store_path).unwrap()).unwrap();
  assert_eq!((final_store.version(), final_store.len(), final_store.revoked_len()), (4, 1, 3));
  assert!(final_store.contains(&root2.key_id) && final_store.is_revoked(&root1.key_id) && final_store.is_revoked(&plugin_k.key_id) && final_store.is_revoked(&witness_k.key_id));
}

#[test]
fn v2_argon2id_aead_key_encryption_roundtrip_tamper_and_v1_compat() {
  let dir = TestProject::new("v2-key-enc");
  let (sk_v2, pk_v2) = (dir.path().join("enc.sk"), dir.path().join("enc.pk"));
  let passphrase = b"correct-horse-battery-staple-!42";

  // Generate v2 encrypted key
  let kg = run_keygen_with_passphrase(
    &KeygenOptions { out_secret: ps(&sk_v2), out_public: ps(&pk_v2), role: KeygenRole::Operational, out_trust_store: None, encrypt: true, password_stdin: false, force: true, json: false },
    Some(passphrase),
  )
  .unwrap();
  assert!(kg.encrypted);
  assert!(kg.to_string().contains("Encrypted  : yes"));

  // Raw file must be v2 encrypted envelope (not v1 plaintext, and must not contain raw secret key bytes)
  let raw_file = std::fs::read(&sk_v2).unwrap();
  let env: EncryptedSecretKeyFileEnvelope = decode_postcard(&raw_file).expect("decode v2 envelope");
  assert_eq!(env.version, SECRET_KEY_FILE_VERSION_V2);
  assert_ne!(env.salt, [0u8; 16]);
  assert_ne!(env.nonce, [0u8; 12]);

  // Wrong passphrase fails and does NOT leak passphrase in error message
  let wrong_pw = b"super-secret-wrong-passphrase";
  let err_wrong = load_secret_key_from_source(&SecretKeySource::File(sk_v2.clone()), Some(wrong_pw)).unwrap_err();
  assert!(err_wrong.contains("failed to decrypt"), "{err_wrong}");
  assert!(!err_wrong.contains("super-secret-wrong-passphrase"), "error leaked passphrase: {err_wrong}");

  // Missing passphrase fails cleanly
  let err_missing = load_secret_key_from_source(&SecretKeySource::File(sk_v2.clone()), None).unwrap_err();
  assert!(err_missing.contains("is encrypted") && err_missing.contains("CORDIS_KEY_PASSWORD"), "{err_missing}");

  // Right passphrase succeeds and produces matching key_id
  let sk = load_secret_key_from_source(&SecretKeySource::File(sk_v2.clone()), Some(passphrase)).unwrap();
  assert_eq!(sk.key_id(), kg.key_id);

  // Tampering with salt, nonce, kdf param, or ciphertext fails AEAD authentication
  let mut bad_salt = decode_postcard::<EncryptedSecretKeyFileEnvelope>(&raw_file).unwrap();
  bad_salt.salt[0] ^= 0xff;
  assert!(decrypt_secret_key_envelope(&bad_salt, passphrase).unwrap_err().contains("failed to decrypt"));

  let mut bad_nonce = decode_postcard::<EncryptedSecretKeyFileEnvelope>(&raw_file).unwrap();
  bad_nonce.nonce[0] ^= 0xff;
  assert!(decrypt_secret_key_envelope(&bad_nonce, passphrase).unwrap_err().contains("failed to decrypt"));

  let mut bad_ct = decode_postcard::<EncryptedSecretKeyFileEnvelope>(&raw_file).unwrap();
  bad_ct.ciphertext[0] ^= 0xff;
  assert!(decrypt_secret_key_envelope(&bad_ct, passphrase).unwrap_err().contains("failed to decrypt"));

  // Tampering with in-range Argon2id KDF parameters fails AEAD AAD verification
  let mut bad_mem = decode_postcard::<EncryptedSecretKeyFileEnvelope>(&raw_file).unwrap();
  bad_mem.kdf_mem_kib = bad_mem.kdf_mem_kib.saturating_add(1024);
  assert!(decrypt_secret_key_envelope(&bad_mem, passphrase).unwrap_err().contains("failed to decrypt"));

  let mut bad_time = decode_postcard::<EncryptedSecretKeyFileEnvelope>(&raw_file).unwrap();
  bad_time.kdf_time_cost = bad_time.kdf_time_cost.saturating_add(1);
  assert!(decrypt_secret_key_envelope(&bad_time, passphrase).unwrap_err().contains("failed to decrypt"));

  let mut bad_par = decode_postcard::<EncryptedSecretKeyFileEnvelope>(&raw_file).unwrap();
  bad_par.kdf_parallelism = bad_par.kdf_parallelism.saturating_add(1);
  assert!(decrypt_secret_key_envelope(&bad_par, passphrase).unwrap_err().contains("failed to decrypt"));

  // Out-of-range Argon2id KDF parameters fail before key derivation
  for mutate in [
    Box::new(|e: &mut EncryptedSecretKeyFileEnvelope| e.kdf_mem_kib = 0) as Box<dyn Fn(&mut EncryptedSecretKeyFileEnvelope)>,
    Box::new(|e| e.kdf_mem_kib = u32::MAX),
    Box::new(|e| e.kdf_time_cost = 0),
    Box::new(|e| e.kdf_parallelism = 0),
  ] {
    let mut bad_kdf = decode_postcard::<EncryptedSecretKeyFileEnvelope>(&raw_file).unwrap();
    mutate(&mut bad_kdf);
    let err = decrypt_secret_key_envelope(&bad_kdf, passphrase).unwrap_err();
    assert!(err.contains("invalid Argon2id KDF parameters"), "unexpected err: {err}");
  }

  // Direct encrypt/decrypt helper uses fresh random salt & nonce each call
  let raw_bytes = sk.try_to_bytes().unwrap();
  let e1 = encrypt_secret_key_envelope(raw_bytes.as_slice(), passphrase).unwrap();
  let e2 = encrypt_secret_key_envelope(raw_bytes.as_slice(), passphrase).unwrap();
  assert_ne!(e1.salt, e2.salt);
  assert_ne!(e1.nonce, e2.nonce);
  assert_eq!(decrypt_secret_key_envelope(&e1, passphrase).unwrap().as_slice(), raw_bytes.as_slice());

  // Base64-encoded v2 envelope decodes via load_secret_key_from_bytes (CI / stdin path)
  use base64::Engine as _;
  let b64_v2 = base64::engine::general_purpose::STANDARD.encode(&raw_file);
  let sk_from_b64 = load_secret_key_from_bytes(b64_v2.as_bytes(), "ci-b64", Some(passphrase)).unwrap();
  assert_eq!(sk_from_b64.key_id(), kg.key_id);

  // Sign WASM and ledger with decrypted key and verify
  let wasm_path = dir.write_file("ci.wasm", VALID_COMPONENT_WASM);
  let sw = run_sign_wasm_with_key(&SignWasmOptions { wasm_path: ps(&wasm_path), plugin_name: Some("ci-plug".into()), ..Default::default() }, &sk_from_b64).unwrap();
  assert_eq!(sw.signer_key_id, kg.key_id);
  run_verify_wasm(&VerifyWasmOptions { wasm_path: ps(&wasm_path), sig_path: Some(ps(&sw.signature_path)), trust_keys: vec![ps(&pk_v2)], plugin_name: Some("ci-plug".into()), ..Default::default() })
    .unwrap();

  let mut ledger = IntegrityLedger::new();
  ledger.append("release", blake3_hash(b"v1")).unwrap();
  let ledger_path = dir.write_file("ci.ledger", ledger.to_postcard().unwrap());
  let sl = run_sign_ledger_with_key(&ledger_path, &sk_from_b64, None).unwrap();
  assert_eq!(sl.signer_key_id, kg.key_id);
  run_verify_ledger(&VerifyLedgerOptions { ledger_path: ps(&ledger_path), sig_path: Some(ps(&sl.signature_path)), trust_keys: vec![ps(&pk_v2)], ..Default::default() }).unwrap();

  // Backwards compatibility: v1 plaintext envelope still loads cleanly
  let kp_v1 = MlDsa65Keypair::generate().unwrap();
  let v1_env = SecretKeyFileEnvelope { version: SECRET_KEY_FILE_VERSION, secret_key_bytes: cordis_integrity::Zeroizing::new(kp_v1.secret_key().try_to_bytes().unwrap().to_vec()) };
  let v1_path = dir.write_file("legacy-v1.sk", encode_postcard(&v1_env).unwrap());
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&v1_path, std::fs::Permissions::from_mode(0o600)).unwrap();
  }
  assert_eq!(load_secret_key(&v1_path).unwrap().key_id(), kp_v1.public_key().key_id());
}

#[cfg(feature = "builder")]
#[test]
fn cli_binary_ci_signing_via_env_stdin_and_encrypted_keygen() {
  use base64::Engine as _;
  use std::io::Write as _;
  use std::process::{Command, Stdio};

  let bin = env!("CARGO_BIN_EXE_cordis");
  let dir = TestProject::new("cli-ci-e2e");
  let (sk_path, pk_path) = (dir.path().join("ci.sk"), dir.path().join("ci.pk"));
  let pw = "ci-pipeline-passphrase-2026";

  // 1. `cordis keygen --encrypt --password-stdin`
  let mut child = Command::new(bin)
    .args(["keygen", "--encrypt", "--password-stdin", "--out-secret", &ps(&sk_path), "--out-public", &ps(&pk_path), "--force"])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
  child.stdin.take().unwrap().write_all(format!("{pw}\n").as_bytes()).unwrap();
  let out = child.wait_with_output().unwrap();
  assert!(out.status.success(), "keygen failed: {}", String::from_utf8_lossy(&out.stderr));

  // Read encrypted envelope, base64 encode it, then DELETE the key file from disk so CI signing never touches disk!
  let enc_bytes = std::fs::read(&sk_path).unwrap();
  let b64_env = base64::engine::general_purpose::STANDARD.encode(&enc_bytes);
  std::fs::remove_file(&sk_path).unwrap();
  assert!(!sk_path.exists());

  let wasm_path = dir.write_file("release.wasm", VALID_COMPONENT_WASM);
  let mut ledger = IntegrityLedger::new();
  ledger.append("deploy", blake3_hash(b"artifact")).unwrap();
  let ledger_path = dir.write_file("release.ledger", ledger.to_postcard().unwrap());

  // 2. Sign WASM using CORDIS_SIGNING_KEY + CORDIS_KEY_PASSWORD without any key file on disk
  let sw_out = Command::new(bin)
    .args(["sign-wasm", &ps(&wasm_path), "--key-env", "CORDIS_SIGNING_KEY", "--plugin-name", "release"])
    .env("CORDIS_SIGNING_KEY", &b64_env)
    .env("CORDIS_KEY_PASSWORD", pw)
    .output()
    .unwrap();
  assert!(sw_out.status.success(), "sign-wasm --key-env failed: {}", String::from_utf8_lossy(&sw_out.stderr));
  run_verify_wasm(&VerifyWasmOptions { wasm_path: ps(&wasm_path), trust_keys: vec![ps(&pk_path)], plugin_name: Some("release".into()), ..Default::default() }).unwrap();

  // 3. Sign ledger using `--key -` (stdin) + CORDIS_KEY_PASSWORD without any key file on disk
  let mut sl_child =
    Command::new(bin).args(["sign-ledger", &ps(&ledger_path), "--key", "-"]).env("CORDIS_KEY_PASSWORD", pw).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
  sl_child.stdin.take().unwrap().write_all(&enc_bytes).unwrap();
  let sl_out = sl_child.wait_with_output().unwrap();
  assert!(sl_out.status.success(), "sign-ledger --key - failed: {}", String::from_utf8_lossy(&sl_out.stderr));
  run_verify_ledger(&VerifyLedgerOptions { ledger_path: ps(&ledger_path), trust_keys: vec![ps(&pk_path)], ..Default::default() }).unwrap();

  // 4. `cordis trust init` + `cordis trust inspect --json` via CLI binary
  let store_path = dir.path().join("cli.trust.postcard");
  let ti_out = Command::new(bin).args(["trust", "init", &ps(&store_path), "--public-key", &ps(&pk_path), "--role", "root"]).output().unwrap();
  assert!(ti_out.status.success(), "trust init failed: {}", String::from_utf8_lossy(&ti_out.stderr));
  let insp_out = Command::new(bin).args(["trust", "inspect", &ps(&store_path), "--json"]).output().unwrap();
  assert!(insp_out.status.success(), "trust inspect failed: {}", String::from_utf8_lossy(&insp_out.stderr));
  let insp_stdout = String::from_utf8(insp_out.stdout).unwrap();
  assert!(insp_stdout.contains("\"version\": 0") && insp_stdout.contains("\"ROOT\""), "{insp_stdout}");
  let _ = Path::new(&store_path);
}

#[test]
fn offline_trust_out_validates_before_writing_file() {
  let dir = TestProject::new("trust-offline-out-validate");
  let kg = |stem: &str, role: KeygenRole| {
    let (sk, pk) = (dir.path().join(format!("{stem}.sk")), dir.path().join(format!("{stem}.pk")));
    let res = run_keygen(&KeygenOptions { out_secret: ps(&sk), out_public: ps(&pk), role, out_trust_store: None, encrypt: false, password_stdin: false, force: true, json: false }).unwrap();
    (sk, pk, res.key_id)
  };
  let (root_sk, root_pk, root_id) = kg("root", KeygenRole::Root);
  let (op_sk, op_pk, _op_id) = kg("op", KeygenRole::Operational);
  let (new_sk, new_pk, _new_id) = kg("new", KeygenRole::WasmPlugin);

  let store_path = dir.path().join("trust.postcard");
  run_trust_init(&TrustInitOptions {
    store_path: ps(&store_path),
    public_key_path: Some(ps(&root_pk)),
    role: Some("root".into()),
    not_before: None,
    key_expires_at: None,
    signer_name: None,
    force: true,
    json: false,
  })
  .unwrap();
  // Add operational key so we can test non-ROOT signer rejection.
  run_trust_add(&TrustAddOptions {
    store_path: ps(&store_path),
    public_key_path: ps(&op_pk),
    role: Some("operational".into()),
    not_before: None,
    key_expires_at: None,
    signer_name: None,
    root_key_path: Some(ps(&root_sk)),
    key_env: None,
    password_stdin: false,
    expires_at: Some(9_999_999_999),
    out_path: None,
    json: false,
  })
  .unwrap();

  // 1. Non-ROOT signer attempting `trust add --out` must fail and NOT create --out
  let out_non_root = dir.path().join("non-root-add.update");
  let err = run_trust_add(&TrustAddOptions {
    store_path: ps(&store_path),
    public_key_path: ps(&new_pk),
    role: Some("wasm-plugin".into()),
    not_before: None,
    key_expires_at: None,
    signer_name: None,
    root_key_path: Some(ps(&op_sk)),
    key_env: None,
    password_stdin: false,
    expires_at: Some(9_999_999_999),
    out_path: Some(ps(&out_non_root)),
    json: false,
  })
  .unwrap_err();
  assert!(err.contains("ROOT") || err.contains("signer") || err.contains("role"), "unexpected err: {err}");
  assert!(!out_non_root.exists(), "invalid offline add update must not create --out file");

  // 2. Expired --expires-at on `trust add --out` must fail and NOT create --out
  let out_expired = dir.path().join("expired-add.update");
  let err = run_trust_add(&TrustAddOptions {
    store_path: ps(&store_path),
    public_key_path: ps(&new_pk),
    role: Some("wasm-plugin".into()),
    not_before: None,
    key_expires_at: None,
    signer_name: None,
    root_key_path: Some(ps(&root_sk)),
    key_env: None,
    password_stdin: false,
    expires_at: Some(1),
    out_path: Some(ps(&out_expired)),
    json: false,
  })
  .unwrap_err();
  assert!(err.contains("expir") || err.contains("invalid"), "unexpected err: {err}");
  assert!(!out_expired.exists(), "expired offline add update must not create --out file");

  // 3. Root lockout on `trust revoke --out` (revoking sole ROOT key) must fail and NOT create --out
  let out_lockout = dir.path().join("lockout-revoke.update");
  let err = run_trust_revoke(&TrustRevokeOptions {
    store_path: ps(&store_path),
    key_id: root_id.to_hex(),
    root_key_path: Some(ps(&root_sk)),
    key_env: None,
    password_stdin: false,
    expires_at: Some(9_999_999_999),
    out_path: Some(ps(&out_lockout)),
    json: false,
  })
  .unwrap_err();
  assert!(err.contains("ROOT") || err.contains("last") || err.contains("active"), "unexpected err: {err}");
  assert!(!out_lockout.exists(), "root-lockout offline revoke update must not create --out file");

  // 4. Non-ROOT signer on `trust rotate --out` must fail and NOT create --out
  let out_bad_rotate = dir.path().join("bad-rotate.update");
  let err = run_trust_rotate(&TrustRotateOptions {
    store_path: ps(&store_path),
    root_key_path: Some(ps(&op_sk)),
    key_env: None,
    new_root_key_path: Some(ps(&new_sk)),
    new_root_key_env: None,
    password_stdin: false,
    keep_old: false,
    revoke_old: true,
    not_before: None,
    key_expires_at: None,
    signer_name: None,
    expires_at: Some(9_999_999_999),
    out_path: Some(ps(&out_bad_rotate)),
    json: false,
  })
  .unwrap_err();
  assert!(err.contains("ROOT") || err.contains("signer") || err.contains("role"), "unexpected err: {err}");
  assert!(!out_bad_rotate.exists(), "invalid offline rotate update must not create --out file");

  // 5. Valid `trust add --out` succeeds, writes --out, and leaves trust store unchanged
  let before_bytes = std::fs::read(&store_path).unwrap();
  let out_ok = dir.path().join("valid-add.update");
  run_trust_add(&TrustAddOptions {
    store_path: ps(&store_path),
    public_key_path: ps(&new_pk),
    role: Some("wasm-plugin".into()),
    not_before: None,
    key_expires_at: None,
    signer_name: None,
    root_key_path: Some(ps(&root_sk)),
    key_env: None,
    password_stdin: false,
    expires_at: Some(9_999_999_999),
    out_path: Some(ps(&out_ok)),
    json: false,
  })
  .unwrap();
  assert!(out_ok.is_file(), "valid offline add update must write --out");
  assert_eq!(std::fs::read(&store_path).unwrap(), before_bytes, "offline --out must not mutate store");
}

#[test]
fn key_env_flag_does_not_consume_lowercase_positionals_or_hex_tokens() {
  let parse = |xs: &[&str]| parse_args(&xs.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(), WorkerConfig::default());

  // Bare --key-env before lowercase subcommand `revoke`
  let act = parse(&["trust", "--key-env", "revoke", "store.postcard", "--key-id", "abcd1234"]).unwrap();
  assert!(
    matches!(act, CliAction::Trust(TrustAction::Revoke(ref o)) if o.key_env.as_deref() == Some(DEFAULT_SIGNING_KEY_ENV) && o.store_path == "store.postcard" && o.key_id == "abcd1234"),
    "got: {act:?}"
  );

  // Bare --key-env before lowercase positional filename / hex-looking filename
  for file in ["a.wasm", "deadbeef.wasm", "cafe_plugin.wasm"] {
    let act = parse(&["sign-wasm", "--key-env", file]).unwrap();
    assert!(matches!(act, CliAction::SignWasm(ref o) if o.wasm_path == file && o.key_env.as_deref() == Some(DEFAULT_SIGNING_KEY_ENV)), "file={file}, got: {act:?}");
  }

  let act = parse(&["sign-ledger", "--key-env", "app.ledger"]).unwrap();
  assert!(matches!(act, CliAction::SignLedger(o) if o.ledger_path == "app.ledger" && o.key_env.as_deref() == Some(DEFAULT_SIGNING_KEY_ENV)));

  // Explicit UPPER_CASE env var name after --key-env is still consumed
  let act = parse(&["sign-wasm", "--key-env", "MY_CI_KEY", "a.wasm"]).unwrap();
  assert!(matches!(act, CliAction::SignWasm(o) if o.wasm_path == "a.wasm" && o.key_env.as_deref() == Some("MY_CI_KEY")));

  // Explicit `--key-env=lower_var` via `=` always works for arbitrary env var names
  let act = parse(&["sign-wasm", "--key-env=lower_var", "a.wasm"]).unwrap();
  assert!(matches!(act, CliAction::SignWasm(o) if o.wasm_path == "a.wasm" && o.key_env.as_deref() == Some("lower_var")));
}

#[test]
fn trust_rotate_rejects_password_stdin_with_stdin_secret_key() {
  let dir = TestProject::new("trust-rotate-stdin-collision");
  let store_path = dir.path().join("root.trust.postcard");
  let gen_key = |name: &str| {
    run_keygen(&KeygenOptions {
      out_secret: ps(dir.path().join(format!("{name}.sk"))),
      out_public: ps(dir.path().join(format!("{name}.pk"))),
      role: KeygenRole::Root,
      out_trust_store: None,
      encrypt: false,
      password_stdin: false,
      force: true,
      json: false,
    })
    .unwrap()
  };
  let root1 = gen_key("root1");
  let root2 = gen_key("root2");

  run_trust_init(&TrustInitOptions {
    store_path: ps(&store_path),
    public_key_path: Some(ps(&root1.public_key_path)),
    role: Some("root".into()),
    not_before: None,
    key_expires_at: None,
    signer_name: None,
    force: true,
    json: false,
  })
  .unwrap();

  let make_opts = |root_key: &str, new_root_key: &str, password_stdin: bool| TrustRotateOptions {
    store_path: ps(&store_path),
    root_key_path: Some(root_key.to_owned()),
    key_env: None,
    new_root_key_path: Some(new_root_key.to_owned()),
    new_root_key_env: None,
    password_stdin,
    keep_old: false,
    revoke_old: true,
    not_before: None,
    key_expires_at: None,
    signer_name: None,
    expires_at: Some(9_999_999_999),
    out_path: None,
    json: false,
  };

  // --password-stdin combined with --root-key -
  assert_err_contains(run_trust_rotate(&make_opts("-", &ps(&root2.secret_key_path), true)), "cannot read both secret key");
  assert_err_contains(run_trust_rotate(&make_opts("-", &ps(&root2.secret_key_path), true)), "--password-stdin");

  // --password-stdin combined with --new-root-key -
  assert_err_contains(run_trust_rotate(&make_opts(&ps(&root1.secret_key_path), "-", true)), "cannot read both secret key");
  assert_err_contains(run_trust_rotate(&make_opts(&ps(&root1.secret_key_path), "-", true)), "--password-stdin");

  // Both --root-key - and --new-root-key - without --password-stdin
  assert_err_contains(run_trust_rotate(&make_opts("-", "-", false)), "cannot read both `--root-key` and `--new-root-key` from stdin");
}

#[test]
fn cli_parses_key_subcommands_help_completions_and_rejects_invalid_flags() {
  let parse = |xs: &[&str]| parse_args(&sv(xs), WorkerConfig::default());

  // key inspect (positional, --key, --key-env, --password-stdin, --json)
  assert!(matches!(
    parse(&["key", "inspect", "my.sk", "--json"]).unwrap(),
    CliAction::Key(KeyAction::Inspect(o)) if o.secret_key_path == "my.sk" && o.key_env.is_none() && o.json
  ));
  assert!(matches!(
    parse(&["key", "inspect", "--key", "my.sk", "--password-stdin"]).unwrap(),
    CliAction::Key(KeyAction::Inspect(o)) if o.secret_key_path == "my.sk" && o.password_stdin
  ));
  assert!(matches!(
    parse(&["key", "inspect", "--key-env"]).unwrap(),
    CliAction::Key(KeyAction::Inspect(o)) if o.secret_key_path.is_empty() && o.key_env.as_deref() == Some(DEFAULT_SIGNING_KEY_ENV)
  ));

  // key public-key
  assert!(matches!(
    parse(&["key", "public-key", "my.sk", "--out", "my.pk", "--force", "--json"]).unwrap(),
    CliAction::Key(KeyAction::PublicKey(o)) if o.secret_key_path == "my.sk" && o.out_path.as_deref() == Some("my.pk") && o.force && o.json
  ));

  // key passwd
  assert!(matches!(
    parse(&["key", "passwd", "my.sk", "--new-password-stdin"]).unwrap(),
    CliAction::Key(KeyAction::Passwd(o)) if o.secret_key_path == "my.sk" && o.new_password_stdin && !o.password_stdin && o.out_path.is_none()
  ));
  assert!(matches!(
    parse(&["key", "passwd", "--key-env", "CI_SK", "--out", "rot.sk", "--force"]).unwrap(),
    CliAction::Key(KeyAction::Passwd(o)) if o.key_env.as_deref() == Some("CI_SK") && o.out_path.as_deref() == Some("rot.sk") && o.force
  ));
  assert!(matches!(
    parse(&["key", "passwd", "--key", "-", "--out", "rot.sk"]).unwrap(),
    CliAction::Key(KeyAction::Passwd(o)) if o.secret_key_path == "-" && o.out_path.as_deref() == Some("rot.sk")
  ));

  // Invalid flag combinations
  assert_err_contains(parse(&["key", "inspect", "a.sk", "--key", "b.sk"]), "cannot specify both positional <path> and `--key`/`--key-env`");
  assert_err_contains(parse(&["key", "inspect", "--key", "a.sk", "--key-env"]), "cannot use `--key` and `--key-env` together");
  assert_err_contains(parse(&["key", "inspect"]), "missing required secret key");
  assert_err_contains(parse(&["key", "inspect", "--key", "-", "--password-stdin"]), "cannot use `--key -` and `--password-stdin` together");
  assert_err_contains(parse(&["key", "passwd", "--key", "-", "--new-password-stdin", "--out", "o.sk"]), "cannot use `--key -` and `--new-password-stdin` together");
  assert_err_contains(parse(&["key", "passwd", "a.sk", "--password-stdin", "--new-password-stdin"]), "cannot use `--password-stdin` and `--new-password-stdin` together");
  assert_err_contains(parse(&["key", "inspect", "a.sk", "--new-password-stdin"]), "`--new-password-stdin` is only valid with `cordis key passwd`");
  assert_err_contains(parse(&["key", "public-key", "a.sk", "--new-password-stdin"]), "`--new-password-stdin` is only valid with `cordis key passwd`");
  assert_err_contains(parse(&["key", "passwd", "--key", "-"]), "`key passwd` requires `--out <path>` when reading key from stdin or `--key-env`");
  assert_err_contains(parse(&["key", "passwd", "--key-env"]), "`key passwd` requires `--out <path>` when reading key from stdin or `--key-env`");
  assert_err_contains(parse(&["key", "bogus", "a.sk"]), "unknown key subcommand");

  // Help & shell completions
  let key_help = show_command_help("key").expect("key help");
  assert!(key_help.contains("inspect") && key_help.contains("public-key") && key_help.contains("passwd"), "{key_help}");
  for sub in ["inspect", "public-key", "passwd"] {
    let sub_help = show_command_help(&format!("key {sub}")).expect("key subcommand help");
    assert!(sub_help.contains(&format!("cordis key {sub}")), "{sub_help}");
  }
  for sh in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
    let script = generate_completions(sh);
    assert!(script.contains("key") && script.contains("public-key") && script.contains("passwd"), "missing key completion for {sh}");
  }
}

#[test]
fn key_inspect_public_key_and_passwd_v1_upgrade_and_v2_rotation() {
  let dir = TestProject::new("key-lifecycle");
  let (sk_path, pk_path) = (dir.path().join("op.sk"), dir.path().join("op.pk"));

  // 1. Generate plaintext v1 keypair
  let kg = run_keygen(&KeygenOptions {
    out_secret: ps(&sk_path),
    out_public: ps(&pk_path),
    role: KeygenRole::Operational,
    out_trust_store: None,
    encrypt: false,
    password_stdin: false,
    force: true,
    json: false,
  })
  .unwrap();
  assert!(!kg.encrypted);

  // 2. Inspect v1 secret key
  let insp_v1 = run_key_inspect_with_passphrase(&KeyInspectOptions { secret_key_path: ps(&sk_path), key_env: None, password_stdin: false, json: false }, None).unwrap();
  assert_eq!((insp_v1.format.as_str(), insp_v1.version, insp_v1.encrypted, insp_v1.key_id), ("v1", Some(SECRET_KEY_FILE_VERSION), false, Some(kg.key_id)));
  assert!(insp_v1.to_string().contains("Encrypted  : no") && insp_v1.to_string().contains(&kg.key_id.to_hex()));

  // 3. Export public key (stdout base64 + --out file) and verify WASM signature
  let pub_stdout =
    run_key_public_key_with_passphrase(&KeyPublicKeyOptions { secret_key_path: ps(&sk_path), key_env: None, password_stdin: false, out_path: None, force: false, json: false }, None).unwrap();
  assert_eq!(pub_stdout.key_id, kg.key_id);
  assert!(!pub_stdout.public_key_base64.is_empty());
  assert!(pub_stdout.to_string().contains(&pub_stdout.public_key_base64));

  let exported_pk = dir.path().join("derived.pk");
  let pub_out =
    run_key_public_key_with_passphrase(&KeyPublicKeyOptions { secret_key_path: ps(&sk_path), key_env: None, password_stdin: false, out_path: Some(ps(&exported_pk)), force: false, json: false }, None)
      .unwrap();
  assert_eq!(pub_out.key_id, kg.key_id);
  assert_eq!(std::fs::read(&exported_pk).unwrap(), std::fs::read(&pk_path).unwrap());
  // Refuses overwrite without --force
  assert_err_contains(
    run_key_public_key_with_passphrase(&KeyPublicKeyOptions { secret_key_path: ps(&sk_path), key_env: None, password_stdin: false, out_path: Some(ps(&exported_pk)), force: false, json: false }, None),
    "refusing to overwrite",
  );

  // Sign WASM and verify with derived public key
  let wasm_path = dir.write_file("plug.wasm", VALID_COMPONENT_WASM);
  let sk_loaded = load_secret_key(&sk_path).unwrap();
  let sw = run_sign_wasm_with_key(&SignWasmOptions { wasm_path: ps(&wasm_path), plugin_name: Some("plug".into()), ..Default::default() }, &sk_loaded).unwrap();
  run_verify_wasm(&VerifyWasmOptions { wasm_path: ps(&wasm_path), sig_path: Some(ps(&sw.signature_path)), trust_keys: vec![ps(&exported_pk)], plugin_name: Some("plug".into()), ..Default::default() })
    .unwrap();

  // 4. Upgrade v1 -> v2 in place with `key passwd`
  let pw1 = b"first-passphrase-2026!";
  let upg = run_key_passwd_with_passphrases(
    &KeyPasswdOptions { secret_key_path: ps(&sk_path), key_env: None, password_stdin: false, new_password_stdin: false, out_path: None, force: false, json: false },
    None,
    pw1,
  )
  .unwrap();
  assert_eq!((upg.in_place, upg.key_id, upg.previous_version, upg.version, upg.encrypted), (true, kg.key_id, Some(SECRET_KEY_FILE_VERSION), SECRET_KEY_FILE_VERSION_V2, true));
  assert!(upg.to_string().contains("v1 -> v2"));

  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&sk_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "secret key must retain mode 0600 after v1->v2 upgrade");
  }

  let env1: EncryptedSecretKeyFileEnvelope = decode_postcard(&std::fs::read(&sk_path).unwrap()).unwrap();
  assert_eq!(env1.version, SECRET_KEY_FILE_VERSION_V2);

  // 5. Inspect v2 without passphrase (metadata only) and with passphrase (verifies key_id)
  let insp_v2_locked = run_key_inspect_with_passphrase(&KeyInspectOptions { secret_key_path: ps(&sk_path), key_env: None, password_stdin: false, json: false }, None).unwrap();
  assert_eq!((insp_v2_locked.format.as_str(), insp_v2_locked.version, insp_v2_locked.encrypted, insp_v2_locked.key_id), ("v2", Some(SECRET_KEY_FILE_VERSION_V2), true, None));
  assert!(insp_v2_locked.kdf_mem_kib.is_some() && insp_v2_locked.kdf_time_cost.is_some() && insp_v2_locked.kdf_parallelism.is_some());

  let insp_v2_unlocked = run_key_inspect_with_passphrase(&KeyInspectOptions { secret_key_path: ps(&sk_path), key_env: None, password_stdin: false, json: false }, Some(pw1)).unwrap();
  assert_eq!(insp_v2_unlocked.key_id, Some(kg.key_id));

  assert_err_contains(run_key_inspect_with_passphrase(&KeyInspectOptions { secret_key_path: ps(&sk_path), key_env: None, password_stdin: false, json: false }, Some(b"wrong-pw")), "failed to decrypt");

  // 6. Rotate v2 passphrase in place (wrong current passphrase fails without corrupting file)
  let before_rot = std::fs::read(&sk_path).unwrap();
  assert_err_contains(
    run_key_passwd_with_passphrases(
      &KeyPasswdOptions { secret_key_path: ps(&sk_path), key_env: None, password_stdin: false, new_password_stdin: false, out_path: None, force: false, json: false },
      Some(b"wrong-current-pw"),
      b"second-passphrase-2026!",
    ),
    "failed to decrypt",
  );
  assert_eq!(std::fs::read(&sk_path).unwrap(), before_rot, "failed rotation must not corrupt key file");

  let pw2 = b"second-passphrase-2026!";
  let rot = run_key_passwd_with_passphrases(
    &KeyPasswdOptions { secret_key_path: ps(&sk_path), key_env: None, password_stdin: false, new_password_stdin: false, out_path: None, force: false, json: false },
    Some(pw1),
    pw2,
  )
  .unwrap();
  assert_eq!((rot.in_place, rot.key_id, rot.previous_version, rot.version, rot.encrypted), (true, kg.key_id, Some(SECRET_KEY_FILE_VERSION_V2), SECRET_KEY_FILE_VERSION_V2, true));

  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&sk_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "secret key must retain mode 0600 after v2 rotation");
  }

  let env2: EncryptedSecretKeyFileEnvelope = decode_postcard(&std::fs::read(&sk_path).unwrap()).unwrap();
  assert_ne!(env1.salt, env2.salt, "rotation must generate fresh salt");
  assert_ne!(env1.nonce, env2.nonce, "rotation must generate fresh nonce");
  assert_err_contains(load_secret_key_from_source(&SecretKeySource::File(sk_path.clone()), Some(pw1)), "failed to decrypt");
  assert_eq!(load_secret_key_from_source(&SecretKeySource::File(sk_path.clone()), Some(pw2)).unwrap().key_id(), kg.key_id);

  // 7. `key passwd --out` writes to a separate file and refuses overwrite without --force
  let out_sk = dir.path().join("rotated-copy.sk");
  let pw3 = b"third-passphrase-2026!";
  let copy_res = run_key_passwd_with_passphrases(
    &KeyPasswdOptions { secret_key_path: ps(&sk_path), key_env: None, password_stdin: false, new_password_stdin: false, out_path: Some(ps(&out_sk)), force: false, json: false },
    Some(pw2),
    pw3,
  )
  .unwrap();
  assert!(!copy_res.in_place && copy_res.key_id == kg.key_id);
  assert_eq!(load_secret_key_from_source(&SecretKeySource::File(out_sk.clone()), Some(pw3)).unwrap().key_id(), kg.key_id);
  assert_err_contains(
    run_key_passwd_with_passphrases(
      &KeyPasswdOptions { secret_key_path: ps(&sk_path), key_env: None, password_stdin: false, new_password_stdin: false, out_path: Some(ps(&out_sk)), force: false, json: false },
      Some(pw2),
      pw3,
    ),
    "refusing to overwrite",
  );
  // Rejects --key - without --out at runtime too
  assert_err_contains(
    run_key_passwd_with_passphrases(
      &KeyPasswdOptions { secret_key_path: "-".into(), key_env: None, password_stdin: false, new_password_stdin: false, out_path: None, force: false, json: false },
      None,
      pw3,
    ),
    "`key passwd` requires `--out <path>`",
  );
}

#[cfg(feature = "builder")]
#[test]
fn cli_binary_key_inspect_public_key_and_passwd_e2e() {
  use std::io::Write as _;
  use std::process::{Command, Stdio};

  let bin = env!("CARGO_BIN_EXE_cordis");
  let dir = TestProject::new("cli-key-e2e");
  let (sk_path, pk_path, derived_pk) = (dir.path().join("e2e.sk"), dir.path().join("e2e.pk"), dir.path().join("e2e-derived.pk"));

  let kg = Command::new(bin).args(["keygen", "--out-secret", &ps(&sk_path), "--out-public", &ps(&pk_path), "--force"]).output().unwrap();
  assert!(kg.status.success(), "keygen failed: {}", String::from_utf8_lossy(&kg.stderr));

  // Upgrade v1 -> v2 via `--new-password-stdin`
  let mut p_child = Command::new(bin).args(["key", "passwd", &ps(&sk_path), "--new-password-stdin", "--json"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
  p_child.stdin.take().unwrap().write_all(b"e2e-pw-one\n").unwrap();
  let p_out = p_child.wait_with_output().unwrap();
  assert!(p_out.status.success(), "key passwd failed: {}", String::from_utf8_lossy(&p_out.stderr));
  let p_stdout = String::from_utf8(p_out.stdout).unwrap();
  assert!(p_stdout.contains("\"version\": 2") && p_stdout.contains("\"encrypted\": true"), "{p_stdout}");

  // Inspect v2 via CLI binary without passphrase, then with CORDIS_KEY_PASSWORD
  let insp_locked = Command::new(bin).args(["key", "inspect", &ps(&sk_path), "--json"]).output().unwrap();
  assert!(insp_locked.status.success(), "key inspect failed: {}", String::from_utf8_lossy(&insp_locked.stderr));
  let insp_locked_s = String::from_utf8(insp_locked.stdout).unwrap();
  assert!(insp_locked_s.contains("\"encrypted\": true") && insp_locked_s.contains("\"key_id\": null"), "{insp_locked_s}");

  // Rotate passphrase via CORDIS_KEY_PASSWORD + CORDIS_NEW_KEY_PASSWORD
  let rot_out = Command::new(bin).args(["key", "passwd", &ps(&sk_path), "--json"]).env("CORDIS_KEY_PASSWORD", "e2e-pw-one").env(NEW_KEY_PASSWORD_ENV, "e2e-pw-two").output().unwrap();
  assert!(rot_out.status.success(), "key passwd rotate failed: {}", String::from_utf8_lossy(&rot_out.stderr));

  // Derive public key using rotated passphrase
  let pub_out = Command::new(bin).args(["key", "public-key", &ps(&sk_path), "--out", &ps(&derived_pk), "--json"]).env("CORDIS_KEY_PASSWORD", "e2e-pw-two").output().unwrap();
  assert!(pub_out.status.success(), "key public-key failed: {}", String::from_utf8_lossy(&pub_out.stderr));
  assert_eq!(std::fs::read(&derived_pk).unwrap(), std::fs::read(&pk_path).unwrap());
}

#[test]
fn secret_key_envelope_rejects_malformed_varint_prefixes() {
  // Empty input
  assert_err_contains(load_secret_key_from_bytes(&[], "empty", None), "invalid secret key envelope:");
  // Truncated varints (high continuation bit set without terminating byte)
  assert_err_contains(load_secret_key_from_bytes(&[0x80], "trunc-1", None), "invalid secret key envelope:");
  assert_err_contains(load_secret_key_from_bytes(&[0x80, 0x80], "trunc-2", None), "invalid secret key envelope:");
  // Overflowing u16 varints (> 65535)
  assert_err_contains(load_secret_key_from_bytes(&[0x80, 0x80, 0x04], "overflow-3", None), "invalid secret key envelope:");
  assert_err_contains(load_secret_key_from_bytes(&[0xff, 0xff, 0x04], "overflow-3b", None), "invalid secret key envelope:");
  assert_err_contains(load_secret_key_from_bytes(&[0x80, 0x80, 0x80, 0x01], "overflow-4", None), "invalid secret key envelope:");
}

#[test]
fn trust_rotate_does_not_reuse_old_passphrase_for_encrypted_new_key() {
  use std::process::Command;
  let dir = TestProject::new("trust-rotate-distinct-pw");
  let old_sk = dir.join("old.sk");
  let old_pk = dir.join("old.pk");
  let new_sk = dir.join("new.sk");
  let new_pk = dir.join("new.pk");
  let bundle = dir.join("trust.ctb");

  // Generate encrypted old key and encrypted new key with distinct passphrases.
  let bin = env!("CARGO_BIN_EXE_cordis");
  let gen_old = Command::new(bin).args(["keygen", "--out-secret", &ps(&old_sk), "--out-public", &ps(&old_pk), "--encrypt"]).env("CORDIS_KEY_PASSWORD", "old-pass-1").output().unwrap();
  assert!(gen_old.status.success(), "keygen old failed: {}", String::from_utf8_lossy(&gen_old.stderr));
  let gen_new = Command::new(bin).args(["keygen", "--out-secret", &ps(&new_sk), "--out-public", &ps(&new_pk), "--encrypt"]).env("CORDIS_KEY_PASSWORD", "new-pass-2").output().unwrap();
  assert!(gen_new.status.success(), "keygen new failed: {}", String::from_utf8_lossy(&gen_new.stderr));

  let init = Command::new(bin).args(["trust", "init", &ps(&bundle), "--public-key", &ps(&old_pk), "--role", "root"]).output().unwrap();
  assert!(init.status.success(), "trust init failed: {}", String::from_utf8_lossy(&init.stderr));

  // Without CORDIS_NEW_KEY_PASSWORD (non-TTY), rotate must NOT silently reuse CORDIS_KEY_PASSWORD for the new key.
  let rot_missing = Command::new(bin)
    .args(["trust", "rotate", &ps(&bundle), "--root-key", &ps(&old_sk), "--new-root-key", &ps(&new_sk)])
    .env("CORDIS_KEY_PASSWORD", "old-pass-1")
    .env_remove(NEW_KEY_PASSWORD_ENV)
    .output()
    .unwrap();
  assert!(!rot_missing.status.success(), "trust rotate must fail when new key passphrase is not provided");
  let stderr = String::from_utf8_lossy(&rot_missing.stderr);
  assert!(stderr.contains("CORDIS_NEW_KEY_PASSWORD") || stderr.contains("passphrase"), "unexpected stderr: {stderr}");

  // With CORDIS_NEW_KEY_PASSWORD set to the new key's passphrase, rotation succeeds.
  let rot_ok = Command::new(bin)
    .args(["trust", "rotate", &ps(&bundle), "--root-key", &ps(&old_sk), "--new-root-key", &ps(&new_sk)])
    .env("CORDIS_KEY_PASSWORD", "old-pass-1")
    .env(NEW_KEY_PASSWORD_ENV, "new-pass-2")
    .output()
    .unwrap();
  assert!(rot_ok.status.success(), "trust rotate with distinct passphrases failed: {}", String::from_utf8_lossy(&rot_ok.stderr));
}

#[cfg(feature = "builder")]
#[tokio::test]
async fn build_with_trust_keys_reuses_cache_and_plugin_filter_skips_unselected_encrypted_keys() {
  use std::process::Command;
  let dir = TestProject::new("build-key-cache-and-filter");
  let selected_sk = dir.join("selected.sk");
  let selected_pk = dir.join("selected.pk");
  let unselected_sk = dir.join("unselected.sk");
  let unselected_pk = dir.join("unselected.pk");

  let bin = env!("CARGO_BIN_EXE_cordis");
  // Selected plugin uses an unencrypted key; unselected plugin uses an encrypted key with an unknown passphrase.
  let g1 = Command::new(bin).args(["keygen", "--out-secret", &ps(&selected_sk), "--out-public", &ps(&selected_pk)]).output().unwrap();
  assert!(g1.status.success(), "keygen selected failed: {}", String::from_utf8_lossy(&g1.stderr));
  let g2 =
    Command::new(bin).args(["keygen", "--out-secret", &ps(&unselected_sk), "--out-public", &ps(&unselected_pk), "--encrypt"]).env("CORDIS_KEY_PASSWORD", "secret-unselected-pw").output().unwrap();
  assert!(g2.status.success(), "keygen unselected failed: {}", String::from_utf8_lossy(&g2.stderr));

  let wasm_bytes = crate::common::wasm_helpers::build_minimal_plugin_wasm();
  dir.write_file("p1/out.wasm", &wasm_bytes);
  dir.write_file("p2/out.wasm", &wasm_bytes);
  let build_cmd = if cfg!(windows) { "[cmd, /C, exit, 0]" } else { "[sh, -c, \"true\"]" };
  let dir = dir.with_config(format!(
    concat!(
      "- id: p1\n  name: ./p1/out.wasm\n  source: ./p1\n  build: {cmd}\n  sign_key: ./selected.sk\n", "- id: p2\n  name: ./p2/out.wasm\n  source: ./p2\n  build: {cmd}\n  sign_key: ./unselected.sk\n",
    ),
    cmd = build_cmd,
  ));

  // Filtering to `--plugin p1` with `run: true` must NOT attempt to decrypt `unselected.sk` and must return `selected.sk`'s trust key from cache.
  let opts = cordis_cli::BuildOptions { path: ps(dir.cfg_path()), plugins: vec!["p1".into()], run: true, env: crate::common::no_env_opts(), ..Default::default() };
  let (code, trust_keys) =
    cordis_cli::run_build_with_trust_keys(&opts, cordis_cli::BuildExec::default(), std::future::pending()).await.expect("filtered build must succeed without decrypting unselected key");
  assert_eq!(code, 0);
  assert_eq!(trust_keys.len(), 1, "expected 1 trust key from selected plugin");
}

#[test]
fn trust_init_rejects_key_metadata_flags_without_public_key() {
  let dir = TestProject::new("trust-init-meta-without-pk");
  let store_path = dir.join("trust-store.postcard");

  // Each key metadata flag without --public-key must fail before writing any file (even with --force or invalid --role).
  let cases = [
    TrustInitOptions { store_path: ps(&store_path), public_key_path: None, role: Some("root".into()), not_before: None, key_expires_at: None, signer_name: None, force: false, json: false },
    TrustInitOptions { store_path: ps(&store_path), public_key_path: None, role: Some("bogus".into()), not_before: None, key_expires_at: None, signer_name: None, force: true, json: false },
    TrustInitOptions { store_path: ps(&store_path), public_key_path: None, role: None, not_before: Some(1_700_000_000), key_expires_at: None, signer_name: None, force: true, json: false },
    TrustInitOptions { store_path: ps(&store_path), public_key_path: None, role: None, not_before: None, key_expires_at: Some(1_800_000_000), signer_name: None, force: false, json: false },
    TrustInitOptions { store_path: ps(&store_path), public_key_path: None, role: None, not_before: None, key_expires_at: None, signer_name: Some("example.com/key".into()), force: true, json: false },
  ];
  for opts in &cases {
    assert_err_contains(run_trust_init(opts), "--public-key");
    assert!(!store_path.exists(), "invalid trust init must not create store file");
  }

  // Bare trust init without --public-key or metadata flags still creates an empty trust store.
  let ok = run_trust_init(&TrustInitOptions { store_path: ps(&store_path), public_key_path: None, role: None, not_before: None, key_expires_at: None, signer_name: None, force: false, json: false })
    .expect("bare trust init must succeed");
  assert_eq!(ok.active_keys, 0);
  assert!(ok.added_key_id.is_none());
  assert!(store_path.is_file());
}

#[test]
fn key_passwd_detects_canonical_in_place_targets_without_force() {
  let dir = TestProject::new("key-passwd-canonical-inplace");
  let sub = dir.create_dir("keys");
  let sk_path = sub.join("cordis.sk");
  let pk_path = sub.join("cordis.pk");
  let kg =
    run_keygen(&KeygenOptions { out_secret: ps(&sk_path), out_public: ps(&pk_path), role: KeygenRole::Root, out_trust_store: None, encrypt: false, password_stdin: false, force: false, json: false })
      .unwrap();

  // 1. Equivalent path via `keys/./cordis.sk` vs `keys/cordis.sk` succeeds without --force and reports in_place = true.
  let dotted = sub.join(".").join("cordis.sk");
  let pw1 = b"canonical-pass-1!";
  let res1 = run_key_passwd_with_passphrases(
    &KeyPasswdOptions { secret_key_path: ps(&sk_path), key_env: None, password_stdin: false, new_password_stdin: false, out_path: Some(ps(&dotted)), force: false, json: false },
    None,
    pw1,
  )
  .expect("equivalent dotted path must be detected as in-place");
  assert!(res1.in_place && res1.key_id == kg.key_id);

  // 2. Symlinked parent directory vs canonical path (`link_keys/cordis.sk` != `keys/cordis.sk`) exercises canonicalize fallback.
  #[cfg(unix)]
  {
    let link_dir = dir.path().join("link_keys");
    std::os::unix::fs::symlink(&sub, &link_dir).unwrap();
    let linked_sk = link_dir.join("cordis.sk");
    let canon_abs = std::fs::canonicalize(&sk_path).unwrap();
    assert_ne!(linked_sk, canon_abs);
    let pw2 = b"canonical-pass-2!";
    let res2 = run_key_passwd_with_passphrases(
      &KeyPasswdOptions { secret_key_path: ps(&linked_sk), key_env: None, password_stdin: false, new_password_stdin: false, out_path: Some(ps(&canon_abs)), force: false, json: false },
      Some(pw1),
      pw2,
    )
    .expect("symlinked parent vs canonical path must be detected as in-place");
    assert!(res2.in_place && res2.key_id == kg.key_id);
  }

  // 3. Distinct existing target file still refuses overwrite without --force.
  let other = sub.join("other.sk");
  wr(&other, "existing");
  let current_pw: &[u8] = if cfg!(unix) { b"canonical-pass-2!" } else { pw1 };
  assert_err_contains(
    run_key_passwd_with_passphrases(
      &KeyPasswdOptions { secret_key_path: ps(&sk_path), key_env: None, password_stdin: false, new_password_stdin: false, out_path: Some(ps(&other)), force: false, json: false },
      Some(current_pw),
      b"canonical-pass-3!",
    ),
    "refusing to overwrite",
  );
}

#[test]
fn trust_cli_delegations_inspect_add_remove_clear_and_signed_updates() {
  let dir = TestProject::new("trust-delegations-cli");
  let store_path = dir.path().join("team.trust.postcard");
  let root_k = gen_key(&dir, "root", KeygenRole::Root, None, false).unwrap();
  let plugin_k = gen_key(&dir, "plugin", KeygenRole::WasmPlugin, None, false).unwrap();

  run_trust_init(&TrustInitOptions {
    store_path: ps(&store_path),
    public_key_path: Some(ps(&root_k.public_key_path)),
    role: Some("root".into()),
    not_before: None,
    key_expires_at: None,
    signer_name: None,
    force: false,
    json: false,
  })
  .unwrap();
  run_trust_add(&TrustAddOptions {
    store_path: ps(&store_path),
    public_key_path: ps(&plugin_k.public_key_path),
    role: Some("wasm-plugin".into()),
    not_before: None,
    key_expires_at: None,
    signer_name: None,
    root_key_path: None,
    key_env: None,
    password_stdin: false,
    expires_at: None,
    out_path: None,
    json: false,
  })
  .unwrap();

  // 1. Parse and run `cordis trust delegate-add` on v0 store directly.
  let kid_hex = plugin_k.key_id.to_hex();
  let act = parse_args(
    &[
      "trust".into(),
      "delegate-add".into(),
      ps(&store_path),
      "--name".into(),
      "team-alpha".into(),
      "--role".into(),
      "wasm-plugin".into(),
      "--key-id".into(),
      kid_hex.clone(),
      "--path".into(),
      "alpha-*".into(),
      "--terminating".into(),
    ],
    WorkerConfig::default(),
  )
  .unwrap();
  let CliAction::Trust(trust_act) = act else { panic!("expected Trust action") };
  let out = run_trust(&trust_act).unwrap();
  assert!(out.to_string().contains("delegate-add"));

  // 2. Inspect exposes delegations in both Display and JSON output.
  let insp = run_trust_inspect(&TrustInspectOptions { store_path: ps(&store_path), json: true }).unwrap();
  assert_eq!(insp.delegations.len(), 1);
  assert_eq!(insp.delegations[0].name, "team-alpha");
  assert_eq!(insp.delegations[0].roles, vec!["WASM_PLUGIN".to_owned()]);
  assert_eq!(insp.delegations[0].key_ids, vec![plugin_k.key_id]);
  assert_eq!(insp.delegations[0].path_patterns, vec!["alpha-*".to_owned()]);
  assert!(insp.delegations[0].terminating);
  let disp = insp.to_string();
  assert!(disp.contains("Delegations: 1") && disp.contains("team-alpha") && disp.contains("alpha-*") && disp.contains("terminating=true"), "unexpected display:\n{disp}");
  #[cfg(feature = "json")]
  {
    let jv: serde_json::Value = serde_json::to_value(&insp).unwrap();
    assert_eq!(jv["delegations"][0]["name"], "team-alpha");
    assert_eq!(jv["delegations"][0]["terminating"], true);
    assert_eq!(jv["delegations"][0]["path_patterns"][0], "alpha-*");
  }

  // 3. Signed v1 update adding a hash-prefix delegation via --root-key + --out + apply.
  let upd_path = dir.path().join("v1-del.update");
  let add_v1 = parse_args(
    &[
      "trust".into(),
      "delegate-add".into(),
      ps(&store_path),
      "--name".into(),
      "bin-0".into(),
      "--key-id".into(),
      kid_hex.clone(),
      "--hash-prefix".into(),
      "0a".into(),
      "--root-key".into(),
      ps(&root_k.secret_key_path),
      "--expires-at".into(),
      "9999999999".into(),
      "--out".into(),
      ps(&upd_path),
    ],
    WorkerConfig::default(),
  )
  .unwrap();
  let CliAction::Trust(add_v1_act) = add_v1 else { panic!("expected Trust action") };
  run_trust(&add_v1_act).unwrap();
  run_trust_apply(&TrustApplyOptions { store_path: ps(&store_path), update_path: ps(&upd_path), now: Some(2_000), json: false }).unwrap();
  let insp_v1 = run_trust_inspect(&TrustInspectOptions { store_path: ps(&store_path), json: false }).unwrap();
  assert_eq!((insp_v1.version, insp_v1.delegations.len()), (1, 2));
  assert_eq!(insp_v1.delegations[1].path_hash_prefixes, vec!["0a".to_owned()]);

  // 4. Signed v2 delegate-remove removes one rule; unknown rule fails.
  let rem_bad =
    parse_args(&["trust".into(), "delegate-remove".into(), ps(&store_path), "--name".into(), "nonexistent".into(), "--root-key".into(), ps(&root_k.secret_key_path)], WorkerConfig::default()).unwrap();
  let CliAction::Trust(rem_bad_act) = rem_bad else { panic!("expected Trust action") };
  assert_err_contains(run_trust(&rem_bad_act), "not found");

  let rem_ok =
    parse_args(&["trust".into(), "delegate-remove".into(), ps(&store_path), "--name".into(), "team-alpha".into(), "--root-key".into(), ps(&root_k.secret_key_path)], WorkerConfig::default()).unwrap();
  let CliAction::Trust(rem_ok_act) = rem_ok else { panic!("expected Trust action") };
  run_trust(&rem_ok_act).unwrap();
  let insp_v2 = run_trust_inspect(&TrustInspectOptions { store_path: ps(&store_path), json: false }).unwrap();
  assert_eq!((insp_v2.version, insp_v2.delegations.len()), (2, 1));
  assert_eq!(insp_v2.delegations[0].name, "bin-0");

  // 5. Signed v3 delegate-clear empties all delegations.
  let clr = parse_args(&["trust".into(), "delegate-clear".into(), ps(&store_path), "--root-key".into(), ps(&root_k.secret_key_path)], WorkerConfig::default()).unwrap();
  let CliAction::Trust(clr_act) = clr else { panic!("expected Trust action") };
  run_trust(&clr_act).unwrap();
  let insp_v3 = run_trust_inspect(&TrustInspectOptions { store_path: ps(&store_path), json: false }).unwrap();
  assert_eq!((insp_v3.version, insp_v3.delegations.len()), (3, 0));

  // 6. Both --path and --hash-prefix rejected at parse time.
  assert_err_contains(
    parse_args(
      &["trust".into(), "delegate-add".into(), ps(&store_path), "--name".into(), "bad".into(), "--key-id".into(), kid_hex, "--path".into(), "a*".into(), "--hash-prefix".into(), "ff".into()],
      WorkerConfig::default(),
    ),
    "cannot use",
  );
  assert!(show_command_help("trust delegate-add").unwrap().contains("--path"));
}

#[cfg(unix)]
#[test]
#[ignore = "worker invoked by trust_store_sigkill_mid_atomic_write_recovers_cleanly"]
fn trust_store_sigkill_worker() {
  use std::io::Write as _;

  let Ok(store_path) = std::env::var("CORDIS_CLI_TRUST_SIGKILL_STORE") else { return };
  let Ok(root_sk) = std::env::var("CORDIS_CLI_TRUST_SIGKILL_ROOT_SK") else { return };
  let Ok(work_dir) = std::env::var("CORDIS_CLI_TRUST_SIGKILL_DIR") else { return };
  let start: u64 = std::env::var("CORDIS_CLI_TRUST_SIGKILL_START").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
  let max_count: u64 = std::env::var("CORDIS_CLI_TRUST_SIGKILL_MAX").ok().and_then(|s| s.parse().ok()).unwrap_or(2_000);
  let work_dir = std::path::PathBuf::from(work_dir);
  let mut stdout = std::io::stdout().lock();

  for step in start..max_count {
    let pk_path = work_dir.join(format!("k-{step}.pk"));
    let kp = MlDsa65Keypair::generate().unwrap();
    std::fs::write(&pk_path, kp.public_key().to_postcard().unwrap()).unwrap();
    let out = run_trust_add(&TrustAddOptions {
      store_path: store_path.clone(),
      public_key_path: ps(&pk_path),
      role: Some("wasm-plugin".into()),
      not_before: None,
      key_expires_at: None,
      signer_name: None,
      root_key_path: Some(root_sk.clone()),
      key_env: None,
      password_stdin: false,
      expires_at: None,
      out_path: None,
      json: false,
    })
    .unwrap();
    writeln!(stdout, "PROGRESS:{}", out.version).unwrap();
    stdout.flush().unwrap();
  }
}

#[cfg(unix)]
#[test]
fn trust_store_sigkill_mid_atomic_write_recovers_cleanly() {
  use std::io::{BufRead as _, BufReader};
  use std::os::unix::process::ExitStatusExt as _;
  use std::process::{Command, Stdio};

  let dir = TestProject::new("trust-store-sigkill");
  let store_path = dir.path().join("prod.trust.postcard");
  let root_kg = gen_key(&dir, "root", KeygenRole::Root, None, true).unwrap();
  run_trust_init(&TrustInitOptions {
    store_path: ps(&store_path),
    public_key_path: Some(ps(&root_kg.public_key_path)),
    role: Some("root".into()),
    not_before: None,
    key_expires_at: None,
    signer_name: Some("root".into()),
    force: true,
    json: false,
  })
  .unwrap();

  let exe = std::env::current_exe().unwrap();
  let mut start = 1u64;
  for round in 0..2u64 {
    let kill_after = start + 8;
    let mut child = Command::new(&exe)
      .args(["--exact", "trust_and_encrypted_keys_tests::trust_store_sigkill_worker", "--ignored", "--nocapture"])
      .env("CORDIS_CLI_TRUST_SIGKILL_STORE", &store_path)
      .env("CORDIS_CLI_TRUST_SIGKILL_ROOT_SK", &root_kg.secret_key_path)
      .env("CORDIS_CLI_TRUST_SIGKILL_DIR", dir.path())
      .env("CORDIS_CLI_TRUST_SIGKILL_START", start.to_string())
      .env("CORDIS_CLI_TRUST_SIGKILL_MAX", (start + 5_000).to_string())
      .stdin(Stdio::null())
      .stdout(Stdio::piped())
      .stderr(Stdio::inherit())
      .spawn()
      .unwrap();

    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    let mut last_ver = 0u64;
    loop {
      line.clear();
      let n = reader.read_line(&mut line).unwrap();
      assert!(n > 0, "round {round}: trust_store SIGKILL worker exited before PROGRESS:{kill_after} (last={last_ver})");
      if let Some(rest) = line.trim().strip_prefix("PROGRESS:")
        && let Ok(ver) = rest.parse::<u64>()
      {
        last_ver = ver;
        if ver >= kill_after {
          break;
        }
      }
    }

    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(9), "round {round}: expected worker killed by SIGKILL (9), got {status:?}");

    let recovered = cordis_package_wasm::load_trust_store_from_path(&store_path).expect("TrustStore must remain valid after SIGKILL");
    assert!(recovered.version() >= last_ver, "round {round}: TrustStore version regressed below {last_ver}: {}", recovered.version());
    assert!(recovered.contains(&root_kg.key_id), "round {round}: root key missing after SIGKILL");

    // Verify a post-recovery atomic write advances cleanly.
    let next_pk = dir.write_file(&format!("post-{round}.pk"), MlDsa65Keypair::generate().unwrap().public_key().to_postcard().unwrap());
    let next_out = run_trust_add(&TrustAddOptions {
      store_path: ps(&store_path),
      public_key_path: ps(&next_pk),
      role: Some("wasm-plugin".into()),
      not_before: None,
      key_expires_at: None,
      signer_name: None,
      root_key_path: Some(ps(&root_kg.secret_key_path)),
      key_env: None,
      password_stdin: false,
      expires_at: None,
      out_path: None,
      json: false,
    })
    .unwrap();
    assert_eq!(next_out.version, recovered.version() + 1);
    start = next_out.version + 1;
  }
}
