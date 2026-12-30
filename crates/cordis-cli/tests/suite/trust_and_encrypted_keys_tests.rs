use crate::common::{TestProject, VALID_COMPONENT_WASM, assert_err_contains, ps, sv};
use cordis_cli::{
  CliAction, DEFAULT_SIGNING_KEY_ENV, EncryptedSecretKeyFileEnvelope, KeygenOptions, KeygenRole, SECRET_KEY_FILE_VERSION, SECRET_KEY_FILE_VERSION_V2, SecretKeyFileEnvelope, SecretKeySource,
  SignWasmOptions, TrustAction, TrustAddOptions, TrustApplyOptions, TrustInitOptions, TrustInspectOptions, TrustRevokeOptions, TrustRotateOptions, VerifyLedgerOptions, VerifyWasmOptions,
  WorkerConfig, decode_postcard, decrypt_secret_key_envelope, encode_postcard, encrypt_secret_key_envelope, load_secret_key, load_secret_key_from_bytes, load_secret_key_from_source, parse_args,
  parse_key_roles, run_keygen, run_keygen_with_passphrase, run_sign_ledger_with_key, run_sign_wasm_with_key, run_trust, run_trust_add, run_trust_apply, run_trust_init, run_trust_inspect,
  run_trust_revoke, run_trust_rotate, run_verify_ledger, run_verify_wasm, show_command_help,
};
use cordis_integrity::{IntegrityLedger, KeyRoles, MlDsa65Keypair, TrustStore, blake3_hash};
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
  assert_err_contains(parse_key_roles("invalid-role"), "unsupported trust key role");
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
  let sw = run_sign_wasm_with_key(
    &SignWasmOptions {
      wasm_path: ps(&wasm_path),
      secret_key_path: String::new(),
      key_env: None,
      password_stdin: false,
      out_path: None,
      plugin_name: Some("ci-plug".into()),
      manifest_path: None,
      json: false,
    },
    &sk_from_b64,
  )
  .unwrap();
  assert_eq!(sw.signer_key_id, kg.key_id);
  run_verify_wasm(&VerifyWasmOptions {
    wasm_path: ps(&wasm_path),
    sig_path: Some(ps(&sw.signature_path)),
    trust_keys: vec![ps(&pk_v2)],
    plugin_name: Some("ci-plug".into()),
    manifest_path: None,
    json: false,
  })
  .unwrap();

  let mut ledger = IntegrityLedger::new();
  ledger.append("release", blake3_hash(b"v1")).unwrap();
  let ledger_path = dir.write_file("ci.ledger", ledger.to_postcard().unwrap());
  let sl = run_sign_ledger_with_key(&ledger_path, &sk_from_b64, None).unwrap();
  assert_eq!(sl.signer_key_id, kg.key_id);
  run_verify_ledger(&VerifyLedgerOptions { ledger_path: ps(&ledger_path), sig_path: Some(ps(&sl.signature_path)), trust_keys: vec![ps(&pk_v2)], json: false }).unwrap();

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
  run_verify_wasm(&VerifyWasmOptions { wasm_path: ps(&wasm_path), sig_path: None, trust_keys: vec![ps(&pk_path)], plugin_name: Some("release".into()), manifest_path: None, json: false }).unwrap();

  // 3. Sign ledger using `--key -` (stdin) + CORDIS_KEY_PASSWORD without any key file on disk
  let mut sl_child =
    Command::new(bin).args(["sign-ledger", &ps(&ledger_path), "--key", "-"]).env("CORDIS_KEY_PASSWORD", pw).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
  sl_child.stdin.take().unwrap().write_all(&enc_bytes).unwrap();
  let sl_out = sl_child.wait_with_output().unwrap();
  assert!(sl_out.status.success(), "sign-ledger --key - failed: {}", String::from_utf8_lossy(&sl_out.stderr));
  run_verify_ledger(&VerifyLedgerOptions { ledger_path: ps(&ledger_path), sig_path: None, trust_keys: vec![ps(&pk_path)], json: false }).unwrap();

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
