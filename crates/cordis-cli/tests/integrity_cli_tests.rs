//! Integration tests for Post-Quantum (ML-DSA-65) CLI commands (`keygen`, `sign-wasm`,
//! `verify-wasm`), `cordis doctor` signature + BLAKE3 ledger checks, and strict `--watch`
//! verification rollback.

use cordis_cli::{
    CliAction, DoctorOptions, KeygenOptions, SignLedgerOptions, SignWasmOptions, VerifyWasmOptions,
    WorkerConfig, parse_args,
};

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn cli_parses_keygen_sign_verify_and_trust_flags() {
    let keygen = parse_args(
        &args(&[
            "keygen",
            "--out-secret",
            "./keys/dev.sk",
            "--out-public",
            "./keys/dev.pk",
            "--force",
        ]),
        WorkerConfig::default(),
        false,
    )
    .expect("parse keygen");
    assert_eq!(
        keygen,
        CliAction::Keygen(KeygenOptions {
            out_secret: "./keys/dev.sk".to_string(),
            out_public: "./keys/dev.pk".to_string(),
            force: true,
        })
    );

    let sign = parse_args(
        &args(&[
            "sign-wasm",
            "./plugins/echo.wasm",
            "--key",
            "./keys/dev.sk",
            "--out",
            "./plugins/echo.wasm.sig",
            "--name",
            "echo",
        ]),
        WorkerConfig::default(),
        false,
    )
    .expect("parse sign-wasm");
    assert_eq!(
        sign,
        CliAction::SignWasm(SignWasmOptions {
            wasm_path: "./plugins/echo.wasm".to_string(),
            secret_key_path: "./keys/dev.sk".to_string(),
            out_path: Some("./plugins/echo.wasm.sig".to_string()),
            plugin_name: Some("echo".to_string()),
        })
    );

    let verify = parse_args(
        &args(&[
            "verify-wasm",
            "./plugins/echo.wasm",
            "--sig",
            "./plugins/echo.wasm.sig",
            "--plugin-name",
            "echo",
            "--trust-key",
            "./keys/dev.pk",
            "--trust-key",
            "./keys/extra.pk",
        ]),
        WorkerConfig::default(),
        false,
    )
    .expect("parse verify-wasm");
    assert_eq!(
        verify,
        CliAction::VerifyWasm(VerifyWasmOptions {
            wasm_path: "./plugins/echo.wasm".to_string(),
            sig_path: Some("./plugins/echo.wasm.sig".to_string()),
            trust_keys: vec!["./keys/dev.pk".to_string(), "./keys/extra.pk".to_string()],
            plugin_name: Some("echo".to_string()),
        })
    );

    let sign_plugin_name = parse_args(
        &args(&[
            "sign-wasm",
            "./plugins/echo.wasm",
            "--key",
            "./keys/dev.sk",
            "--plugin-name",
            "echo",
        ]),
        WorkerConfig::default(),
        false,
    )
    .expect("parse sign-wasm with --plugin-name");
    assert_eq!(
        sign_plugin_name,
        CliAction::SignWasm(SignWasmOptions {
            wasm_path: "./plugins/echo.wasm".to_string(),
            secret_key_path: "./keys/dev.sk".to_string(),
            out_path: None,
            plugin_name: Some("echo".to_string()),
        })
    );

    let run = parse_args(
        &args(&[
            "run",
            "./cordis.yml",
            "--allow-unsigned-wasm",
            "--trust-key",
            "./keys/dev.pk",
        ]),
        WorkerConfig::default(),
        false,
    )
    .expect("parse run with trust flags");
    match run {
        CliAction::Run(run_opts) => {
            assert!(run_opts.config.allow_unsigned_wasm);
            assert_eq!(
                run_opts.config.trust_keys,
                vec!["./keys/dev.pk".to_string()]
            );
        }
        other => panic!("expected Run, got {other:?}"),
    }

    let doctor = parse_args(
        &args(&[
            "doctor",
            "./cordis.yml",
            "--allow-unsigned-wasm",
            "--allow-unsigned-ledger",
            "--trust-key",
            "./keys/dev.pk",
            "--ledger",
            "./cordis.ledger.postcard",
        ]),
        WorkerConfig::default(),
        false,
    )
    .expect("parse doctor with integrity flags");
    assert_eq!(
        doctor,
        CliAction::Doctor(DoctorOptions {
            path: "./cordis.yml".to_string(),
            extra_plugins: Vec::new(),
            env: Default::default(),
            allow_unsigned_wasm: true,
            allow_unsigned_ledger: true,
            trust_keys: vec!["./keys/dev.pk".to_string()],
            ledgers: vec!["./cordis.ledger.postcard".to_string()],
            json: false,
        })
    );

    let sign_ledger = parse_args(
        &args(&[
            "sign-ledger",
            "./cordis.ledger.postcard",
            "--key",
            "./keys/dev.sk",
            "--out",
            "./cordis.ledger.postcard.sig",
        ]),
        WorkerConfig::default(),
        false,
    )
    .expect("parse sign-ledger");
    assert_eq!(
        sign_ledger,
        CliAction::SignLedger(SignLedgerOptions {
            ledger_path: "./cordis.ledger.postcard".to_string(),
            secret_key_path: "./keys/dev.sk".to_string(),
            out_path: Some("./cordis.ledger.postcard.sig".to_string()),
        })
    );
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use cordis_cli::{
        CheckStatus, KeygenOptions, NativeRuntime, SignWasmOptions, VerifyWasmOptions,
        WorkerConfig, format_doctor_report, format_sign_wasm_output, load_public_key,
        load_secret_key, run_doctor_with_options, run_keygen, run_sign_wasm, run_verify_wasm,
    };
    use cordis_core::integrity::{IntegrityLedger, blake3_hash};
    use cordis_logger::LoggerService;
    use cordis_package_wasm::{
        WasmPluginLoader, WasmPluginManifest, WasmSignatureEnvelope, WasmTrustStore,
    };
    use serde::{Deserialize, Serialize};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(prefix: &str) -> PathBuf {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-integrity-cli-{prefix}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct RevPayload {
        rev: u32,
    }

    /// Minimal WebAssembly Component Model plugin implementing `cordis:plugin/lifecycle@0.1.0`
    /// that returns a postcard-encoded `RevPayload { rev }` from `init`.
    fn compile_rev_wasm(rev: u32) -> Vec<u8> {
        let payload = postcard::to_allocvec(&RevPayload { rev }).unwrap();
        let hex_data: String = payload.iter().map(|b| format!("\\{b:02x}")).collect();
        let len = payload.len();
        let wat = format!(
            r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )

    (data (i32.const 512) "{hex_data}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 512))
      (i32.store (i32.const 264) (i32.const {len}))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get $payload_ptr))
      (i32.store (i32.const 264) (local.get $payload_len))
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#
        );
        wat::parse_str(&wat).expect("parse component WAT")
    }

    #[test]
    fn keygen_sign_verify_roundtrip_permissions_and_tamper_rejection() {
        let dir = temp_dir("keygen-sign-verify");
        let sk_path = dir.join("publisher.sk");
        let pk_path = dir.join("publisher.pk");

        let keygen = run_keygen(&KeygenOptions {
            out_secret: sk_path.to_string_lossy().into_owned(),
            out_public: pk_path.to_string_lossy().into_owned(),
            force: false,
        })
        .expect("keygen succeeds");
        assert!(sk_path.exists());
        assert!(pk_path.exists());

        // Refuses to overwrite existing keys unless `--force` is set.
        let overwrite_err = run_keygen(&KeygenOptions {
            out_secret: sk_path.to_string_lossy().into_owned(),
            out_public: pk_path.to_string_lossy().into_owned(),
            force: false,
        })
        .unwrap_err();
        assert!(overwrite_err.contains("refusing to overwrite"));

        // Verify restrictive 0o600 permissions on secret key on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&sk_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "secret key must have 0o600 permissions");
        }

        // Write a minimal valid WASM module and sign it.
        let wasm_path = dir.join("plugin.wasm");
        let wasm_bytes = compile_rev_wasm(1);
        std::fs::write(&wasm_path, &wasm_bytes).unwrap();

        let sign_out = run_sign_wasm(&SignWasmOptions {
            wasm_path: wasm_path.to_string_lossy().into_owned(),
            secret_key_path: sk_path.to_string_lossy().into_owned(),
            out_path: None,
            plugin_name: Some("plugin".to_string()),
        })
        .expect("sign-wasm succeeds");
        assert_eq!(sign_out.signer_key_id, keygen.key_id);
        assert_eq!(sign_out.digest, blake3_hash(&wasm_bytes));
        assert_eq!(
            sign_out.signature_path,
            WasmSignatureEnvelope::sidecar_path_for(&wasm_path)
        );
        assert!(sign_out.signature_path.exists());

        // Verify succeeds with the matching trusted public key and matching --plugin-name.
        let verify_out = run_verify_wasm(&VerifyWasmOptions {
            wasm_path: wasm_path.to_string_lossy().into_owned(),
            sig_path: None,
            trust_keys: vec![pk_path.to_string_lossy().into_owned()],
            plugin_name: Some("plugin".to_string()),
        })
        .expect("verify-wasm succeeds");
        assert_eq!(verify_out.digest, sign_out.digest);
        assert_eq!(verify_out.signer_key_id, keygen.key_id);
        assert_eq!(verify_out.plugin_name.as_deref(), Some("plugin"));

        // Verify fails when --plugin-name does not match the signed envelope.
        let wrong_name_err = run_verify_wasm(&VerifyWasmOptions {
            wasm_path: wasm_path.to_string_lossy().into_owned(),
            sig_path: None,
            trust_keys: vec![pk_path.to_string_lossy().into_owned()],
            plugin_name: Some("other-plugin".to_string()),
        })
        .unwrap_err();
        assert!(wrong_name_err.contains("plugin_name mismatch"));
        assert!(wrong_name_err.contains("--plugin-name other-plugin"));

        // Verify fails when envelope has plugin_name = None and --plugin-name is required.
        let unnamed_sig = dir.join("unnamed.wasm.sig");
        let secret_key = load_secret_key(&sk_path).unwrap();
        let unnamed_env = WasmSignatureEnvelope::sign(&secret_key, &wasm_bytes, None).unwrap();
        std::fs::write(&unnamed_sig, unnamed_env.to_postcard().unwrap()).unwrap();
        let missing_name_err = run_verify_wasm(&VerifyWasmOptions {
            wasm_path: wasm_path.to_string_lossy().into_owned(),
            sig_path: Some(unnamed_sig.to_string_lossy().into_owned()),
            trust_keys: vec![pk_path.to_string_lossy().into_owned()],
            plugin_name: Some("plugin".to_string()),
        })
        .unwrap_err();
        assert!(missing_name_err.contains("missing bound plugin_name"));

        // Verify fails with an untrusted key.
        let other_sk = dir.join("other.sk");
        let other_pk = dir.join("other.pk");
        run_keygen(&KeygenOptions {
            out_secret: other_sk.to_string_lossy().into_owned(),
            out_public: other_pk.to_string_lossy().into_owned(),
            force: false,
        })
        .unwrap();
        let untrusted_err = run_verify_wasm(&VerifyWasmOptions {
            wasm_path: wasm_path.to_string_lossy().into_owned(),
            sig_path: None,
            trust_keys: vec![other_pk.to_string_lossy().into_owned()],
            plugin_name: None,
        })
        .unwrap_err();
        assert!(untrusted_err.contains("untrusted"));

        // Tamper with 1 byte of the WASM binary -> verify must fail.
        let mut tampered = wasm_bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        std::fs::write(&wasm_path, &tampered).unwrap();
        let tamper_err = run_verify_wasm(&VerifyWasmOptions {
            wasm_path: wasm_path.to_string_lossy().into_owned(),
            sig_path: None,
            trust_keys: vec![pk_path.to_string_lossy().into_owned()],
            plugin_name: None,
        })
        .unwrap_err();
        assert!(tamper_err.contains("mismatch") || tamper_err.contains("verification failed"));

        // Restore WASM, corrupt `.wasm.sig` -> verify must fail.
        std::fs::write(&wasm_path, &wasm_bytes).unwrap();
        std::fs::write(&sign_out.signature_path, b"corrupted-sig-bytes").unwrap();
        let corrupt_err = run_verify_wasm(&VerifyWasmOptions {
            wasm_path: wasm_path.to_string_lossy().into_owned(),
            sig_path: None,
            trust_keys: vec![pk_path.to_string_lossy().into_owned()],
            plugin_name: None,
        })
        .unwrap_err();
        assert!(corrupt_err.contains("invalid signature sidecar"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn binary_keygen_sign_verify_and_doctor_with_ledger_verification() {
        let bin = env!("CARGO_BIN_EXE_cordis");
        let dir = temp_dir("bin-doctor-ledger");
        let sk_path = dir.join("rel.sk");
        let pk_path = dir.join("rel.pk");
        let wasm_path = dir.join("svc.wasm");
        let cfg_path = dir.join("cordis.yml");
        let ledger_path = dir.join("cordis.ledger.postcard");

        std::fs::write(&wasm_path, compile_rev_wasm(7)).unwrap();
        std::fs::write(&cfg_path, "- id: svc\n  name: ./svc.wasm\n").unwrap();

        // 1. `cordis keygen`
        let keygen_cmd = Command::new(bin)
            .args([
                "keygen",
                "--out-secret",
                sk_path.to_str().unwrap(),
                "--out-public",
                pk_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            keygen_cmd.status.success(),
            "keygen stderr: {}",
            String::from_utf8_lossy(&keygen_cmd.stderr)
        );

        // 2. Unsigned doctor fails in strict mode, warns with `--allow-unsigned-wasm`.
        let strict_fail =
            run_doctor_with_options(&cfg_path, &BTreeMap::new(), &[], &dir, false, &[], &[]);
        assert!(strict_fail.has_failures());

        let dev_warn =
            run_doctor_with_options(&cfg_path, &BTreeMap::new(), &[], &dir, true, &[], &[]);
        assert!(
            !dev_warn.has_failures(),
            "expected allow_unsigned_wasm to warn instead of fail:\n{}",
            format_doctor_report(&dev_warn)
        );
        assert!(
            dev_warn
                .checks
                .iter()
                .any(|c| c.status == CheckStatus::Warn && c.name.contains("./svc.wasm"))
        );

        // 3. `cordis sign-wasm` and `cordis verify-wasm`
        let sign_cmd = Command::new(bin)
            .args([
                "sign-wasm",
                wasm_path.to_str().unwrap(),
                "--key",
                sk_path.to_str().unwrap(),
                "--name",
                "svc",
            ])
            .output()
            .unwrap();
        assert!(
            sign_cmd.status.success(),
            "sign-wasm stderr: {}",
            String::from_utf8_lossy(&sign_cmd.stderr)
        );

        let verify_cmd = Command::new(bin)
            .args([
                "verify-wasm",
                wasm_path.to_str().unwrap(),
                "--trust-key",
                pk_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            verify_cmd.status.success(),
            "verify-wasm stderr: {}",
            String::from_utf8_lossy(&verify_cmd.stderr)
        );
        assert!(
            String::from_utf8_lossy(&verify_cmd.stdout).contains("ML-DSA-65 signature verified")
        );

        // 4. Write a valid hash-chained `IntegrityLedger` and exercise detached ML-DSA-65 checkpoint
        //    signing and strict/dev verification modes in `cordis doctor`.
        let mut ledger = IntegrityLedger::new();
        ledger.append(
            "wasm.load",
            blake3_hash(&std::fs::read(&wasm_path).unwrap()),
        );
        ledger.append("config.reconcile", blake3_hash(b"v1"));
        let ledger_bytes = ledger.to_postcard().unwrap();
        std::fs::write(&ledger_path, &ledger_bytes).unwrap();

        // 4a. Without `.sig`, strict `--trust-key` fails with exit code 1.
        let doctor_missing_sig = Command::new(bin)
            .args([
                "doctor",
                cfg_path.to_str().unwrap(),
                "--trust-key",
                pk_path.to_str().unwrap(),
                "--ledger",
                ledger_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(doctor_missing_sig.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&doctor_missing_sig.stdout)
                .contains("missing detached ML-DSA-65 checkpoint signature")
        );

        // 4b. `--allow-unsigned-ledger` downgrades missing `.sig` from FAIL to WARN.
        let doctor_allow_unsigned = Command::new(bin)
            .args([
                "doctor",
                cfg_path.to_str().unwrap(),
                "--trust-key",
                pk_path.to_str().unwrap(),
                "--allow-unsigned-ledger",
                "--ledger",
                ledger_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            doctor_allow_unsigned.status.success(),
            "expected --allow-unsigned-ledger to succeed:\n{}",
            String::from_utf8_lossy(&doctor_allow_unsigned.stdout)
        );
        assert!(
            String::from_utf8_lossy(&doctor_allow_unsigned.stdout)
                .contains("permitted by --allow-unsigned-ledger")
        );

        // 4c. Without `--trust-key` and without `.sig`, `cordis doctor` warns and advises signing.
        let doctor_no_key_warn = Command::new(bin)
            .args([
                "doctor",
                cfg_path.to_str().unwrap(),
                "--allow-unsigned-wasm",
                "--ledger",
                ledger_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            doctor_no_key_warn.status.success(),
            "expected unsigned ledger without --trust-key to warn:\n{}",
            String::from_utf8_lossy(&doctor_no_key_warn.stdout)
        );
        let no_key_stdout = String::from_utf8_lossy(&doctor_no_key_warn.stdout);
        assert!(no_key_stdout.contains("WARN"));
        assert!(no_key_stdout.contains("cordis sign-ledger"));

        // 4d. Sign the ledger with `cordis sign-ledger` and verify `cordis doctor --trust-key` passes.
        let sign_ledger_cmd = Command::new(bin)
            .args([
                "sign-ledger",
                ledger_path.to_str().unwrap(),
                "--key",
                sk_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            sign_ledger_cmd.status.success(),
            "sign-ledger stderr: {}",
            String::from_utf8_lossy(&sign_ledger_cmd.stderr)
        );
        assert!(
            String::from_utf8_lossy(&sign_ledger_cmd.stdout)
                .contains("Signed IntegrityLedger checkpoint with ML-DSA-65")
        );
        let ledger_sig_path =
            cordis_core::integrity::LedgerCheckpoint::sidecar_path_for(&ledger_path);
        assert!(ledger_sig_path.is_file());

        let doctor_ok = Command::new(bin)
            .args([
                "doctor",
                cfg_path.to_str().unwrap(),
                "--trust-key",
                pk_path.to_str().unwrap(),
                "--ledger",
                ledger_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            doctor_ok.status.success(),
            "doctor stdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&doctor_ok.stdout),
            String::from_utf8_lossy(&doctor_ok.stderr)
        );
        let doctor_stdout = String::from_utf8_lossy(&doctor_ok.stdout);
        assert!(doctor_stdout.contains("hash chain and ML-DSA-65 checkpoint verified"));

        // 4e. Signed ledger with NO `--trust-key` configured must fail clearly.
        let doctor_sig_without_trust = Command::new(bin)
            .args([
                "doctor",
                cfg_path.to_str().unwrap(),
                "--allow-unsigned-wasm",
                "--ledger",
                ledger_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(doctor_sig_without_trust.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&doctor_sig_without_trust.stdout)
                .contains("no trusted ML-DSA-65 public keys were configured")
        );

        // 4f. Signed ledger checked against an untrusted key must fail clearly.
        let other_sk = dir.join("other.sk");
        let other_pk = dir.join("other.pk");
        run_keygen(&KeygenOptions {
            out_secret: other_sk.to_string_lossy().into_owned(),
            out_public: other_pk.to_string_lossy().into_owned(),
            force: false,
        })
        .unwrap();
        let doctor_untrusted = Command::new(bin)
            .args([
                "doctor",
                cfg_path.to_str().unwrap(),
                "--trust-key",
                other_pk.to_str().unwrap(),
                "--ledger",
                ledger_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(doctor_untrusted.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&doctor_untrusted.stdout)
                .contains("untrusted ML-DSA-65 key_id")
        );

        // 4g. Forged ledger with recomputed valid BLAKE3 chain (same length, different content)
        //     must be rejected by ML-DSA-65 checkpoint verification.
        let mut forged_ledger = IntegrityLedger::new();
        forged_ledger.append("wasm.load", blake3_hash(b"attacker-wasm"));
        forged_ledger.append("config.reconcile", blake3_hash(b"v1"));
        assert!(forged_ledger.verify().is_ok());
        std::fs::write(&ledger_path, forged_ledger.to_postcard().unwrap()).unwrap();

        let doctor_forged = Command::new(bin)
            .args([
                "doctor",
                cfg_path.to_str().unwrap(),
                "--trust-key",
                pk_path.to_str().unwrap(),
                "--ledger",
                ledger_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(doctor_forged.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&doctor_forged.stdout)
                .contains("ML-DSA-65 ledger checkpoint verification failed")
        );

        // 5. Tamper with raw ledger bytes (broken BLAKE3 chain) -> `cordis doctor --ledger`
        //    and `cordis sign-ledger` must both fail with exit code 1.
        let mut tampered_ledger = ledger_bytes.clone();
        let mid = tampered_ledger.len() / 2;
        tampered_ledger[mid] ^= 0x5a;
        std::fs::write(&ledger_path, &tampered_ledger).unwrap();

        let doctor_tampered = Command::new(bin)
            .args([
                "doctor",
                cfg_path.to_str().unwrap(),
                "--trust-key",
                pk_path.to_str().unwrap(),
                "--ledger",
                ledger_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(doctor_tampered.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&doctor_tampered.stdout)
                .contains("integrity ledger verification failed")
        );

        let sign_corrupt = Command::new(bin)
            .args([
                "sign-ledger",
                ledger_path.to_str().unwrap(),
                "--key",
                sk_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(sign_corrupt.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&sign_corrupt.stderr)
                .contains("failed to verify integrity ledger")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn watch_mode_strict_verifies_signatures_and_preserves_live_fiber_on_failure() {
        let dir = temp_dir("watch-strict-rollback");
        let sk_path = dir.join("trusted.sk");
        let pk_path = dir.join("trusted.pk");
        let wasm_path = dir.join("counter.wasm");
        let cfg_path = dir.join("cordis.yml");

        run_keygen(&KeygenOptions {
            out_secret: sk_path.to_string_lossy().into_owned(),
            out_public: pk_path.to_string_lossy().into_owned(),
            force: false,
        })
        .unwrap();

        // Write and sign v1.
        std::fs::write(&wasm_path, compile_rev_wasm(1)).unwrap();
        run_sign_wasm(&SignWasmOptions {
            wasm_path: wasm_path.to_string_lossy().into_owned(),
            secret_key_path: sk_path.to_string_lossy().into_owned(),
            out_path: None,
            plugin_name: Some("counter".to_string()),
        })
        .unwrap();
        std::fs::write(&cfg_path, "- id: counter\n  name: ./counter.wasm\n").unwrap();

        let logger_service = LoggerService::new();
        let logger = logger_service.logger("watch-strict");
        let worker_cfg = WorkerConfig {
            base_url: Some(dir.to_string_lossy().into_owned()),
            path: "./cordis.yml".to_string(),
            watch: true,
            allow_unsigned_wasm: false,
            trust_keys: vec![pk_path.to_string_lossy().into_owned()],
            ..WorkerConfig::default()
        };

        let mut runtime = NativeRuntime::boot(&worker_cfg, &logger)
            .await
            .expect("strict boot with signed v1 should succeed");
        let canon = std::fs::canonicalize(&wasm_path).unwrap();

        let active_rev = |rt: &NativeRuntime| -> u32 {
            let obs = rt.latest_wasm_observer(&canon).expect("tracked observer");
            let payload: RevPayload = obs
                .latest_handle()
                .expect("live handle")
                .decode_init_output()
                .expect("decode RevPayload");
            payload.rev
        };
        assert_eq!(active_rev(&runtime), 1);
        runtime
            .verify_ledgers()
            .expect("ledgers verified after boot");
        assert!(!runtime.wasm_ledger_snapshot().is_empty());

        // Overwrite with v2 WITHOUT updating `.wasm.sig` (signature/digest mismatch).
        std::fs::write(&wasm_path, compile_rev_wasm(2)).unwrap();
        let reloaded_bad = runtime.reload_wasm_path(&canon, &logger).await;
        assert!(
            !reloaded_bad,
            "reload with mismatched ML-DSA-65 signature must fail"
        );
        // Live v1 fiber must remain untouched!
        assert_eq!(active_rev(&runtime), 1);
        runtime
            .verify_ledgers()
            .expect("ledgers remain valid after rejected reload");

        // Now properly sign v2 with the trusted key and reload -> v2 activates.
        run_sign_wasm(&SignWasmOptions {
            wasm_path: wasm_path.to_string_lossy().into_owned(),
            secret_key_path: sk_path.to_string_lossy().into_owned(),
            out_path: None,
            plugin_name: Some("counter".to_string()),
        })
        .unwrap();
        let reloaded_ok = runtime.reload_wasm_path(&canon, &logger).await;
        assert!(reloaded_ok, "reload with validly signed v2 must succeed");
        assert_eq!(active_rev(&runtime), 2);
        runtime
            .verify_ledgers()
            .expect("ledgers verified after signed v2 reload");

        runtime.shutdown(None).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn doctor_enforces_plugin_name_binding_and_loads_directory_trust_store_with_sidecars() {
        let dir = temp_dir("doctor-plugin-binding");
        let sk_path = dir.join("rel.sk");
        let pk_path = dir.join("rel.pk");
        let wasm_path = dir.join("svc.wasm");
        let cfg_path = dir.join("cordis.yml");

        run_keygen(&KeygenOptions {
            out_secret: sk_path.to_string_lossy().into_owned(),
            out_public: pk_path.to_string_lossy().into_owned(),
            force: false,
        })
        .unwrap();

        std::fs::write(&wasm_path, compile_rev_wasm(3)).unwrap();
        std::fs::write(&cfg_path, "- id: svc\n  name: ./svc.wasm\n").unwrap();

        // Populate directory with non-trust sidecars that previously broke directory --trust-key scans.
        std::fs::write(dir.join("ignored.key"), b"not-a-public-key").unwrap();
        std::fs::write(dir.join("other.wasm.postcard"), b"manifest-bytes").unwrap();
        std::fs::write(dir.join("other.manifest.postcard"), b"manifest-bytes").unwrap();
        std::fs::write(dir.join("cordis.ledger.postcard"), b"not-a-key").unwrap();

        // 1. Signed for "wrong-plugin" -> doctor fails with PluginNameMismatch and re-sign hint.
        run_sign_wasm(&SignWasmOptions {
            wasm_path: wasm_path.to_string_lossy().into_owned(),
            secret_key_path: sk_path.to_string_lossy().into_owned(),
            out_path: None,
            plugin_name: Some("wrong-plugin".to_string()),
        })
        .unwrap();

        let mismatch_report = run_doctor_with_options(
            &cfg_path,
            &BTreeMap::new(),
            &[],
            &dir,
            false,
            &[dir.to_string_lossy().into_owned()],
            &[],
        );
        assert!(mismatch_report.has_failures());
        let formatted_mismatch = format_doctor_report(&mismatch_report);
        assert!(
            formatted_mismatch.contains("plugin_name mismatch"),
            "expected plugin_name mismatch in doctor report:\n{formatted_mismatch}"
        );
        assert!(
            formatted_mismatch.contains("cordis sign-wasm")
                && formatted_mismatch.contains("--plugin-name svc"),
            "expected re-sign hint in doctor report:\n{formatted_mismatch}"
        );

        // 2. Signed with plugin_name = None -> doctor also fails with re-sign hint.
        let secret_key = load_secret_key(&sk_path).unwrap();
        let wasm_bytes = std::fs::read(&wasm_path).unwrap();
        let unbound_env = WasmSignatureEnvelope::sign(&secret_key, &wasm_bytes, None).unwrap();
        std::fs::write(
            WasmSignatureEnvelope::sidecar_path_for(&wasm_path),
            unbound_env.to_postcard().unwrap(),
        )
        .unwrap();
        let missing_name_report = run_doctor_with_options(
            &cfg_path,
            &BTreeMap::new(),
            &[],
            &dir,
            false,
            &[dir.to_string_lossy().into_owned()],
            &[],
        );
        assert!(missing_name_report.has_failures());
        let formatted_missing = format_doctor_report(&missing_name_report);
        assert!(
            formatted_missing.contains("missing bound plugin_name")
                && formatted_missing.contains("--plugin-name svc"),
            "expected missing bound plugin_name with re-sign hint:\n{formatted_missing}"
        );

        // 3. Re-signed with matching plugin_name "svc" -> doctor passes using directory --trust-key!
        run_sign_wasm(&SignWasmOptions {
            wasm_path: wasm_path.to_string_lossy().into_owned(),
            secret_key_path: sk_path.to_string_lossy().into_owned(),
            out_path: None,
            plugin_name: Some("svc".to_string()),
        })
        .unwrap();
        let ok_report = run_doctor_with_options(
            &cfg_path,
            &BTreeMap::new(),
            &[],
            &dir,
            false,
            &[dir.to_string_lossy().into_owned()],
            &[],
        );
        assert!(
            !ok_report.has_failures(),
            "expected doctor to pass with directory trust store and matching plugin_name:\n{}",
            format_doctor_report(&ok_report)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sign_wasm_resolves_default_plugin_name_and_integrates_with_doctor_and_strict_loader() {
        let dir = temp_dir("sign-default-name");
        let sk_path = dir.join("rel.sk");
        let pk_path = dir.join("rel.pk");
        let wasm_path = dir.join("alpha.wasm");
        let cfg_path = dir.join("cordis.yml");
        let manifest_path = dir.join("alpha.wasm.postcard");

        run_keygen(&KeygenOptions {
            out_secret: sk_path.to_string_lossy().into_owned(),
            out_public: pk_path.to_string_lossy().into_owned(),
            force: false,
        })
        .unwrap();
        std::fs::write(&wasm_path, compile_rev_wasm(9)).unwrap();
        std::fs::write(&cfg_path, "- id: alpha\n  name: ./alpha.wasm\n").unwrap();

        let mut trust_store = WasmTrustStore::new();
        trust_store.insert(load_public_key(&pk_path).unwrap());
        let strict_loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_store(trust_store);

        let sign = |plugin_name: Option<&str>| {
            run_sign_wasm(&SignWasmOptions {
                wasm_path: wasm_path.to_string_lossy().into_owned(),
                secret_key_path: sk_path.to_string_lossy().into_owned(),
                out_path: None,
                plugin_name: plugin_name.map(ToString::to_string),
            })
        };
        let pk_list = [pk_path.to_string_lossy().into_owned()];
        let run_doc = || {
            run_doctor_with_options(&cfg_path, &BTreeMap::new(), &[], &dir, false, &pk_list, &[])
        };

        // 1. No sidecar manifest and plugin_name: None -> binds file_stem() ("alpha").
        let stem_out = sign(None).expect("default file_stem signing succeeds");
        assert_eq!(stem_out.plugin_name, "alpha");
        assert!(format_sign_wasm_output(&stem_out).contains("Plugin Name     : alpha"));
        strict_loader
            .compile_file(&wasm_path)
            .expect("strict loader accepts default file_stem signature");
        let doc_stem = run_doc();
        assert!(
            !doc_stem.has_failures(),
            "{}",
            format_doctor_report(&doc_stem)
        );

        // 2. Adjacent sidecar manifest with non-empty name -> preferred over file_stem().
        //    When `cordis.yml` declares a different `id: alpha`, `cordis doctor` catches the
        //    mismatch (matching config-driven `cordis run`). When `cordis.yml` has no `id`,
        //    `cordis doctor` falls back to the sidecar manifest name and passes.
        let manifest = WasmPluginManifest::new("logical-alpha");
        std::fs::write(&manifest_path, postcard::to_allocvec(&manifest).unwrap()).unwrap();
        let manifest_out = sign(None).expect("sidecar manifest name signing succeeds");
        assert_eq!(manifest_out.plugin_name, "logical-alpha");
        strict_loader
            .compile_file_with_manifest(&wasm_path, &manifest)
            .expect("strict loader accepts sidecar manifest name signature");
        let doc_id_precedence = run_doc();
        assert!(
            doc_id_precedence.has_failures(),
            "expected doctor to enforce cordis.yml id precedence over sidecar manifest"
        );
        let formatted_id_precedence = format_doctor_report(&doc_id_precedence);
        assert!(
            formatted_id_precedence.contains("plugin_name mismatch")
                && formatted_id_precedence.contains("--plugin-name alpha"),
            "expected plugin_name mismatch with --plugin-name alpha hint:\n{formatted_id_precedence}"
        );

        let no_id_cfg_path = dir.join("cordis-no-id.yml");
        std::fs::write(&no_id_cfg_path, "[]\n").unwrap();
        let doc_manifest = run_doctor_with_options(
            &no_id_cfg_path,
            &BTreeMap::new(),
            &[wasm_path.to_string_lossy().into_owned()],
            &dir,
            false,
            &pk_list,
            &[],
        );
        assert!(
            !doc_manifest.has_failures(),
            "{}",
            format_doctor_report(&doc_manifest)
        );

        // 3. Explicit --plugin-name overrides sidecar manifest and file_stem().
        let override_out = sign(Some("explicit-override")).expect("explicit override succeeds");
        assert_eq!(override_out.plugin_name, "explicit-override");

        // 4. Malformed sidecar manifest falls back cleanly to file_stem().
        std::fs::write(&manifest_path, b"not-a-valid-postcard-manifest").unwrap();
        let fallback_out = sign(None).expect("malformed sidecar falls back to file_stem");
        assert_eq!(fallback_out.plugin_name, "alpha");

        // 5. Explicit blank/whitespace-only plugin_name returns a clear error.
        let blank_err = sign(Some("   ")).unwrap_err();
        assert!(blank_err.contains("empty or whitespace-only"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hyphenated_plugin_build_emits_postcard_sidecar_and_passes_doctor_run_and_preload() {
        use std::os::unix::fs::PermissionsExt;

        use cordis_cli::{
            BuildOptions, EnvLoadOptions, check_yaml_content, load_wasm_manifest_file, run_build,
            run_check_file_with_mode,
        };

        let dir = temp_dir("hyphenated-e2e");
        let sk_path = dir.join("cordis.ml-dsa-65.sk");
        let pk_path = dir.join("cordis.ml-dsa-65.pk");
        let out_dir = dir.join("target/wasm32-wasip2/release");
        let wasm_path = out_dir.join("my_plugin.wasm");
        let sig_path = WasmSignatureEnvelope::sidecar_path_for(&wasm_path);
        let sidecar_path = out_dir.join("my_plugin.wasm.postcard");
        let json_sidecar_path = out_dir.join("my_plugin.wasm.json");
        let cfg_path = dir.join("cordis.yml");

        std::fs::create_dir_all(&out_dir).unwrap();
        run_keygen(&KeygenOptions {
            out_secret: sk_path.to_string_lossy().into_owned(),
            out_public: pk_path.to_string_lossy().into_owned(),
            force: false,
        })
        .unwrap();

        // Write a fixture component .wasm and an executable mock compiler script that copies it.
        let fixture_wasm = dir.join("fixture.wasm");
        std::fs::write(&fixture_wasm, compile_rev_wasm(42)).unwrap();
        let build_script = dir.join("mock_build.sh");
        std::fs::write(
            &build_script,
            format!(
                "#!/bin/sh\nmkdir -p \"{}\"\ncp \"{}\" \"{}\"\n",
                out_dir.display(),
                fixture_wasm.display(),
                wasm_path.display()
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&build_script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&build_script, perms).unwrap();

        std::fs::write(
            &cfg_path,
            format!(
                "- id: my-plugin\n  name: ./target/wasm32-wasip2/release/my_plugin.wasm\n  source: .\n  build:\n    - {}\n",
                build_script.display()
            ),
        )
        .unwrap();

        // 1. `cordis check` preserves `cordis.yml` `id` in `wasm_plugin_ids`.
        let check_report = run_check_file_with_mode(&cfg_path, None, &BTreeMap::new(), &[]);
        assert!(
            check_report.wasm_plugins.is_empty(),
            "before build, .wasm does not exist on disk yet"
        );
        let in_memory_check = check_yaml_content(
            &cfg_path.display().to_string(),
            &std::fs::read_to_string(&cfg_path).unwrap(),
            &BTreeMap::new(),
            &[],
        );
        assert!(in_memory_check.is_ok());
        assert_eq!(
            in_memory_check
                .wasm_plugin_ids
                .get("./target/wasm32-wasip2/release/my_plugin.wasm")
                .map(String::as_str),
            Some("my-plugin")
        );

        // 2. `cordis build --release --sign-key` produces `.wasm.sig` bound to `my-plugin`
        //    AND binary `.wasm.postcard` with `name == "my-plugin"` (never JSON).
        let build_opts = BuildOptions {
            path: cfg_path.to_string_lossy().into_owned(),
            release: true,
            target: cordis_cli::DEFAULT_WASM_BUILD_TARGET.to_string(),
            world: None,
            jobs: Some(1),
            sign_key: Some(sk_path.to_string_lossy().into_owned()),
            env: EnvLoadOptions {
                no_env: true,
                ..EnvLoadOptions::default()
            },
        };
        let build_exit = run_build(&build_opts, &BTreeMap::new())
            .await
            .expect("cordis build should succeed");
        assert_eq!(build_exit, 0);
        assert!(wasm_path.is_file(), "built .wasm must exist");
        assert!(sig_path.is_file(), "built .wasm.sig must exist");
        assert!(sidecar_path.is_file(), "built .wasm.postcard must exist");
        assert!(
            !json_sidecar_path.exists(),
            "cordis build must never auto-generate JSON sidecars"
        );

        let envelope =
            WasmSignatureEnvelope::from_postcard(&std::fs::read(&sig_path).unwrap()).unwrap();
        assert_eq!(envelope.plugin_name.as_deref(), Some("my-plugin"));

        let decoded_manifest = load_wasm_manifest_file(&sidecar_path).unwrap();
        assert_eq!(decoded_manifest.name, "my-plugin");

        // 3. `cordis doctor --trust-key` passes for the built hyphenated plugin.
        let trust_keys = vec![pk_path.to_string_lossy().into_owned()];
        let doctor_pass = run_doctor_with_options(
            &cfg_path,
            &BTreeMap::new(),
            &[],
            &dir,
            false,
            &trust_keys,
            &[],
        );
        assert!(
            !doctor_pass.has_failures(),
            "expected doctor to pass for built hyphenated plugin:\n{}",
            format_doctor_report(&doctor_pass)
        );

        // 4. `cordis doctor --trust-key` also passes without the sidecar (pure `cordis.yml` id).
        std::fs::remove_file(&sidecar_path).unwrap();
        let doctor_without_sidecar = run_doctor_with_options(
            &cfg_path,
            &BTreeMap::new(),
            &[],
            &dir,
            false,
            &trust_keys,
            &[],
        );
        assert!(
            !doctor_without_sidecar.has_failures(),
            "expected doctor to pass via cordis.yml id even without sidecar:\n{}",
            format_doctor_report(&doctor_without_sidecar)
        );

        // 5. `cordis doctor --trust-key` fails with PluginNameMismatch and `--plugin-name my-plugin`
        //    hint when the artifact is signed with the wrong name (`my_plugin`).
        run_sign_wasm(&SignWasmOptions {
            wasm_path: wasm_path.to_string_lossy().into_owned(),
            secret_key_path: sk_path.to_string_lossy().into_owned(),
            out_path: None,
            plugin_name: Some("my_plugin".to_string()),
        })
        .unwrap();
        let doctor_mismatch = run_doctor_with_options(
            &cfg_path,
            &BTreeMap::new(),
            &[],
            &dir,
            false,
            &trust_keys,
            &[],
        );
        assert!(doctor_mismatch.has_failures());
        let formatted_mismatch = format_doctor_report(&doctor_mismatch);
        assert!(
            formatted_mismatch.contains("plugin_name mismatch")
                && formatted_mismatch.contains("--plugin-name my-plugin"),
            "expected PluginNameMismatch and --plugin-name my-plugin hint:\n{formatted_mismatch}"
        );

        // 6. Unsigned plugin fix hint in `cordis doctor` also passes `--plugin-name my-plugin`.
        std::fs::remove_file(&sig_path).unwrap();
        let doctor_unsigned = run_doctor_with_options(
            &cfg_path,
            &BTreeMap::new(),
            &[],
            &dir,
            false,
            &trust_keys,
            &[],
        );
        assert!(doctor_unsigned.has_failures());
        let formatted_unsigned = format_doctor_report(&doctor_unsigned);
        assert!(
            formatted_unsigned.contains("--plugin-name my-plugin"),
            "expected unsigned fix hint to include --plugin-name my-plugin:\n{formatted_unsigned}"
        );

        // 7. Rebuilding with an existing user-authored `.wasm.postcard` or `<stem>.manifest.postcard`
        //    must NEVER overwrite the existing sidecar.
        let mut custom_manifest = WasmPluginManifest::new("my-plugin");
        custom_manifest.inject.insert("logger".to_string());
        let custom_bytes = cordis_package_wasm::encode_postcard(&custom_manifest).unwrap();
        std::fs::write(&sidecar_path, &custom_bytes).unwrap();

        let rebuild_exit = run_build(&build_opts, &BTreeMap::new())
            .await
            .expect("rebuild should succeed");
        assert_eq!(rebuild_exit, 0);
        assert_eq!(
            std::fs::read(&sidecar_path).unwrap(),
            custom_bytes,
            "cordis build must not overwrite existing .wasm.postcard"
        );

        // Also check `<stem>.manifest.postcard` preservation.
        std::fs::remove_file(&sidecar_path).unwrap();
        let alt_sidecar_path = out_dir.join("my_plugin.manifest.postcard");
        std::fs::write(&alt_sidecar_path, &custom_bytes).unwrap();
        let rebuild_alt_exit = run_build(&build_opts, &BTreeMap::new())
            .await
            .expect("rebuild with .manifest.postcard should succeed");
        assert_eq!(rebuild_alt_exit, 0);
        assert!(
            !sidecar_path.exists(),
            "cordis build must not create .wasm.postcard when .manifest.postcard exists"
        );
        assert_eq!(
            std::fs::read(&alt_sidecar_path).unwrap(),
            custom_bytes,
            "cordis build must not overwrite existing .manifest.postcard"
        );

        // Reset to auto-generated `.wasm.postcard` via fresh build for runtime tests.
        std::fs::remove_file(&alt_sidecar_path).unwrap();
        let fresh_build_exit = run_build(&build_opts, &BTreeMap::new())
            .await
            .expect("fresh build should succeed");
        assert_eq!(fresh_build_exit, 0);
        assert!(sidecar_path.is_file());

        // 8. Config-driven `cordis run --trust-key` passes strict ML-DSA-65 verification.
        let logger_service = LoggerService::new();
        let logger = logger_service.logger("hyphenated-e2e");
        let run_cfg = WorkerConfig {
            base_url: Some(dir.to_string_lossy().into_owned()),
            path: "./cordis.yml".to_string(),
            allow_unsigned_wasm: false,
            trust_keys: trust_keys.clone(),
            ..WorkerConfig::default()
        };
        let config_runtime = NativeRuntime::boot(&run_cfg, &logger)
            .await
            .expect("config-driven cordis run --trust-key must pass for hyphenated plugin");
        config_runtime.shutdown(None).await;

        // 9. Direct `cordis run --wasm ./target/wasm32-wasip2/release/my_plugin.wasm --trust-key`
        //    preload reads `my_plugin.wasm.postcard` and passes strict ML-DSA-65 verification.
        let empty_cfg = dir.join("empty.yml");
        std::fs::write(&empty_cfg, "[]\n").unwrap();
        let preload_cfg = WorkerConfig {
            base_url: Some(dir.to_string_lossy().into_owned()),
            path: "./empty.yml".to_string(),
            wasm_plugins: vec!["./target/wasm32-wasip2/release/my_plugin.wasm".to_string()],
            allow_unsigned_wasm: false,
            trust_keys,
            ..WorkerConfig::default()
        };
        let preload_runtime = NativeRuntime::boot(&preload_cfg, &logger)
            .await
            .expect("direct cordis run --wasm --trust-key preload must pass via postcard sidecar");
        preload_runtime.shutdown(None).await;

        let _ = std::fs::remove_dir_all(&dir);
    }
}
