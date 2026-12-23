#![cfg(not(target_arch = "wasm32"))]

mod common;

use cordis_core::integrity::{ML_DSA_65_SEED_LEN, MlDsa65Keypair};
use cordis_package_wasm::{
    KvStore, KvStoreLimits, WasmHostError, WasmLifecycleStage, WasmPluginLoader,
    WasmPluginManifest, WasmResourceLimits, WasmSignatureEnvelope, WasmTrustPolicy, WasmTrustStore,
    read_regular_file_bounded_io,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-wasm-hardening-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn minimal_component_bytes() -> Vec<u8> {
    let wat = r#"
(component
  (core module $m
    (memory (export "memory") 1)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 4096))
    (func (export "init") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )
  (core instance $i (instantiate $m))
  (alias core export $i "memory" (core memory $mem))
  (alias core export $i "realloc" (core func $realloc))
  (func $init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $i "init") (memory $mem) (realloc $realloc)))
  (func $on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
  (func $dispose (result (result (error string)))
    (canon lift (core func $i "dispose") (memory $mem) (realloc $realloc)))
  (instance $lc
    (export "init" (func $init))
    (export "on-event" (func $on_event))
    (export "dispose" (func $dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lc))
)
"#;
    common::parse_v2_component_wat(wat)
}

fn assert_compile_payload_too_large(
    err: WasmHostError,
    expected_plugin: &str,
    expected_actual: usize,
    expected_max: usize,
) {
    assert_eq!(err.stage(), Some(WasmLifecycleStage::Compile));
    assert_eq!(err.plugin_name(), Some(expected_plugin));
    match err {
        WasmHostError::Plugin { source, .. } => match *source {
            WasmHostError::PayloadTooLarge {
                actual_bytes,
                max_bytes,
            } => {
                assert_eq!(actual_bytes, expected_actual);
                assert_eq!(max_bytes, expected_max);
            }
            other => panic!("expected PayloadTooLarge inner error, got {other:?}"),
        },
        other => panic!("expected WasmHostError::Plugin wrapper, got {other:?}"),
    }
}

#[tokio::test]
async fn in_memory_compile_methods_reject_oversized_bytes_before_hashing_or_compiling() {
    let valid_bytes = minimal_component_bytes();
    assert!(valid_bytes.len() > 64);
    let max_bytes = 64usize;
    let oversized = vec![0xAAu8; max_bytes + 17];

    let kp = MlDsa65Keypair::from_seed(&[0x42u8; ML_DSA_65_SEED_LEN]);
    let trust_store = WasmTrustStore::new().with_key(kp.public_key().clone());
    // Intentionally sign a *different* small slice so we prove size check runs BEFORE signature verification.
    let envelope =
        WasmSignatureEnvelope::sign(kp.secret_key(), b"small", Some("oversized-signed".into()))
            .expect("sign envelope");

    // Use Strict policy on a loader to also prove size check runs BEFORE trust policy / ledger rejection.
    let strict_loader = WasmPluginLoader::new(WasmResourceLimits {
        max_wasm_module_bytes: max_bytes,
        ..WasmResourceLimits::default()
    })
    .expect("create strict loader")
    .with_trust_policy(WasmTrustPolicy::Strict)
    .with_trust_store(trust_store.clone());

    let manifest = WasmPluginManifest::new("oversized-manifest");

    // 1. compile_bytes
    let err = strict_loader
        .compile_bytes("oversized-sync", &oversized)
        .err()
        .expect("compile_bytes must reject oversized slice");
    assert_compile_payload_too_large(err, "oversized-sync", oversized.len(), max_bytes);

    // 2. compile_bytes_async
    let err = strict_loader
        .compile_bytes_async("oversized-async", oversized.clone())
        .await
        .err()
        .expect("compile_bytes_async must reject oversized slice");
    assert_compile_payload_too_large(err, "oversized-async", oversized.len(), max_bytes);

    // 3. compile_signed_bytes
    let err = strict_loader
        .compile_signed_bytes("oversized-signed", &oversized, &envelope)
        .err()
        .expect("compile_signed_bytes must reject oversized slice");
    assert_compile_payload_too_large(err, "oversized-signed", oversized.len(), max_bytes);

    // 4. compile_signed_bytes_async
    let err = strict_loader
        .compile_signed_bytes_async("oversized-signed", oversized.clone(), envelope)
        .await
        .err()
        .expect("compile_signed_bytes_async must reject oversized slice");
    assert_compile_payload_too_large(err, "oversized-signed", oversized.len(), max_bytes);

    // 5. compile_bytes_with_manifest
    let err = strict_loader
        .compile_bytes_with_manifest(&manifest, &oversized)
        .err()
        .expect("compile_bytes_with_manifest must reject oversized slice");
    assert_compile_payload_too_large(err, "oversized-manifest", oversized.len(), max_bytes);

    // 6. compile_bytes_with_manifest_async
    let err = strict_loader
        .compile_bytes_with_manifest_async(&manifest, oversized.clone())
        .await
        .err()
        .expect("compile_bytes_with_manifest_async must reject oversized slice");
    assert_compile_payload_too_large(err, "oversized-manifest", oversized.len(), max_bytes);

    assert_eq!(
        strict_loader.compile_count(),
        0,
        "oversized bytes must never reach compilation"
    );
    assert_eq!(
        strict_loader.ledger_len(),
        0,
        "oversized bytes must be rejected before hashing or recording ledger events"
    );

    // Boundary check: exact limit succeeds.
    let ok_loader = WasmPluginLoader::new(WasmResourceLimits {
        max_wasm_module_bytes: valid_bytes.len(),
        ..WasmResourceLimits::default()
    })
    .expect("create ok loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    assert!(ok_loader.compile_bytes("exact-fit", &valid_bytes).is_ok());
}

#[test]
fn trust_store_load_from_path_enforces_file_size_symlink_and_dir_entry_bounds() {
    let dir = unique_temp_dir("trust-bounds");

    // 1. Oversized single key file fails fast with FileTooLarge.
    let oversized_single = dir.join("oversized.pk");
    let oversized_len = WasmTrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES + 1;
    std::fs::write(&oversized_single, vec![0x55u8; oversized_len]).unwrap();

    let err = WasmTrustStore::load_from_path(&oversized_single)
        .expect_err("oversized single trust key file must be rejected");
    assert!(
        matches!(
            err,
            WasmHostError::FileTooLarge {
                actual_bytes,
                max_bytes,
                ..
            } if actual_bytes == oversized_len as u64
                && max_bytes == WasmTrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES
        ),
        "expected FileTooLarge for single file, got {err:?}"
    );

    // 2. Oversized key file inside directory fails fast with FileTooLarge.
    let dir_oversized = dir.join("dir-with-oversized");
    std::fs::create_dir_all(&dir_oversized).unwrap();
    std::fs::write(dir_oversized.join("bad.pub"), vec![0x77u8; oversized_len]).unwrap();
    let err = WasmTrustStore::load_from_path(&dir_oversized)
        .expect_err("oversized key file in directory must be rejected");
    assert!(
        matches!(
            err,
            WasmHostError::FileTooLarge {
                actual_bytes,
                max_bytes,
                ..
            } if actual_bytes == oversized_len as u64
                && max_bytes == WasmTrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES
        ),
        "expected FileTooLarge for directory file, got {err:?}"
    );

    // 3. Directory exceeding DEFAULT_MAX_TRUST_STORE_DIR_FILES entries fails fast.
    let dir_too_many = dir.join("dir-too-many");
    std::fs::create_dir_all(&dir_too_many).unwrap();
    for i in 0..=WasmTrustStore::DEFAULT_MAX_TRUST_STORE_DIR_FILES {
        std::fs::write(dir_too_many.join(format!("entry-{i:04}.txt")), b"x").unwrap();
    }
    let err = WasmTrustStore::load_from_path(&dir_too_many)
        .expect_err("directory exceeding max entries must be rejected");
    assert!(
        matches!(err, WasmHostError::InvalidSignatureEnvelope { .. }),
        "expected InvalidSignatureEnvelope for excessive directory entries, got {err:?}"
    );

    // 4. Symlinked key files are rejected on Unix.
    #[cfg(unix)]
    {
        let kp = MlDsa65Keypair::from_seed(&[0x19u8; ML_DSA_65_SEED_LEN]);
        let real_key = dir.join("real.pub");
        std::fs::write(&real_key, kp.public_key().to_bytes()).unwrap();

        let sym_single = dir.join("link.pub");
        std::os::unix::fs::symlink(&real_key, &sym_single).unwrap();
        let err = WasmTrustStore::load_from_path(&sym_single)
            .expect_err("symlinked single trust file must be rejected");
        assert!(
            matches!(err, WasmHostError::Io { .. }),
            "expected Io error for symlinked single trust file, got {err:?}"
        );

        let dir_with_symlink = dir.join("dir-with-symlink");
        std::fs::create_dir_all(&dir_with_symlink).unwrap();
        std::os::unix::fs::symlink(&real_key, dir_with_symlink.join("evil.pub")).unwrap();
        let err = WasmTrustStore::load_from_path(&dir_with_symlink)
            .expect_err("symlinked key inside directory must be rejected");
        assert!(
            matches!(err, WasmHostError::Io { .. }),
            "expected Io error for symlinked key in directory, got {err:?}"
        );
    }

    // 5. Publicly re-exported read_regular_file_bounded_io works and enforces bounds.
    let small = dir.join("small.bin");
    std::fs::write(&small, b"hello-bounded").unwrap();
    let got = read_regular_file_bounded_io(&small, 64).expect("read small regular file");
    assert_eq!(got, b"hello-bounded");
    let err = read_regular_file_bounded_io(&small, 4).expect_err("must reject > max_bytes");
    assert!(matches!(
        err,
        WasmHostError::FileTooLarge {
            actual_bytes: 13,
            max_bytes: 4,
            ..
        }
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
fn current_process_thread_count() -> Option<usize> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Threads:") {
            return rest.trim().parse::<usize>().ok();
        }
    }
    None
}

#[test]
fn shared_epoch_ticker_advances_multiple_loaders_without_spawning_per_loader_threads_and_prunes_dropped_engines()
 {
    // Prime the shared ticker once so thread-count comparison excludes initial lazy startup.
    let primer = WasmPluginLoader::new(WasmResourceLimits {
        epoch_tick_interval: Some(Duration::from_millis(5)),
        ..WasmResourceLimits::default()
    })
    .expect("create primer loader");
    drop(primer);

    #[cfg(target_os = "linux")]
    let threads_before = current_process_thread_count();

    let loader_count = 16usize;
    let loaders: Vec<WasmPluginLoader> = (0..loader_count)
        .map(|i| {
            let interval_ms = if i % 2 == 0 { 5 } else { 8 };
            WasmPluginLoader::new(WasmResourceLimits {
                epoch_tick_interval: Some(Duration::from_millis(interval_ms)),
                ..WasmResourceLimits::default()
            })
            .expect("create loader")
        })
        .collect();

    #[cfg(target_os = "linux")]
    if let (Some(before), Some(after)) = (threads_before, current_process_thread_count()) {
        // Must NOT spawn one OS thread per loader (16 loaders should add 0 ticker threads).
        assert!(
            after <= before + 2,
            "expected shared epoch ticker not to spawn per-loader threads (before={before}, after={after}, loaders={loader_count})"
        );
    }

    // All loaders must advance epochs via the shared ticker.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if loaders.iter().all(|l| l.tick_epoch() >= 2) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for all {loader_count} loaders to advance epochs: {:?}",
            loaders.iter().map(|l| l.tick_epoch()).collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    assert!(
        WasmPluginLoader::shared_epoch_ticker_entry_count() >= loader_count,
        "expected at least {loader_count} live entries in shared ticker"
    );

    // Dropping all loaders must allow the shared ticker to prune their weak engine entries.
    drop(loaders);

    // Wait for background ticker to prune dropped entries.
    let prune_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if WasmPluginLoader::shared_epoch_ticker_entry_count() == 0 {
            break;
        }
        assert!(
            Instant::now() < prune_deadline,
            "timed out waiting for dropped engines to be pruned; remaining entries = {}",
            WasmPluginLoader::shared_epoch_ticker_entry_count()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn kv_bucket_sublinear_ttl_expiry_under_quota_pressure_with_stale_versions() {
    let live_count = 3_500usize;
    let short_ttl_count = 500usize;
    let total_quota = live_count + short_ttl_count;

    let kv = KvStore::with_limits(KvStoreLimits {
        max_entries_per_store: total_quota,
        max_total_bytes_per_store: 16 * 1024 * 1024,
        ..KvStoreLimits::default()
    });

    // Populate thousands of long-lived keys (mix of no-TTL and long-TTL).
    for i in 0..live_count {
        let key = format!("live-{i:05}");
        if i % 2 == 0 {
            kv.set("s", key, b"live-val".to_vec()).unwrap();
        } else {
            kv.set_with_ttl("s", key, b"live-ttl".to_vec(), 60_000)
                .unwrap();
        }
    }

    // Populate 500 short-TTL keys to reach exact quota.
    for i in 0..short_ttl_count {
        let key = format!("short-{i:04}");
        kv.set_with_ttl("s", key, b"ephemeral".to_vec(), 30)
            .unwrap();
    }

    // Overwrite one short-TTL key with a long TTL BEFORE it expires (creates a stale heap entry).
    kv.set_with_ttl("s", "short-0000".into(), b"refreshed".to_vec(), 60_000)
        .unwrap();

    // While nothing has expired, inserting a new key must fail fast with entry quota exceeded.
    let err = kv
        .set("s", "overflow-before-expiry".into(), b"v".to_vec())
        .expect_err("store at full live quota must reject new key");
    assert!(
        err.contains("entry quota exceeded"),
        "expected entry quota exceeded, got: {err}"
    );

    // Wait for the 499 unrefreshed short-TTL keys to expire.
    std::thread::sleep(Duration::from_millis(60));

    // Inserting 499 new keys under quota pressure must trigger expiry of the 499 expired keys
    // and succeed without touching any of the 3,500 live keys or the refreshed key.
    for i in 0..(short_ttl_count - 1) {
        kv.set("s", format!("replacement-{i:04}"), b"fresh".to_vec())
            .expect("insert after TTL expiry must succeed");
    }

    // Now the store is full again (3,500 live + 1 refreshed + 499 replacements = 4,000).
    let err = kv
        .set("s", "overflow-after-refill".into(), b"v".to_vec())
        .expect_err("store at full quota after refill must reject new key");
    assert!(
        err.contains("entry quota exceeded"),
        "expected entry quota exceeded after refill, got: {err}"
    );

    // Refreshed key MUST still be alive (stale short-TTL entry in heap was skipped).
    assert_eq!(kv.get("s", "short-0000"), Some(b"refreshed".to_vec()));
    // Expired keys must be gone.
    assert_eq!(kv.get("s", "short-0001"), None);
    assert_eq!(kv.get("s", "short-0499"), None);
    // Live keys and replacements must be intact.
    assert_eq!(kv.get("s", "live-00000"), Some(b"live-val".to_vec()));
    assert_eq!(kv.get("s", "live-03499"), Some(b"live-ttl".to_vec()));
    assert_eq!(kv.get("s", "replacement-0000"), Some(b"fresh".to_vec()));
    assert_eq!(kv.get("s", "replacement-0498"), Some(b"fresh".to_vec()));
}
