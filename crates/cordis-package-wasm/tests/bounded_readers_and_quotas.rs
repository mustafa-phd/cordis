#![cfg(not(target_arch = "wasm32"))]

use cordis_fs::{Fs, MemoryFs, WriteOptions, WriteSource};
use cordis_package_wasm::{
    DEFAULT_MAX_KV_SNAPSHOT_BYTES, DEFAULT_MAX_KV_STORES, DEFAULT_MAX_SIGNATURE_BYTES,
    DEFAULT_MAX_WASM_MODULE_BYTES, KvSnapshotPolicy, KvStore, KvStoreLimits, WasmHostError,
    WasmPluginLoader, WasmPluginManifest, WasmResourceLimits, WasmSignatureEnvelope,
    WasmTrustPolicy, encode_postcard,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use url::Url;

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-wasm-bounded-{label}-{}-{seq}",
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
    wat::parse_str(wat).expect("valid minimal component WAT")
}

#[test]
fn wasm_resource_limits_defaults_and_clamp_to_inherit_module_and_signature_caps() {
    let defaults = WasmResourceLimits::default();
    assert_eq!(
        defaults.max_wasm_module_bytes,
        DEFAULT_MAX_WASM_MODULE_BYTES
    );
    assert_eq!(defaults.max_signature_bytes, DEFAULT_MAX_SIGNATURE_BYTES);

    let ceiling = WasmResourceLimits {
        max_wasm_module_bytes: 2 * 1024 * 1024,
        max_signature_bytes: 16 * 1024,
        ..WasmResourceLimits::default()
    };
    let requested = WasmResourceLimits {
        max_wasm_module_bytes: 128 * 1024 * 1024,
        max_signature_bytes: 1024 * 1024,
        ..WasmResourceLimits::default()
    };

    let clamped = requested.clamp_to(&ceiling);
    assert_eq!(clamped.max_wasm_module_bytes, 2 * 1024 * 1024);
    assert_eq!(clamped.max_signature_bytes, 16 * 1024);
}

#[tokio::test]
async fn loader_rejects_oversized_wasm_module_across_sync_and_async_compile_paths() {
    let dir = unique_temp_dir("oversized-module");
    let valid_bytes = minimal_component_bytes();
    assert!(valid_bytes.len() > 64);

    let wasm_path = dir.join("plugin.wasm");
    std::fs::write(&wasm_path, &valid_bytes).unwrap();

    let max_bytes = 64;
    let loader = WasmPluginLoader::new(WasmResourceLimits {
        max_wasm_module_bytes: max_bytes,
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_module_root(&dir);

    let manifest = WasmPluginManifest::new("oversized-plugin");

    for res in [
        loader.compile_file(&wasm_path),
        loader.compile_file_async(&wasm_path).await,
        loader.compile_file_with_manifest(&wasm_path, &manifest),
        loader
            .compile_file_with_manifest_async(&wasm_path, &manifest)
            .await,
    ] {
        let err = res.err().expect("oversized .wasm module must be rejected");
        assert!(
            matches!(
                err,
                WasmHostError::FileTooLarge {
                    actual_bytes,
                    max_bytes: limit,
                    ..
                } if actual_bytes == valid_bytes.len() as u64 && limit == max_bytes
            ),
            "expected FileTooLarge, got: {err:?}"
        );
    }

    // With a sufficient limit and module_root confinement, compilation succeeds.
    let ok_loader = WasmPluginLoader::new(WasmResourceLimits {
        max_wasm_module_bytes: valid_bytes.len(),
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_module_root(&dir);

    assert!(ok_loader.compile_file(&wasm_path).is_ok());
    assert!(ok_loader.compile_file_async(&wasm_path).await.is_ok());
    assert!(
        ok_loader
            .compile_file_with_manifest(&wasm_path, &manifest)
            .is_ok()
    );
    assert!(
        ok_loader
            .compile_file_with_manifest_async(&wasm_path, &manifest)
            .await
            .is_ok()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn loader_rejects_oversized_signature_sidecar_and_records_wasm_rejected_ledger_event() {
    let dir = unique_temp_dir("oversized-sig");
    let valid_bytes = minimal_component_bytes();
    let wasm_path = dir.join("signed_plugin.wasm");
    std::fs::write(&wasm_path, &valid_bytes).unwrap();

    let sig_path = WasmSignatureEnvelope::sidecar_path_for(&wasm_path);
    let oversized_sig = vec![0xABu8; 256];
    std::fs::write(&sig_path, &oversized_sig).unwrap();

    let max_sig_bytes = 64;
    let loader = WasmPluginLoader::new(WasmResourceLimits {
        max_signature_bytes: max_sig_bytes,
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::Strict)
    .with_module_root(&dir);

    let manifest = WasmPluginManifest::new("signed-plugin");
    let mut expected_ledger_len = 0usize;

    let mut check_rejected = |res: Result<_, WasmHostError>| {
        let err = res
            .err()
            .expect("oversized .wasm.sig sidecar must be rejected");
        assert!(
            matches!(
                err,
                WasmHostError::FileTooLarge {
                    ref path,
                    actual_bytes,
                    max_bytes,
                } if path.ends_with("signed_plugin.wasm.sig")
                    && actual_bytes == oversized_sig.len() as u64
                    && max_bytes == max_sig_bytes
            ),
            "expected FileTooLarge for .wasm.sig, got: {err:?}"
        );
        expected_ledger_len += 1;
        assert_eq!(loader.ledger_len(), expected_ledger_len);
        let snapshot = loader.ledger_snapshot();
        assert_eq!(
            snapshot.entries().last().map(|e| e.kind.as_str()),
            Some("wasm.rejected")
        );
        assert!(loader.verify_ledger().is_ok());
    };

    check_rejected(loader.compile_file(&wasm_path));
    check_rejected(loader.compile_file_async(&wasm_path).await);

    // Under Strict trust policy, manifest-driven compilation requires a manifest-bound
    // signature and must never fall back to detached `.wasm.sig`.
    let mut check_unsigned_manifest = |res: Result<_, WasmHostError>| {
        let err = res.err().expect("unsigned manifest must be rejected");
        assert!(
            matches!(err, WasmHostError::UnsignedPluginRejected { .. }),
            "expected UnsignedPluginRejected, got: {err:?}"
        );
        expected_ledger_len += 1;
        assert_eq!(loader.ledger_len(), expected_ledger_len);
        assert_eq!(
            loader
                .ledger_snapshot()
                .entries()
                .last()
                .map(|e| e.kind.as_str()),
            Some("wasm.rejected")
        );
        assert!(loader.verify_ledger().is_ok());
    };
    check_unsigned_manifest(loader.compile_file_with_manifest(&wasm_path, &manifest));
    check_unsigned_manifest(
        loader
            .compile_file_with_manifest_async(&wasm_path, &manifest)
            .await,
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn kv_store_enforces_max_stores_without_inserting_bucket() {
    let defaults = KvStoreLimits::default();
    assert_eq!(defaults.max_stores, DEFAULT_MAX_KV_STORES);
    assert_eq!(defaults.max_snapshot_bytes, DEFAULT_MAX_KV_SNAPSHOT_BYTES);

    let kv = KvStore::with_limits(KvStoreLimits {
        max_stores: 2,
        ..KvStoreLimits::default()
    });

    kv.set("s1", "k1".to_owned(), b"v1".to_vec()).unwrap();
    kv.set("s2", "k1".to_owned(), b"v2".to_vec()).unwrap();

    // Updating an existing store does not consume a new store slot.
    kv.set("s1", "k2".to_owned(), b"v1b".to_vec()).unwrap();

    // Creating a 3rd distinct store fails without inserting a bucket.
    let err = kv.set("s3", "k1".to_owned(), b"v3".to_vec()).unwrap_err();
    assert!(
        err.contains("max 2 stores allowed"),
        "unexpected error: {err}"
    );
    assert_eq!(kv.get("s3", "k1"), None);
    assert!(kv.list_keys("s3", None).is_empty());

    // Emptying s2 frees a store slot so s3 can now be created.
    assert!(kv.delete("s2", "k1"));
    kv.set("s3", "k1".to_owned(), b"v3".to_vec()).unwrap();
    assert_eq!(kv.get("s3", "k1"), Some(b"v3".to_vec()));
}

#[tokio::test]
async fn kv_store_load_snapshot_enforces_stream_and_visitor_limits_atomically() {
    let fs = Fs::new();
    let _mount = fs
        .mount("memory:///", Arc::new(MemoryFs::new()))
        .expect("mount memory fs");

    let write_bytes = |name: &str, data: Vec<u8>| {
        let fs = fs.clone();
        let url = Url::parse(&format!("memory:///{name}")).unwrap();
        async move {
            let file = fs.file(url.clone()).unwrap();
            file.write(WriteSource::Bytes(data), WriteOptions::default())
                .await
                .unwrap();
            url
        }
    };

    let kv = KvStore::with_limits(KvStoreLimits {
        max_stores: 2,
        max_entries_per_store: 2,
        max_key_bytes: 8,
        max_value_bytes: 16,
        max_total_bytes_per_store: 24,
        max_snapshot_bytes: 256,
    });
    kv.set("existing", "keep".to_owned(), b"safe".to_vec())
        .unwrap();

    let assert_unchanged = || {
        assert_eq!(kv.get("existing", "keep"), Some(b"safe".to_vec()));
        assert_eq!(kv.list_keys("existing", None), vec!["keep".to_owned()]);
    };

    // 1. Oversized snapshot stream exceeds max_snapshot_bytes.
    let oversized_url = write_bytes("oversized.bin", vec![0u8; 300]).await;
    let err = kv
        .load_snapshot_with_policy(
            &fs,
            &oversized_url,
            None,
            KvSnapshotPolicy::AllowUnsignedLegacy,
        )
        .await
        .unwrap_err();
    assert!(
        err.contains("max_snapshot_bytes"),
        "expected max_snapshot_bytes error, got: {err}"
    );
    assert_unchanged();

    // 2. Snapshot exceeding max_stores (3 > 2).
    let mut too_many_stores: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    for idx in 0..3 {
        let mut inner = BTreeMap::new();
        inner.insert("k".to_owned(), b"v".to_vec());
        too_many_stores.insert(format!("s{idx}"), inner);
    }
    let url = write_bytes(
        "too_many_stores.bin",
        encode_postcard(&too_many_stores).unwrap(),
    )
    .await;
    let err = kv
        .load_snapshot_with_policy(&fs, &url, None, KvSnapshotPolicy::AllowUnsignedLegacy)
        .await
        .unwrap_err();
    assert!(
        err.contains("max_stores"),
        "expected max_stores error, got: {err}"
    );
    assert_unchanged();

    // 3. Snapshot exceeding max_entries_per_store (3 > 2).
    let mut too_many_entries: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    let mut inner = BTreeMap::new();
    inner.insert("k1".to_owned(), b"a".to_vec());
    inner.insert("k2".to_owned(), b"b".to_vec());
    inner.insert("k3".to_owned(), b"c".to_vec());
    too_many_entries.insert("s1".to_owned(), inner);
    let url = write_bytes(
        "too_many_entries.bin",
        encode_postcard(&too_many_entries).unwrap(),
    )
    .await;
    let err = kv
        .load_snapshot_with_policy(&fs, &url, None, KvSnapshotPolicy::AllowUnsignedLegacy)
        .await
        .unwrap_err();
    assert!(
        err.contains("max_entries_per_store"),
        "expected max_entries_per_store error, got: {err}"
    );
    assert_unchanged();

    // 4. Snapshot exceeding max_key_bytes (9 > 8).
    let mut long_key: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    let mut inner = BTreeMap::new();
    inner.insert("123456789".to_owned(), b"v".to_vec());
    long_key.insert("s1".to_owned(), inner);
    let url = write_bytes("long_key.bin", encode_postcard(&long_key).unwrap()).await;
    let err = kv
        .load_snapshot_with_policy(&fs, &url, None, KvSnapshotPolicy::AllowUnsignedLegacy)
        .await
        .unwrap_err();
    assert!(
        err.contains("max_key_bytes"),
        "expected max_key_bytes error, got: {err}"
    );
    assert_unchanged();

    // 5. Snapshot exceeding max_value_bytes (17 > 16).
    let mut long_val: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    let mut inner = BTreeMap::new();
    inner.insert("k".to_owned(), vec![1u8; 17]);
    long_val.insert("s1".to_owned(), inner);
    let url = write_bytes("long_val.bin", encode_postcard(&long_val).unwrap()).await;
    let err = kv
        .load_snapshot_with_policy(&fs, &url, None, KvSnapshotPolicy::AllowUnsignedLegacy)
        .await
        .unwrap_err();
    assert!(
        err.contains("max_value_bytes"),
        "expected max_value_bytes error, got: {err}"
    );
    assert_unchanged();

    // 6. Snapshot exceeding max_total_bytes_per_store (2 entries * (2 + 12) = 28 > 24).
    let mut too_large_total: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    let mut inner = BTreeMap::new();
    inner.insert("k1".to_owned(), vec![2u8; 12]);
    inner.insert("k2".to_owned(), vec![3u8; 12]);
    too_large_total.insert("s1".to_owned(), inner);
    let url = write_bytes(
        "too_large_total.bin",
        encode_postcard(&too_large_total).unwrap(),
    )
    .await;
    let err = kv
        .load_snapshot_with_policy(&fs, &url, None, KvSnapshotPolicy::AllowUnsignedLegacy)
        .await
        .unwrap_err();
    assert!(
        err.contains("max_total_bytes_per_store"),
        "expected max_total_bytes_per_store error, got: {err}"
    );
    assert_unchanged();

    // 7. Crafted malicious varint claiming 1,000,000 stores fails immediately on size_hint.
    // LEB128 varint for 1_000_000 is [0xC0, 0x84, 0x3D].
    let crafted_url = write_bytes("crafted_varint.bin", vec![0xC0, 0x84, 0x3D]).await;
    let err = kv
        .load_snapshot_with_policy(
            &fs,
            &crafted_url,
            None,
            KvSnapshotPolicy::AllowUnsignedLegacy,
        )
        .await
        .unwrap_err();
    assert!(
        err.contains("max_stores"),
        "expected immediate max_stores rejection on malicious varint, got: {err}"
    );
    assert_unchanged();

    // 8. Valid snapshot with trailing unconsumed bytes is rejected.
    let mut valid_snap: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    let mut inner = BTreeMap::new();
    inner.insert("k1".to_owned(), b"ok".to_vec());
    valid_snap.insert("restored".to_owned(), inner);
    let mut with_trailing = encode_postcard(&valid_snap).unwrap();
    with_trailing.push(0xFF);
    let trailing_url = write_bytes("trailing.bin", with_trailing).await;
    assert!(
        kv.load_snapshot_with_policy(
            &fs,
            &trailing_url,
            None,
            KvSnapshotPolicy::AllowUnsignedLegacy,
        )
        .await
        .is_err()
    );
    assert_unchanged();

    // 9. Valid snapshot within all limits loads cleanly and replaces existing buckets.
    let valid_url = write_bytes("valid.bin", encode_postcard(&valid_snap).unwrap()).await;
    kv.load_snapshot_with_policy(&fs, &valid_url, None, KvSnapshotPolicy::AllowUnsignedLegacy)
        .await
        .unwrap();
    assert_eq!(kv.get("existing", "keep"), None);
    assert_eq!(kv.get("restored", "k1"), Some(b"ok".to_vec()));
}
