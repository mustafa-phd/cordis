use cordis_wasm_host::abi::*;
use cordis_wasm_host::bridges::*;
use cordis_wasm_host::host::WasmRpcCallerContext;
use cordis_wasm_host::limits::WasmResourceLimits;
use std::collections::HashSet;
use std::sync::Arc;
use url::Url;

#[tokio::test]
async fn kv_rpc_service_enforces_allowlist_quotas_isolation_and_snapshot_persistence() {
    let kv = KvStore::with_limits(KvStoreLimits {
        max_entries_per_store: 2,
        max_key_bytes: 16,
        max_value_bytes: 32,
        max_total_bytes_per_store: 40,
        ..KvStoreLimits::default()
    });
    let svc = kv_rpc_service(kv.clone());

    let mut stores = HashSet::new();
    stores.insert("default".to_owned());
    let caller = WasmRpcCallerContext::for_plugin(
        1,
        Arc::new(HashSet::new()),
        &WasmResourceLimits::default(),
    )
    .with_plugin_name("kv-plugin")
    .with_allowed_kv_stores(Arc::new(stores));

    // Denied store rejected with structured message
    let err = svc
        .call_with_context(
            &caller,
            "get",
            encode_postcard(&KvGetRequest {
                store: "forbidden".to_owned(),
                key: "k1".to_owned(),
            })
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert!(
        err.contains("kv-plugin") && err.contains("allowed_kv_stores"),
        "{err}"
    );

    // Set / Get / Exists / ListKeys / Delete on allowed store
    svc.call_with_context(
        &caller,
        "set",
        encode_postcard(&KvSetRequest {
            store: "default".to_owned(),
            key: "k1".to_owned(),
            value: b"hello".to_vec(),
        })
        .unwrap(),
    )
    .await
    .unwrap();

    let got = decode_postcard::<KvGetResponse>(
        &svc.call_with_context(
            &caller,
            "get",
            encode_postcard(&KvGetRequest {
                store: "default".to_owned(),
                key: "k1".to_owned(),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(got.value, Some(b"hello".to_vec()));

    let exists = decode_postcard::<KvExistsResponse>(
        &svc.call_with_context(
            &caller,
            "exists",
            encode_postcard(&KvExistsRequest {
                store: "default".to_owned(),
                key: "k1".to_owned(),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(exists.exists);

    // Second entry succeeds; third hits entry quota (max 2)
    kv.set("default", "k2".to_owned(), b"world".to_vec())
        .unwrap();
    let quota_err = kv
        .set("default", "k3".to_owned(), b"!".to_vec())
        .unwrap_err();
    assert!(quota_err.contains("entry quota exceeded"), "{quota_err}");

    // Snapshot round-trip via cordis-fs MemoryFs (binary postcard)
    let fs = cordis_fs::Fs::new();
    let _mount = fs
        .mount("memory:///", Arc::new(cordis_fs::MemoryFs::new()))
        .unwrap();
    let snap_url = Url::parse("memory:///kv-snapshot.bin").unwrap();
    kv.save_snapshot(&fs, &snap_url).await.unwrap();

    let restored = KvStore::with_limits(kv.limits().clone());
    restored.load_snapshot(&fs, &snap_url).await.unwrap();
    assert_eq!(restored.get("default", "k1"), Some(b"hello".to_vec()));
    assert_eq!(restored.get("default", "k2"), Some(b"world".to_vec()));

    let keys = decode_postcard::<KvListKeysResponse>(
        &svc.call_with_context(
            &caller,
            "list_keys",
            encode_postcard(&KvListKeysRequest {
                store: "default".to_owned(),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(keys.keys, vec!["k1".to_owned(), "k2".to_owned()]);

    let del = decode_postcard::<KvDeleteResponse>(
        &svc.call_with_context(
            &caller,
            "delete",
            encode_postcard(&KvDeleteRequest {
                store: "default".to_owned(),
                key: "k1".to_owned(),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(del.deleted);
}

#[test]
fn kv_store_supports_concurrent_multi_store_isolation() {
    let kv = KvStore::new();
    let mut handles = Vec::new();
    for store_idx in 0..4usize {
        let kv = kv.clone();
        handles.push(std::thread::spawn(move || {
            let store = format!("store-{store_idx}");
            for i in 0..200usize {
                let key = format!("k-{i:04}");
                let val = format!("v-{store_idx}-{i}").into_bytes();
                kv.set(&store, key.clone(), val.clone()).unwrap();
                assert_eq!(kv.get(&store, &key), Some(val));
                assert!(kv.exists(&store, &key));
            }
            let keys = kv.list_keys(&store, Some("k-01"));
            assert_eq!(keys.len(), 100);
            assert!(keys.windows(2).all(|w| w[0] <= w[1]));
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    for store_idx in 0..4usize {
        let store = format!("store-{store_idx}");
        assert_eq!(kv.list_keys(&store, None).len(), 200);
    }
}

#[test]
fn kv_store_empty_bucket_cleanup_under_contention_has_no_deadlock_or_orphans() {
    let kv = KvStore::new();
    let barrier = Arc::new(std::sync::Barrier::new(4));
    let mut handles = Vec::new();
    for tid in 0..4usize {
        let kv = kv.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let key = format!("k-{tid}");
            for iter in 0..500usize {
                let val = iter.to_le_bytes().to_vec();
                kv.set("shared", key.clone(), val).unwrap();
                let _ = kv.delete("shared", &key);
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    // After all threads have deleted their own keys, the bucket must be cleaned up cleanly.
    assert!(kv.list_keys("shared", None).is_empty());
    assert!(
        !kv.contains_store_bucket("shared"),
        "empty bucket must be removed from outer map"
    );

    // Subsequent writes to the cleaned-up store must succeed and be visible.
    kv.set("shared", "after".to_owned(), b"ok".to_vec())
        .unwrap();
    assert_eq!(kv.get("shared", "after"), Some(b"ok".to_vec()));
}

#[tokio::test]
async fn kv_store_sorted_keys_index_handles_prefixes_overwrites_deletes_and_snapshots() {
    let kv = KvStore::new();
    for key in ["z:1", "app:2", "app:1", "app", "b:1", "app:10"] {
        kv.set("idx", key.to_owned(), key.as_bytes().to_vec())
            .unwrap();
    }

    let all = vec![
        "app".to_owned(),
        "app:1".to_owned(),
        "app:10".to_owned(),
        "app:2".to_owned(),
        "b:1".to_owned(),
        "z:1".to_owned(),
    ];
    assert_eq!(kv.list_keys("idx", None), all);
    assert_eq!(kv.list_keys("idx", Some("")), all);
    assert_eq!(
        kv.list_keys("idx", Some("app:")),
        vec!["app:1".to_owned(), "app:10".to_owned(), "app:2".to_owned()]
    );
    assert!(kv.list_keys("idx", Some("missing:")).is_empty());

    // Overwrite updates value in place without duplicating sorted_keys.
    kv.set("idx", "app:1".to_owned(), b"updated".to_vec())
        .unwrap();
    assert_eq!(kv.get("idx", "app:1"), Some(b"updated".to_vec()));
    assert_eq!(kv.list_keys("idx", None), all);

    // Delete removes key from both entries and sorted_keys.
    assert!(kv.delete("idx", "app:10"));
    assert!(!kv.delete("idx", "app:10"));
    assert_eq!(
        kv.list_keys("idx", Some("app:")),
        vec!["app:1".to_owned(), "app:2".to_owned()]
    );

    // Snapshot round-trip populates sorted_keys accurately.
    let fs = cordis_fs::Fs::new();
    let _mount = fs
        .mount("memory:///", Arc::new(cordis_fs::MemoryFs::new()))
        .unwrap();
    let snap_url = Url::parse("memory:///kv-sorted-index.bin").unwrap();
    kv.save_snapshot(&fs, &snap_url).await.unwrap();

    let restored = KvStore::new();
    restored.load_snapshot(&fs, &snap_url).await.unwrap();
    assert_eq!(
        restored.list_keys("idx", Some("app:")),
        vec!["app:1".to_owned(), "app:2".to_owned()]
    );
    assert_eq!(
        restored.list_keys("idx", None),
        vec![
            "app".to_owned(),
            "app:1".to_owned(),
            "app:2".to_owned(),
            "b:1".to_owned(),
            "z:1".to_owned(),
        ]
    );
}

#[test]
fn kv_snapshot_decode_handles_duplicate_keys_without_double_counting_bytes() {
    // Encode a postcard map with 1 store containing 2 entries with the same key ("dup").
    let raw_entries: Vec<(&str, Vec<u8>)> =
        vec![("dup", b"123456".to_vec()), ("dup", b"ab".to_vec())];
    // Outer map len = 1, store name "s", inner map len = raw_entries.len()
    let mut bytes = vec![1, 1, b's', raw_entries.len() as u8];
    for (k, v) in raw_entries {
        bytes.push(k.len() as u8);
        bytes.extend_from_slice(k.as_bytes());
        bytes.push(v.len() as u8);
        bytes.extend_from_slice(&v);
    }

    let limits = KvStoreLimits {
        max_total_bytes_per_store: 10,
        ..KvStoreLimits::default()
    };
    let loaded = decode_bounded_snapshot(&bytes, &limits).expect("duplicate key decode");
    let bucket = loaded.get("s").expect("store s").read().unwrap();
    assert_eq!(bucket.entries.len(), 1);
    assert_eq!(bucket.sorted_keys.len(), 1);
    assert_eq!(bucket.entries.get("dup"), Some(&b"ab".to_vec()));
    // "dup" (3) + "ab" (2) = 5 bytes
    assert_eq!(bucket.total_bytes, 5);
}

#[tokio::test]
async fn kv_rpc_service_list_keys_prefix_enforces_allowlist_and_filters_keys() {
    let kv = KvStore::new();
    for key in [
        "session:2",
        "session:1",
        "session:10",
        "user:1",
        "cache:item",
    ] {
        kv.set("default", key.to_owned(), b"v".to_vec()).unwrap();
    }
    kv.set("secret", "session:hidden".to_owned(), b"v".to_vec())
        .unwrap();

    let svc = kv_rpc_service(kv);

    let mut stores = HashSet::new();
    stores.insert("default".to_owned());
    let caller = WasmRpcCallerContext::for_plugin(
        2,
        Arc::new(HashSet::new()),
        &WasmResourceLimits::default(),
    )
    .with_plugin_name("prefix-plugin")
    .with_allowed_kv_stores(Arc::new(stores));

    // Unauthorized store is denied on list_keys_prefix.
    let denied = svc
        .call_with_context(
            &caller,
            "list_keys_prefix",
            encode_postcard(&KvListKeysPrefixRequest {
                store: "secret".to_owned(),
                prefix: "session:".to_owned(),
            })
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert!(
        denied.contains("prefix-plugin") && denied.contains("allowed_kv_stores"),
        "{denied}"
    );

    // Matching prefix returns only matching keys in deterministic sorted order.
    let filtered = decode_postcard::<KvListKeysResponse>(
        &svc.call_with_context(
            &caller,
            "list_keys_prefix",
            encode_postcard(&KvListKeysPrefixRequest {
                store: "default".to_owned(),
                prefix: "session:".to_owned(),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        filtered.keys,
        vec![
            "session:1".to_owned(),
            "session:10".to_owned(),
            "session:2".to_owned(),
        ]
    );

    // Non-matching prefix returns empty list.
    let empty = decode_postcard::<KvListKeysResponse>(
        &svc.call_with_context(
            &caller,
            "list_keys_prefix",
            encode_postcard(&KvListKeysPrefixRequest {
                store: "default".to_owned(),
                prefix: "missing:".to_owned(),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(empty.keys.is_empty());

    // Empty prefix returns all sorted keys in the store.
    let all_via_prefix = decode_postcard::<KvListKeysResponse>(
        &svc.call_with_context(
            &caller,
            "list_keys_prefix",
            encode_postcard(&KvListKeysPrefixRequest {
                store: "default".to_owned(),
                prefix: String::new(),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let expected_all = vec![
        "cache:item".to_owned(),
        "session:1".to_owned(),
        "session:10".to_owned(),
        "session:2".to_owned(),
        "user:1".to_owned(),
    ];
    assert_eq!(all_via_prefix.keys, expected_all);

    // Existing list_keys route retains full-store compatibility.
    let all_legacy = decode_postcard::<KvListKeysResponse>(
        &svc.call_with_context(
            &caller,
            "list_keys",
            encode_postcard(&KvListKeysRequest {
                store: "default".to_owned(),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(all_legacy.keys, expected_all);
}
