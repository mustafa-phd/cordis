use cordis_core::integrity::MlDsa65Keypair;
use cordis_package_wasm::abi::*;
use cordis_package_wasm::bridges::*;
use cordis_package_wasm::host::WasmRpcCallerContext;
use cordis_package_wasm::limits::WasmResourceLimits;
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

    // Snapshot round-trip via cordis-fs MemoryFs (signed binary postcard envelope)
    let keypair = MlDsa65Keypair::from_seed(&[0x11; 32]);
    let fs = cordis_fs::Fs::new();
    let _mount = fs
        .mount("memory:///", Arc::new(cordis_fs::MemoryFs::new()))
        .unwrap();
    let snap_url = Url::parse("memory:///kv-snapshot.bin").unwrap();
    kv.save_snapshot(&fs, &snap_url, keypair.secret_key())
        .await
        .unwrap();

    let restored = KvStore::with_limits(kv.limits().clone());
    restored
        .load_snapshot(&fs, &snap_url, keypair.public_key())
        .await
        .unwrap();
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
    let keypair = MlDsa65Keypair::from_seed(&[0x22; 32]);
    let fs = cordis_fs::Fs::new();
    let _mount = fs
        .mount("memory:///", Arc::new(cordis_fs::MemoryFs::new()))
        .unwrap();
    let snap_url = Url::parse("memory:///kv-sorted-index.bin").unwrap();
    kv.save_snapshot(&fs, &snap_url, keypair.secret_key())
        .await
        .unwrap();

    let restored = KvStore::new();
    restored
        .load_snapshot(&fs, &snap_url, keypair.public_key())
        .await
        .unwrap();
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
    assert_eq!(
        bucket.entries.get("dup").map(|e| &e.value),
        Some(&b"ab".to_vec())
    );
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

#[tokio::test]
async fn kv_store_ttl_expiration_and_lazy_quota_reclamation() {
    let kv = KvStore::with_limits(KvStoreLimits {
        max_entries_per_store: 2,
        max_total_bytes_per_store: 32,
        ..KvStoreLimits::default()
    });

    kv.set_with_ttl("cache", "short-1".to_owned(), b"aaaa".to_vec(), 20)
        .unwrap();
    kv.set_with_ttl("cache", "short-2".to_owned(), b"bbbb".to_vec(), 20)
        .unwrap();
    assert_eq!(kv.get("cache", "short-1"), Some(b"aaaa".to_vec()));
    assert!(kv.exists("cache", "short-1"));
    assert_eq!(
        kv.list_keys("cache", None),
        vec!["short-1".to_owned(), "short-2".to_owned()]
    );

    // Before expiry, 3rd key hits entry quota.
    assert!(
        kv.set("cache", "new-key".to_owned(), b"ok".to_vec())
            .is_err()
    );

    tokio::time::sleep(std::time::Duration::from_millis(40)).await;

    // Expired keys are treated as absent in O(1) on reads and listing.
    assert_eq!(kv.get("cache", "short-1"), None);
    assert_eq!(kv.get_with_version("cache", "short-1"), None);
    assert!(!kv.exists("cache", "short-1"));
    assert!(kv.list_keys("cache", None).is_empty());

    // Lazy quota reclamation evicts expired keys so new writes succeed.
    kv.set("cache", "fresh-1".to_owned(), b"12345678".to_vec())
        .unwrap();
    kv.set("cache", "fresh-2".to_owned(), b"87654321".to_vec())
        .unwrap();
    assert_eq!(kv.get("cache", "fresh-1"), Some(b"12345678".to_vec()));
    assert_eq!(
        kv.list_keys("cache", None),
        vec!["fresh-1".to_owned(), "fresh-2".to_owned()]
    );
}

#[test]
fn kv_store_concurrent_atomic_increment_has_zero_lost_updates() {
    let kv = KvStore::new();
    let threads = 8usize;
    let per_thread = 500i64;
    let barrier = Arc::new(std::sync::Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);

    for _ in 0..threads {
        let kv = kv.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for _ in 0..per_thread {
                kv.increment("counters", "hits".to_owned(), 1, None)
                    .unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let expected = (threads as i64) * per_thread;
    assert_eq!(
        kv.get("counters", "hits"),
        Some(expected.to_string().into_bytes())
    );
    // Negative delta works atomically too.
    assert_eq!(
        kv.increment("counters", "hits".to_owned(), -10, None)
            .unwrap(),
        expected - 10
    );
    // Non-integer value returns an error without mutating the entry.
    kv.set("counters", "bad".to_owned(), b"not-a-number".to_vec())
        .unwrap();
    assert!(kv.increment("counters", "bad".to_owned(), 1, None).is_err());
}

#[test]
fn kv_store_compare_and_swap_enforces_versions_and_handles_contention() {
    let kv = KvStore::new();

    // CAS with Some(1) on absent key fails with current version 0.
    let miss = kv
        .compare_and_swap("cas", "doc".to_owned(), Some(1), b"v1".to_vec(), None)
        .unwrap();
    assert!(!miss.swapped);
    assert_eq!(miss.version, 0);

    // CAS with None creates key atomically.
    let created = kv
        .compare_and_swap("cas", "doc".to_owned(), None, b"0".to_vec(), None)
        .unwrap();
    assert!(created.swapped);
    assert!(created.version >= 1);

    // Second CAS with None fails and reports the current version.
    let dup = kv
        .compare_and_swap("cas", "doc".to_owned(), None, b"dup".to_vec(), None)
        .unwrap();
    assert!(!dup.swapped);
    assert_eq!(dup.version, created.version);

    // Multi-threaded CAS retry loop increments a counter with zero lost updates.
    let threads = 6usize;
    let iters = 100usize;
    let barrier = Arc::new(std::sync::Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let kv = kv.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for _ in 0..iters {
                loop {
                    let cur = kv.get_with_version("cas", "doc").unwrap();
                    let n: usize = std::str::from_utf8(&cur.value).unwrap().parse().unwrap();
                    let res = kv
                        .compare_and_swap(
                            "cas",
                            "doc".to_owned(),
                            Some(cur.version),
                            (n + 1).to_string().into_bytes(),
                            None,
                        )
                        .unwrap();
                    if res.swapped {
                        break;
                    }
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let final_val = kv.get_with_version("cas", "doc").unwrap();
    assert_eq!(final_val.value, (threads * iters).to_string().into_bytes());
}

#[tokio::test]
async fn kv_store_snapshot_round_trip_skips_expired_and_preserves_ttl() {
    let keypair = MlDsa65Keypair::from_seed(&[0x33; 32]);
    let fs = cordis_fs::Fs::new();
    let _mount = fs
        .mount("memory:///", Arc::new(cordis_fs::MemoryFs::new()))
        .unwrap();
    let snap_url = Url::parse("memory:///kv-ttl-snap.bin").unwrap();

    let kv = KvStore::new();
    kv.set("snap", "perm".to_owned(), b"forever".to_vec())
        .unwrap();
    kv.set_with_ttl("snap", "expired".to_owned(), b"gone".to_vec(), 15)
        .unwrap();

    // Wait for "expired" to elapse before inserting "ephemeral" and saving snapshot.
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let ephemeral_ttl_ms = 500;
    let ephemeral_inserted_at = std::time::Instant::now();
    kv.set_with_ttl(
        "snap",
        "ephemeral".to_owned(),
        b"temp".to_vec(),
        ephemeral_ttl_ms,
    )
    .unwrap();

    kv.save_snapshot(&fs, &snap_url, keypair.secret_key())
        .await
        .unwrap();

    let restored = KvStore::new();
    restored
        .load_snapshot(&fs, &snap_url, keypair.public_key())
        .await
        .unwrap();
    assert_eq!(restored.get("snap", "perm"), Some(b"forever".to_vec()));
    assert_eq!(restored.get("snap", "expired"), None);
    assert_eq!(restored.get("snap", "ephemeral"), Some(b"temp".to_vec()));

    // Preserved TTL on "ephemeral" expires after remaining duration.
    let expire_deadline =
        ephemeral_inserted_at + std::time::Duration::from_millis(ephemeral_ttl_ms + 1_000);
    loop {
        if restored.get("snap", "ephemeral").is_none() {
            break;
        }
        assert!(
            std::time::Instant::now() < expire_deadline,
            "preserved TTL on ephemeral did not expire within bounded deadline"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(restored.get("snap", "ephemeral"), None);
    assert_eq!(restored.get("snap", "perm"), Some(b"forever".to_vec()));

    // Loading the same snapshot after "ephemeral" has elapsed skips it during load.
    let restored_late = KvStore::new();
    restored_late
        .load_snapshot(&fs, &snap_url, keypair.public_key())
        .await
        .unwrap();
    assert_eq!(
        restored_late.list_keys("snap", None),
        vec!["perm".to_owned()]
    );
}

#[tokio::test]
async fn kv_rpc_service_enforces_allowlist_for_ttl_increment_and_cas_routes() {
    let kv = KvStore::new();
    let svc = kv_rpc_service(kv);

    let mut stores = HashSet::new();
    stores.insert("default".to_owned());
    let caller = WasmRpcCallerContext::for_plugin(
        3,
        Arc::new(HashSet::new()),
        &WasmResourceLimits::default(),
    )
    .with_plugin_name("ttl-plugin")
    .with_allowed_kv_stores(Arc::new(stores));

    // Denied store rejected on all 4 new routes.
    for (method, payload) in [
        (
            "set_with_ttl",
            encode_postcard(&KvSetWithTtlRequest {
                store: "forbidden".to_owned(),
                key: "k".to_owned(),
                value: b"v".to_vec(),
                ttl_ms: 1000,
            })
            .unwrap(),
        ),
        (
            "increment",
            encode_postcard(&KvIncrementRequest {
                store: "forbidden".to_owned(),
                key: "k".to_owned(),
                delta: 1,
                ttl_ms: None,
            })
            .unwrap(),
        ),
        (
            "get_with_version",
            encode_postcard(&KvGetWithVersionRequest {
                store: "forbidden".to_owned(),
                key: "k".to_owned(),
            })
            .unwrap(),
        ),
        (
            "compare_and_swap",
            encode_postcard(&KvCompareAndSwapRequest {
                store: "forbidden".to_owned(),
                key: "k".to_owned(),
                expected_version: None,
                value: b"v".to_vec(),
                ttl_ms: None,
            })
            .unwrap(),
        ),
    ] {
        let err = svc
            .call_with_context(&caller, method, payload)
            .await
            .unwrap_err();
        assert!(
            err.contains("ttl-plugin") && err.contains("allowed_kv_stores"),
            "method {method}: {err}"
        );
    }

    // Allowed store succeeds across all 4 new routes.
    svc.call_with_context(
        &caller,
        "set_with_ttl",
        encode_postcard(&KvSetWithTtlRequest {
            store: "default".to_owned(),
            key: "sess".to_owned(),
            value: b"tok".to_vec(),
            ttl_ms: 5_000,
        })
        .unwrap(),
    )
    .await
    .unwrap();

    let inc: KvIncrementResponse = decode_postcard(
        &svc.call_with_context(
            &caller,
            "increment",
            encode_postcard(&KvIncrementRequest {
                store: "default".to_owned(),
                key: "rl".to_owned(),
                delta: 3,
                ttl_ms: Some(5_000),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(inc.value, 3);

    let ver: KvGetWithVersionResponse = decode_postcard(
        &svc.call_with_context(
            &caller,
            "get_with_version",
            encode_postcard(&KvGetWithVersionRequest {
                store: "default".to_owned(),
                key: "sess".to_owned(),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let entry = ver.entry.expect("sess entry");
    assert_eq!(entry.value, b"tok");

    let cas: KvCompareAndSwapResponse = decode_postcard(
        &svc.call_with_context(
            &caller,
            "compare_and_swap",
            encode_postcard(&KvCompareAndSwapRequest {
                store: "default".to_owned(),
                key: "sess".to_owned(),
                expected_version: Some(entry.version),
                value: b"tok-2".to_vec(),
                ttl_ms: Some(5_000),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(cas.swapped);
    assert!(cas.version > entry.version);
}

#[test]
fn kv_store_failed_cas_on_nonexistent_stores_does_not_leak_buckets_or_exhaust_max_stores() {
    let kv = KvStore::with_limits(KvStoreLimits {
        max_stores: 2,
        ..KvStoreLimits::default()
    });

    for idx in 0..10usize {
        let store = format!("missing-{idx}");
        let res = kv
            .compare_and_swap(&store, "k".to_owned(), Some(1), b"v".to_vec(), None)
            .unwrap();
        assert!(!res.swapped);
        assert_eq!(res.version, 0);
        assert!(
            !kv.contains_store_bucket(&store),
            "failed CAS on absent store {store} must not allocate a bucket"
        );
    }

    // Store quota must still be completely available.
    kv.set("live-1", "k".to_owned(), b"1".to_vec()).unwrap();
    kv.set("live-2", "k".to_owned(), b"2".to_vec()).unwrap();
    assert!(kv.contains_store_bucket("live-1"));
    assert!(kv.contains_store_bucket("live-2"));

    // Failed CAS on another absent store still returns swapped=false even when max_stores is full.
    let res = kv
        .compare_and_swap("missing-full", "k".to_owned(), Some(9), b"v".to_vec(), None)
        .unwrap();
    assert!(!res.swapped);
    assert_eq!(res.version, 0);
    assert!(!kv.contains_store_bucket("missing-full"));
}

#[test]
fn kv_store_quota_rejected_writes_on_new_stores_prune_empty_buckets() {
    let kv = KvStore::with_limits(KvStoreLimits {
        max_stores: 1,
        max_entries_per_store: 1,
        max_key_bytes: 16,
        max_value_bytes: 16,
        max_total_bytes_per_store: 4,
        ..KvStoreLimits::default()
    });

    // set / set_with_ttl rejected by max_total_bytes_per_store ("key" + "1234" = 7 > 4)
    let err = kv
        .set("s-set", "key".to_owned(), b"1234".to_vec())
        .unwrap_err();
    assert!(err.contains("byte quota exceeded"), "{err}");
    assert!(!kv.contains_store_bucket("s-set"));

    let err = kv
        .set_with_ttl("s-ttl", "key".to_owned(), b"1234".to_vec(), 1_000)
        .unwrap_err();
    assert!(err.contains("byte quota exceeded"), "{err}");
    assert!(!kv.contains_store_bucket("s-ttl"));

    // increment rejected by max_total_bytes_per_store ("cnt" + "10" = 5 > 4)
    let err = kv
        .increment("s-inc", "cnt".to_owned(), 10, None)
        .unwrap_err();
    assert!(err.contains("byte quota exceeded"), "{err}");
    assert!(!kv.contains_store_bucket("s-inc"));

    // compare_and_swap rejected by max_total_bytes_per_store ("key" + "1234" = 7 > 4)
    let err = kv
        .compare_and_swap("s-cas", "key".to_owned(), None, b"1234".to_vec(), None)
        .unwrap_err();
    assert!(err.contains("byte quota exceeded"), "{err}");
    assert!(!kv.contains_store_bucket("s-cas"));

    // max_stores (1) is preserved and a valid write succeeds.
    kv.set("ok-store", "k".to_owned(), b"v".to_vec()).unwrap();
    assert!(kv.contains_store_bucket("ok-store"));
    assert_eq!(kv.get("ok-store", "k"), Some(b"v".to_vec()));
}

#[test]
fn kv_store_zero_ttl_writes_validate_inputs_delete_keys_and_avoid_empty_buckets() {
    let kv = KvStore::with_limits(KvStoreLimits {
        max_stores: 2,
        max_key_bytes: 8,
        max_value_bytes: 4,
        ..KvStoreLimits::default()
    });

    // Validation still fails on zero-TTL writes.
    assert!(
        kv.set_with_ttl("", "k".to_owned(), b"v".to_vec(), 0)
            .is_err()
    );
    assert!(
        kv.set_with_ttl("s", String::new(), b"v".to_vec(), 0)
            .is_err()
    );
    assert!(
        kv.set_with_ttl("s", "too-long-key".to_owned(), b"v".to_vec(), 0)
            .is_err()
    );
    assert!(
        kv.set_with_ttl("s", "k".to_owned(), b"12345".to_vec(), 0)
            .is_err()
    );
    assert!(kv.increment("s", "k".to_owned(), 12_345, Some(0)).is_err());
    assert!(
        kv.compare_and_swap("s", "k".to_owned(), None, b"12345".to_vec(), Some(0))
            .is_err()
    );
    assert!(!kv.contains_store_bucket("s"));

    // Zero-TTL writes on absent stores do not allocate buckets.
    kv.set_with_ttl("absent-1", "k".to_owned(), b"v".to_vec(), 0)
        .unwrap();
    assert!(!kv.contains_store_bucket("absent-1"));

    assert_eq!(
        kv.increment("absent-2", "c".to_owned(), 7, Some(0))
            .unwrap(),
        7
    );
    assert!(!kv.contains_store_bucket("absent-2"));

    let cas_absent = kv
        .compare_and_swap("absent-3", "k".to_owned(), None, b"v".to_vec(), Some(0))
        .unwrap();
    assert!(cas_absent.swapped);
    assert_eq!(cas_absent.version, 1);
    assert!(!kv.contains_store_bucket("absent-3"));

    // Populated store: set_with_ttl(..., 0) deletes existing key and prunes when empty.
    kv.set("pop", "k1".to_owned(), b"v1".to_vec()).unwrap();
    kv.set("pop", "k2".to_owned(), b"v2".to_vec()).unwrap();
    kv.set_with_ttl("pop", "k1".to_owned(), b"new".to_vec(), 0)
        .unwrap();
    assert_eq!(kv.get("pop", "k1"), None);
    assert_eq!(kv.get("pop", "k2"), Some(b"v2".to_vec()));
    assert!(kv.contains_store_bucket("pop"));
    kv.set_with_ttl("pop", "k2".to_owned(), b"new".to_vec(), 0)
        .unwrap();
    assert!(!kv.contains_store_bucket("pop"));

    // Populated store: increment(..., Some(0)) validates integer parsing and overflow before deleting.
    kv.set("inc-pop", "bad".to_owned(), b"abc".to_vec())
        .unwrap();
    assert!(
        kv.increment("inc-pop", "bad".to_owned(), 1, Some(0))
            .is_err()
    );
    assert_eq!(kv.get("inc-pop", "bad"), Some(b"abc".to_vec()));

    let kv_ovf = KvStore::new();
    kv_ovf
        .set("ovf", "max".to_owned(), i64::MAX.to_string().into_bytes())
        .unwrap();
    assert!(
        kv_ovf
            .increment("ovf", "max".to_owned(), 1, Some(0))
            .is_err()
    );
    assert_eq!(
        kv_ovf.get("ovf", "max"),
        Some(i64::MAX.to_string().into_bytes())
    );

    kv.delete("inc-pop", "bad");
    kv.set("inc-pop", "n".to_owned(), b"5".to_vec()).unwrap();
    assert_eq!(
        kv.increment("inc-pop", "n".to_owned(), 3, Some(0)).unwrap(),
        8
    );
    assert_eq!(kv.get("inc-pop", "n"), None);
    assert!(!kv.contains_store_bucket("inc-pop"));

    // Populated store: CAS with Some(0) deletes key and prunes bucket when version matches.
    let created = kv
        .compare_and_swap("cas-pop", "k".to_owned(), None, b"v1".to_vec(), None)
        .unwrap();
    assert!(created.swapped);
    let mismatch = kv
        .compare_and_swap(
            "cas-pop",
            "k".to_owned(),
            Some(created.version + 1),
            b"v2".to_vec(),
            Some(0),
        )
        .unwrap();
    assert!(!mismatch.swapped);
    assert_eq!(mismatch.version, created.version);
    assert_eq!(kv.get("cas-pop", "k"), Some(b"v1".to_vec()));

    let deleted_cas = kv
        .compare_and_swap(
            "cas-pop",
            "k".to_owned(),
            Some(created.version),
            b"v2".to_vec(),
            Some(0),
        )
        .unwrap();
    assert!(deleted_cas.swapped);
    assert!(deleted_cas.version > created.version);
    assert_eq!(kv.get("cas-pop", "k"), None);
    assert!(!kv.contains_store_bucket("cas-pop"));
}
