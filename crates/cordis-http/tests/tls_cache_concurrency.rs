#![forbid(unsafe_code)]
#![cfg(all(not(target_arch = "wasm32"), feature = "tls"))]

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use cordis_http::{DEFAULT_VALIDATED_TLS_CACHE_CAPACITY, HttpTlsConfig, cached_http_rustls_client_config, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len};

static CACHE_TEST_LOCK: Mutex<()> = Mutex::new(());

fn distinct_tls_config(session_cap: usize) -> HttpTlsConfig {
  HttpTlsConfig::new().with_session_cache_capacity(session_cap)
}

#[test]
fn concurrent_cached_tls_config_contention_converges_on_single_arc() {
  let _guard = CACHE_TEST_LOCK.lock().unwrap();

  // 1. Cold-cache stampede: 16 threads race behind a barrier on the same cold HttpTlsConfig.
  // Every thread must succeed and converge on the exact same cached Arc allocation.
  const THREADS: usize = 16;
  let cold_cfg = distinct_tls_config(100_001);
  let barrier = Arc::new(Barrier::new(THREADS));
  let builds_before = validated_tls_cache_builds();

  let cold_results: Vec<_> = thread::scope(|s| {
    let handles: Vec<_> = (0..THREADS)
      .map(|_| {
        let cfg = cold_cfg.clone();
        let b = Arc::clone(&barrier);
        s.spawn(move || {
          b.wait();
          cached_http_rustls_client_config(&cfg).expect("cold concurrent TLS config build must succeed")
        })
      })
      .collect();
    handles.into_iter().map(|h| h.join().expect("worker thread must not panic")).collect()
  });

  let canonical = &cold_results[0];
  for arc in &cold_results[1..] {
    assert!(Arc::ptr_eq(canonical, arc), "all contending threads must converge on the same cached RustlsClientConfig Arc");
  }
  assert_eq!(canonical.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
  assert!(validated_tls_cache_builds() > builds_before);

  // 2. Warm-cache concurrent contention: zero additional builds, >= THREADS cache hits, same Arc.
  let builds_warm_before = validated_tls_cache_builds();
  let hits_warm_before = validated_tls_cache_hits();
  let warm_barrier = Arc::new(Barrier::new(THREADS));

  let warm_results: Vec<_> = thread::scope(|s| {
    let handles: Vec<_> = (0..THREADS)
      .map(|_| {
        let cfg = cold_cfg.clone();
        let b = Arc::clone(&warm_barrier);
        s.spawn(move || {
          b.wait();
          cached_http_rustls_client_config(&cfg).expect("warm concurrent TLS config lookup must succeed")
        })
      })
      .collect();
    handles.into_iter().map(|h| h.join().expect("worker thread must not panic")).collect()
  });

  assert_eq!(validated_tls_cache_builds(), builds_warm_before, "warm lookups must never trigger additional builds");
  assert!(validated_tls_cache_hits() >= hits_warm_before + THREADS as u64);
  for arc in &warm_results {
    assert!(Arc::ptr_eq(canonical, arc));
  }

  // 3. Multi-config concurrent contention: 4 distinct configs x 4 contending threads each.
  const CONFIG_COUNT: usize = 4;
  const PER_CONFIG_THREADS: usize = 4;
  let multi_barrier = Arc::new(Barrier::new(CONFIG_COUNT * PER_CONFIG_THREADS));
  let multi_cfgs: Vec<_> = (0..CONFIG_COUNT).map(|i| distinct_tls_config(100_010 + i)).collect();

  let grouped: Vec<(usize, _)> = thread::scope(|s| {
    let mut handles = Vec::with_capacity(CONFIG_COUNT * PER_CONFIG_THREADS);
    for (idx, cfg) in multi_cfgs.iter().enumerate() {
      for _ in 0..PER_CONFIG_THREADS {
        let c = cfg.clone();
        let b = Arc::clone(&multi_barrier);
        handles.push(s.spawn(move || {
          b.wait();
          (idx, cached_http_rustls_client_config(&c).expect("multi-config concurrent build must succeed"))
        }));
      }
    }
    handles.into_iter().map(|h| h.join().expect("worker thread must not panic")).collect()
  });

  let mut per_cfg_canonical = Vec::with_capacity(CONFIG_COUNT);
  for idx in 0..CONFIG_COUNT {
    let arcs: Vec<_> = grouped.iter().filter(|(i, _)| *i == idx).map(|(_, a)| a).collect();
    assert_eq!(arcs.len(), PER_CONFIG_THREADS);
    for arc in &arcs[1..] {
      assert!(Arc::ptr_eq(arcs[0], arc), "threads for config {idx} must share one Arc");
    }
    per_cfg_canonical.push(Arc::clone(arcs[0]));
  }
  for i in 0..CONFIG_COUNT {
    for j in (i + 1)..CONFIG_COUNT {
      assert!(!Arc::ptr_eq(&per_cfg_canonical[i], &per_cfg_canonical[j]), "distinct TLS configs must map to distinct Arcs");
    }
  }
}

#[test]
fn cached_tls_config_enforces_lru_eviction_beyond_capacity_cap() {
  let _guard = CACHE_TEST_LOCK.lock().unwrap();

  let cap = DEFAULT_VALIDATED_TLS_CACHE_CAPACITY;
  assert_eq!(cap, 64);

  // Fill the cache completely with `cap` distinct entries so entry 0 is strictly LRU (head)
  // and entry 1 is second-oldest, regardless of prior entries in the process-global cache.
  let base_id = 200_000usize;
  let mut initial_arcs = Vec::with_capacity(cap);
  for i in 0..cap {
    let cfg = distinct_tls_config(base_id + i);
    let arc = cached_http_rustls_client_config(&cfg).expect("initial TLS cache fill must succeed");
    initial_arcs.push(arc);
  }
  assert_eq!(validated_tls_cache_len(), cap);

  // Touch entry 0 to promote it from LRU (head) to MRU (tail). Entry 1 is now the LRU victim.
  let builds_before_touch = validated_tls_cache_builds();
  let hits_before_touch = validated_tls_cache_hits();
  let touched_0 = cached_http_rustls_client_config(&distinct_tls_config(base_id)).unwrap();
  assert!(Arc::ptr_eq(&initial_arcs[0], &touched_0), "entry 0 must still be cached before overflow");
  assert_eq!(validated_tls_cache_builds(), builds_before_touch);
  assert_eq!(validated_tls_cache_hits(), hits_before_touch + 1);

  // Insert one new entry beyond the 64-entry cap -> must evict entry 1 (LRU), not entry 0 (MRU).
  let overflow_cfg = distinct_tls_config(base_id + cap);
  let overflow_arc = cached_http_rustls_client_config(&overflow_cfg).unwrap();
  assert_eq!(overflow_arc.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
  assert_eq!(validated_tls_cache_len(), cap, "cache length must stay capped at {cap}");

  // Entry 0 (promoted to MRU) must still hit with the exact same Arc.
  let builds_before_recheck_0 = validated_tls_cache_builds();
  let recheck_0 = cached_http_rustls_client_config(&distinct_tls_config(base_id)).unwrap();
  assert!(Arc::ptr_eq(&initial_arcs[0], &recheck_0), "promoted MRU entry 0 must survive eviction");
  assert_eq!(validated_tls_cache_builds(), builds_before_recheck_0);

  // Entry 1 (the LRU victim) must have been evicted and therefore rebuilds to a fresh Arc.
  let builds_before_recheck_1 = validated_tls_cache_builds();
  let rebuilt_1 = cached_http_rustls_client_config(&distinct_tls_config(base_id + 1)).unwrap();
  assert_eq!(validated_tls_cache_builds(), builds_before_recheck_1 + 1, "evicted LRU entry 1 must trigger a rebuild");
  assert!(!Arc::ptr_eq(&initial_arcs[1], &rebuilt_1), "rebuilt entry 1 must be a new Arc allocation");
  assert_eq!(validated_tls_cache_len(), cap);

  // Concurrent insertions well beyond the 64-entry cap must keep cache length strictly bounded.
  const EXTRA_THREADS: usize = 8;
  const PER_THREAD_INSERTS: usize = 4;
  let barrier = Arc::new(Barrier::new(EXTRA_THREADS));
  thread::scope(|s| {
    let handles: Vec<_> = (0..EXTRA_THREADS)
      .map(|t| {
        let b = Arc::clone(&barrier);
        s.spawn(move || {
          b.wait();
          for k in 0..PER_THREAD_INSERTS {
            let cfg = distinct_tls_config(base_id + cap + 100 + t * PER_THREAD_INSERTS + k);
            let arc = cached_http_rustls_client_config(&cfg).expect("concurrent overflow insert must succeed");
            assert_eq!(arc.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
            assert!(validated_tls_cache_len() <= cap, "cache size must never exceed {cap}");
          }
        })
      })
      .collect();
    for h in handles {
      h.join().expect("overflow worker thread must not panic");
    }
  });
  assert_eq!(validated_tls_cache_len(), cap);
}
