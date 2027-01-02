#![forbid(unsafe_code)]

mod common;

use std::hint::black_box;
use std::time::Instant;

use cordis_integrity::{Blake3Hash, KeyRoles, MlDsa65Keypair, PathDelegation, TrustStore, TrustStoreUpdate, blake3_hash};

fn run_delegation_lookup_bench(samples: usize) {
  const DELEGATIONS: usize = 256;
  let mut store = TrustStore::new();
  let mut seed = [0u8; 32];
  seed[0] = 0xD1;
  let kp = MlDsa65Keypair::from_seed(&seed);
  let key_id = store.insert_with_window_and_roles(kp.public_key().clone(), Some(1_000), Some(2_000), KeyRoles::WASM_PLUGIN).unwrap();

  // 1. 256 prefix/wildcard delegations: hit near the end (rule 250) and miss.
  for i in 0..DELEGATIONS {
    let pat = if i % 3 == 0 {
      format!("org-{i:03}/exact/plugin.wasm")
    } else if i % 3 == 1 {
      format!("org-{i:03}/dir/")
    } else {
      format!("org-{i:03}/pkgs/*.wasm")
    };
    store.add_delegation(PathDelegation::new(format!("del-{i:03}"), KeyRoles::WASM_PLUGIN, vec![key_id], vec![pat], false).unwrap()).unwrap();
  }
  assert!(store.resolve_key_for_role_and_path_at(&key_id, KeyRoles::WASM_PLUGIN, "org-249/exact/plugin.wasm", 1_500).is_ok());
  assert!(store.resolve_key_for_role_and_path_at(&key_id, KeyRoles::WASM_PLUGIN, "org-250/dir/app.wasm", 1_500).is_ok());
  assert!(store.resolve_key_for_role_and_path_at(&key_id, KeyRoles::WASM_PLUGIN, "org-251/pkgs/app.wasm", 1_500).is_ok());
  assert!(store.resolve_key_for_role_and_path_at(&key_id, KeyRoles::WASM_PLUGIN, "org-999/pkgs/app.wasm", 1_500).is_err());

  bench_samples("delegations(256) exact_hit_tail", samples, 10_000, || {
    let r = store.resolve_key_for_role_and_path_at(black_box(&key_id), KeyRoles::WASM_PLUGIN, black_box("org-249/exact/plugin.wasm"), 1_500);
    let _ = black_box(r);
  });
  bench_samples("delegations(256) dir_prefix_hit_tail", samples, 10_000, || {
    let r = store.resolve_key_for_role_and_path_at(black_box(&key_id), KeyRoles::WASM_PLUGIN, black_box("org-250/dir/app.wasm"), 1_500);
    let _ = black_box(r);
  });
  bench_samples("delegations(256) wildcard_hit_tail", samples, 10_000, || {
    let r = store.resolve_key_for_role_and_path_at(black_box(&key_id), KeyRoles::WASM_PLUGIN, black_box("org-251/pkgs/app.wasm"), 1_500);
    let _ = black_box(r);
  });
  bench_samples("delegations(256) miss", samples, 10_000, || {
    let r = store.resolve_key_for_role_and_path_at(black_box(&key_id), KeyRoles::WASM_PLUGIN, black_box("org-999/pkgs/app.wasm"), 1_500);
    let _ = black_box(r);
  });

  // 2. 256 hash-bin delegations (00..=ff).
  let mut hash_store = TrustStore::new();
  hash_store.insert_with_window_and_roles(kp.public_key().clone(), Some(1_000), Some(2_000), KeyRoles::WASM_PLUGIN).unwrap();
  for i in 0..DELEGATIONS {
    hash_store.add_delegation(PathDelegation::new_hash_prefixes(format!("bin-{i:02x}"), KeyRoles::WASM_PLUGIN, vec![key_id], vec![format!("{i:02x}")], false).unwrap()).unwrap();
  }
  bench_samples("delegations(256) hash_bin_hit", samples, 10_000, || {
    let r = hash_store.resolve_key_for_role_and_path_at(black_box(&key_id), KeyRoles::WASM_PLUGIN, black_box("packages/acme/plugin.wasm"), 1_500);
    let _ = black_box(r);
  });

  // 3. Globstar `**` pattern matching.
  let mut glob_store = TrustStore::new();
  glob_store.insert_with_window_and_roles(kp.public_key().clone(), Some(1_000), Some(2_000), KeyRoles::WASM_PLUGIN).unwrap();
  for i in 0..64 {
    glob_store.add_delegation(PathDelegation::new(format!("glob-{i:02}"), KeyRoles::WASM_PLUGIN, vec![key_id], vec![format!("org-{i:02}/**/v1/*.wasm")], false).unwrap()).unwrap();
  }
  assert!(glob_store.resolve_key_for_role_and_path_at(&key_id, KeyRoles::WASM_PLUGIN, "org-63/a/b/c/v1/plugin.wasm", 1_500).is_ok());
  bench_samples("delegations(64) globstar_hit_tail", samples, 5_000, || {
    let r = glob_store.resolve_key_for_role_and_path_at(black_box(&key_id), KeyRoles::WASM_PLUGIN, black_box("org-63/a/b/c/v1/plugin.wasm"), 1_500);
    let _ = black_box(r);
  });
}

fn bench_samples<F: FnMut()>(label: &str, samples: usize, iters_per_sample: usize, f: F) {
  common::bench_samples(label, samples, iters_per_sample, 8, "ns", f);
}

fn run_max_capacity_ops(samples: usize) {
  const ACTIVE: usize = 1_024;
  const REVOKED: usize = 4_095;
  let mut store = TrustStore::new();
  let mut kps = Vec::with_capacity(ACTIVE + 1);
  for i in 0..=ACTIVE {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
    seed[8..16].copy_from_slice(&0x5452_5553_544Du64.to_le_bytes());
    kps.push(MlDsa65Keypair::from_seed(&seed));
  }
  let old_root = &kps[0];
  let new_root = &kps[ACTIVE];
  let mut active_ids = Vec::with_capacity(ACTIVE);
  active_ids.push(store.insert_with_window_and_roles(old_root.public_key().clone(), Some(1_000), Some(2_000), KeyRoles::ROOT).unwrap());
  for kp in &kps[1..ACTIVE] {
    active_ids.push(store.insert_with_window_and_roles(kp.public_key().clone(), Some(1_000), Some(2_000), KeyRoles::OPERATIONAL | KeyRoles::WITNESS).unwrap());
  }
  let mut revoked_ids = Vec::with_capacity(REVOKED);
  for i in 0..REVOKED {
    let id = blake3_hash(&format!("max-cap-revoked-{i}").into_bytes());
    store.revoke(id);
    revoked_ids.push(id);
  }

  let mut next_store = store.clone();
  next_store.remove(&old_root.public_key().key_id());
  next_store.insert_with_window_and_roles(new_root.public_key().clone(), Some(1_000), Some(2_000), KeyRoles::ROOT).unwrap();
  let rotation = TrustStoreUpdate::sign_rotation_deterministic(old_root.secret_key(), new_root.secret_key(), 1, 2_000, next_store).unwrap();
  assert_eq!(store.verify_signed_update_at(&rotation, 1_500).unwrap(), old_root.public_key().key_id());

  bench_samples("max_cap(1024+4095) digest", samples, 200, || {
    black_box(store.digest(black_box(b"bench:trust-store:digest")));
  });
  bench_samples("max_cap(1024+4095) to_postcard", samples, 50, || {
    let bytes = store.to_postcard().unwrap();
    black_box(bytes);
  });
  #[cfg(feature = "ledger")]
  {
    let active_prefixes: Vec<[u8; 4]> = active_ids.iter().map(|id| [id.as_bytes()[0], id.as_bytes()[1], id.as_bytes()[2], id.as_bytes()[3]]).collect();
    let revoked_prefixes: Vec<[u8; 4]> = revoked_ids.iter().take(1_024).map(|id| [id.as_bytes()[0], id.as_bytes()[1], id.as_bytes()[2], id.as_bytes()[3]]).collect();
    let miss_prefix = [0xDE, 0xAD, 0xBE, 0xEF];
    let mut idx = 0usize;
    bench_samples("max_cap(1024+4095) key_ids_by_prefix_hit", samples, 2_000, || {
      let p = if (idx & 1) == 0 { active_prefixes[(idx >> 1) & 1023] } else { revoked_prefixes[(idx >> 1) & 1023] };
      idx = idx.wrapping_add(1);
      let count = store.key_ids_by_prefix(black_box(p)).count();
      black_box(count);
    });
    bench_samples("max_cap(1024+4095) key_ids_by_prefix_miss", samples, 2_000, || {
      let count = store.key_ids_by_prefix(black_box(miss_prefix)).count();
      black_box(count);
    });
  }
  bench_samples("max_cap(1024+4095) verify_signed_rotation", samples, 100, || {
    let signer = store.verify_signed_update_at(black_box(&rotation), 1_500).unwrap();
    black_box(signer);
  });
  bench_samples("max_cap(1024+4095) apply_signed_rotation", samples, 25, || {
    let mut cloned = store.clone();
    let signer = cloned.apply_signed_update_at(black_box(&rotation), 1_500).unwrap();
    black_box(signer);
  });
}

fn run_case(label: &str, key_count: usize, revoked_count: usize, iters: usize) {
  let mut store = TrustStore::new();
  let mut active_ids: Vec<Blake3Hash> = Vec::with_capacity(key_count);
  for i in 0..key_count {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
    seed[8..16].copy_from_slice(&(key_count as u64).to_le_bytes());
    let kp = MlDsa65Keypair::from_seed(&seed);
    let id = store.insert_with_window_and_roles(kp.public_key().clone(), Some(1_000), Some(2_000), KeyRoles::CHECKPOINT | KeyRoles::WASM_PLUGIN).unwrap();
    active_ids.push(id);
  }
  let mut revoked_ids: Vec<Blake3Hash> = Vec::with_capacity(revoked_count);
  for i in 0..revoked_count {
    let id = blake3_hash(&format!("revoked-{key_count}-{i}").into_bytes());
    store.revoke(id);
    revoked_ids.push(id);
  }
  let missing_id = blake3_hash(b"untrusted-key-id");
  let mask = active_ids.len() - 1;
  debug_assert!(active_ids.len().is_power_of_two());

  // Warmup
  for i in 0..iters.min(10_000) {
    let id = &active_ids[i & mask];
    assert!(black_box(store.get(id)).is_some());
    assert!(black_box(store.resolve_key_for_role_at(id, KeyRoles::CHECKPOINT, 1_500)).is_ok());
  }

  let start = Instant::now();
  let mut hits = 0usize;
  for i in 0..iters {
    if black_box(store.get(black_box(&active_ids[i & mask]))).is_some() {
      hits += 1;
    }
  }
  let get_ns = start.elapsed().as_nanos();
  assert_eq!(hits, iters);
  let get_ns_op = (get_ns as f64) / (iters as f64);
  let get_mops = (iters as f64) / ((get_ns as f64) / 1e3);
  println!("{label} get_hit: {get_ns_op:.2} ns/op ({get_mops:.2} Mops/s) [keys={key_count}, n={iters}]");

  let start = Instant::now();
  let mut resolved = 0usize;
  for i in 0..iters {
    if black_box(store.resolve_key_for_role_at(black_box(&active_ids[i & mask]), KeyRoles::CHECKPOINT, 1_500)).is_ok() {
      resolved += 1;
    }
  }
  let role_ns = start.elapsed().as_nanos();
  assert_eq!(resolved, iters);
  let role_ns_op = (role_ns as f64) / (iters as f64);
  let role_mops = (iters as f64) / ((role_ns as f64) / 1e3);
  println!("{label} resolve_role_hit: {role_ns_op:.2} ns/op ({role_mops:.2} Mops/s) [keys={key_count}, n={iters}]");

  let rev_mask = revoked_ids.len() - 1;
  debug_assert!(revoked_ids.len().is_power_of_two());
  let start = Instant::now();
  let mut rejected = 0usize;
  for i in 0..iters {
    let probe = if (i & 1) == 0 { &revoked_ids[(i >> 1) & rev_mask] } else { &missing_id };
    if black_box(store.resolve_key(black_box(probe))).is_err() {
      rejected += 1;
    }
  }
  let miss_ns = start.elapsed().as_nanos();
  assert_eq!(rejected, iters);
  let miss_ns_op = (miss_ns as f64) / (iters as f64);
  let miss_mops = (iters as f64) / ((miss_ns as f64) / 1e3);
  println!("{label} resolve_miss_or_revoked: {miss_ns_op:.2} ns/op ({miss_mops:.2} Mops/s) [keys={key_count}, revoked={revoked_count}, n={iters}]");
}

fn main() {
  if cfg!(debug_assertions) && !std::env::args().any(|arg| arg == "--bench") {
    run_case("16K", 16, 16, 128);
    return;
  }
  run_case("16K", 16, 16, 4_000_000);
  run_case("128K", 128, 128, 4_000_000);
  run_case("1024K", 1024, 256, 4_000_000);
  run_max_capacity_ops(11);
  run_delegation_lookup_bench(11);
}
