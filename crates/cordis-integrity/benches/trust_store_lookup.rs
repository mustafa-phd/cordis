#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::Instant;

use cordis_integrity::{Blake3Hash, KeyRoles, MlDsa65Keypair, TrustStore, blake3_hash};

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
}
