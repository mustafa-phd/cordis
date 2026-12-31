#![forbid(unsafe_code)]

use std::hint::black_box;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Instant;

use cordis_integrity::{MlDsa65Keypair, MlDsa65PublicKey, MlDsa65Signature};

fn run_cold_case(kp: &MlDsa65Keypair, count: usize) {
  let pk_bytes = kp.public_key().to_bytes();
  let ctx = b"cordis:bench:mldsa65:v1";
  let msg = [0xA5u8; 256];
  let sig = kp.secret_key().sign_deterministic(&msg, ctx).unwrap();
  // Warmup
  for _ in 0..count.min(16) {
    let pk = MlDsa65PublicKey::try_from_slice(black_box(&pk_bytes)).unwrap();
    assert!(black_box(pk.verify(&msg, &sig, ctx)));
  }
  let mut samples = Vec::with_capacity(5);
  for _ in 0..5 {
    let start = Instant::now();
    for _ in 0..count {
      let pk = MlDsa65PublicKey::try_from_slice(black_box(&pk_bytes)).unwrap();
      assert!(black_box(pk.verify(&msg, &sig, ctx)));
    }
    samples.push((start.elapsed().as_nanos() as f64) / (count as f64) / 1000.0);
  }
  samples.sort_by(f64::total_cmp);
  let med_us = samples[samples.len() / 2];
  let min_us = samples[0];
  let ops = 1_000_000.0 / med_us;
  println!("256B cold_key_verify: median={med_us:.2} us/op, min={min_us:.2} us/op ({ops:.0} ops/s) [n={count}]");
}

fn run_case(label: &str, kp: &MlDsa65Keypair, msg_len: usize, st_count: usize, mt_count: usize, threads: usize) {
  let pk = kp.public_key().clone();
  let ctx = b"cordis:bench:mldsa65:v1";
  let warmup_count = st_count.min(64);
  let total = warmup_count + st_count + mt_count;

  let mut msgs: Vec<Vec<u8>> = Vec::with_capacity(total);
  let mut sigs: Vec<MlDsa65Signature> = Vec::with_capacity(total);
  for i in 0..total {
    let mut msg = vec![0xA5u8; msg_len];
    msg[..8].copy_from_slice(&(i as u64).to_le_bytes());
    let sig = kp.secret_key().sign_deterministic(&msg, ctx).unwrap();
    msgs.push(msg);
    sigs.push(sig);
  }

  // Disjoint warmup
  for i in 0..warmup_count {
    assert!(black_box(pk.verify(&msgs[i], &sigs[i], ctx)));
  }

  // 1. Single-threaded unique verifications (100% disjoint from warmup)
  let st_lo = warmup_count;
  let st_hi = st_lo + st_count;
  let start = Instant::now();
  for i in st_lo..st_hi {
    assert!(black_box(pk.verify(&msgs[i], &sigs[i], ctx)));
  }
  let st_ns = start.elapsed().as_nanos();
  let st_us = (st_ns as f64) / (st_count as f64) / 1000.0;
  let st_ops = (st_count as f64) / ((st_ns as f64) / 1e9);
  println!("{label} single_threaded_unique: {st_us:.2} us/op ({st_ops:.0} ops/s) [n={st_count}, bytes={msg_len}]");

  // 2. Multi-threaded unique verifications (100% disjoint from warmup and single-threaded)
  let mt_lo = st_hi;
  let per_thread = mt_count / threads;
  let msgs = Arc::new(msgs);
  let sigs = Arc::new(sigs);
  let barrier = Arc::new(Barrier::new(threads + 1));
  let mut handles = Vec::with_capacity(threads);
  for t in 0..threads {
    let pk_t = pk.clone();
    let msgs_t = Arc::clone(&msgs);
    let sigs_t = Arc::clone(&sigs);
    let b = Arc::clone(&barrier);
    let lo = mt_lo + t * per_thread;
    let hi = lo + per_thread;
    handles.push(thread::spawn(move || {
      b.wait();
      for i in lo..hi {
        assert!(black_box(pk_t.verify(&msgs_t[i], &sigs_t[i], ctx)));
      }
    }));
  }
  barrier.wait();
  let start = Instant::now();
  for h in handles {
    h.join().unwrap();
  }
  let mt_ns = start.elapsed().as_nanos();
  let mt_us = (mt_ns as f64) / (mt_count as f64) / 1000.0;
  let mt_ops = (mt_count as f64) / ((mt_ns as f64) / 1e9);
  println!("{label} multi_threaded_unique ({threads}T): {mt_us:.2} us/op ({mt_ops:.0} ops/s) [n={mt_count}, bytes={msg_len}]");
}

fn main() {
  let kp = MlDsa65Keypair::from_seed(&[0x42; 32]);
  if cfg!(debug_assertions) && !std::env::args().any(|arg| arg == "--bench") {
    run_cold_case(&kp, 4);
    run_case("256B", &kp, 256, 4, 4, 2);
    return;
  }
  run_cold_case(&kp, 200);
  run_case("256B", &kp, 256, 2000, 2000, 4);
  run_case("16KB", &kp, 16 * 1024, 2000, 2000, 4);
}
