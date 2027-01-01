//! Integration tests for pluggable `KvBackend` write-through persistence and `PostcardWalBackend`.
use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, TempDir, default_loader, mem_mod_wat, mount_loaded};
use cordis_core::Context;
use cordis_package_wasm::wire::services::kv::{KvCasResult, KvSetEntry};
use cordis_package_wasm::{KvBackend, KvLoadedEntry, KvLoadedState, KvMutation, KvStore, PostcardWalBackend};
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn build_wasi_kv_restart_component() -> Vec<u8> {
  let mem = mem_mod_wat(2, 16384, r#"(data (i32.const 1024) "app") (data (i32.const 1032) "k1") (data (i32.const 1040) "hello-wal") (data (i32.const 1056) "ctr")"#);
  let wat = format!(
    r#"(component
      (import "wasi:keyvalue/store@0.2.0-draft2" (instance $kv-store
        (type $err-def (variant (case "no-such-store") (case "access-denied") (case "other" string)))
        (export "error" (type $err (eq $err-def)))
        (export "bucket" (type $bucket (sub resource)))
        (export "open" (func (param "identifier" string) (result (result (own $bucket) (error $err)))))
        (export "[method]bucket.get" (func (param "self" (borrow $bucket)) (param "key" string) (result (result (option (list u8)) (error $err)))))
        (export "[method]bucket.set" (func (param "self" (borrow $bucket)) (param "key" string) (param "value" (list u8)) (result (result (error $err)))))
      ))
      (alias export $kv-store "bucket" (type $bucket-ty))
      (alias export $kv-store "error" (type $err-ty))
      (import "wasi:keyvalue/atomics@0.2.0-draft2" (instance $kv-atomics
        (alias outer 1 $bucket-ty (type $b-outer))
        (export "bucket" (type $b (eq $b-outer)))
        (alias outer 1 $err-ty (type $e-outer))
        (export "error" (type $e (eq $e-outer)))
        (export "increment" (func (param "bucket" (borrow $b)) (param "key" string) (param "delta" s64) (result (result s64 (error $e)))))
      ))
      (alias export $kv-store "open" (func $f-open))
      (alias export $kv-store "[method]bucket.get" (func $f-get))
      (alias export $kv-store "[method]bucket.set" (func $f-set))
      (alias export $kv-atomics "increment" (func $f-incr))
      {mem}
      (core func $c-open (canon lower (func $f-open) (memory $memory) (realloc $realloc)))
      (core func $c-get (canon lower (func $f-get) (memory $memory) (realloc $realloc)))
      (core func $c-set (canon lower (func $f-set) (memory $memory) (realloc $realloc)))
      (core func $c-bdrop (canon resource.drop $bucket-ty))
      (core func $c-incr (canon lower (func $f-incr) (memory $memory) (realloc $realloc)))
      (core module $impl
        (import "env" "memory" (memory 2))
        (import "env" "open" (func $open (param i32 i32 i32)))
        (import "env" "get" (func $get (param i32 i32 i32 i32)))
        (import "env" "set" (func $set (param i32 i32 i32 i32 i32 i32)))
        (import "env" "bdrop" (func $bdrop (param i32)))
        (import "env" "incr" (func $incr (param i32 i32 i32 i64 i32)))
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        (func $ret (param $p i32) (param $l i32) (result i32)
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (local.get $p))
          (i32.store (i32.const 264) (local.get $l))
          (i32.const 256)
        )
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $b i32) (local $vp i32) (local $vl i32) (local $m0 i32)
          (call $open (i32.const 1024) (i32.const 3) (i32.const 512))
          (local.set $b (i32.load (i32.const 516)))
          (local.set $m0 (i32.load8_u (local.get $mp)))
          (if (i32.eq (local.get $m0) (i32.const 119))
            (then
              (call $set (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 1040) (i32.const 9) (i32.const 512))
              (call $incr (local.get $b) (i32.const 1056) (i32.const 3) (i64.const 7) (i32.const 512))
              (call $bdrop (local.get $b))
              (i32.store8 (i32.const 2048) (i32.const 1))
              (return (call $ret (i32.const 2048) (i32.const 1)))
            )
          )
          (call $get (local.get $b) (local.get $pp) (local.get $pl) (i32.const 512))
          (call $bdrop (local.get $b))
          (if (i32.eqz (i32.load8_u (i32.const 516)))
            (then
              (i32.store8 (i32.const 2048) (i32.const 0))
              (return (call $ret (i32.const 2048) (i32.const 1)))
            )
          )
          (local.set $vp (i32.load (i32.const 520)))
          (local.set $vl (i32.load (i32.const 524)))
          (i32.store8 (i32.const 2048) (i32.const 1))
          (memory.copy (i32.const 2049) (local.get $vp) (local.get $vl))
          (call $ret (i32.const 2048) (i32.add (i32.const 1) (local.get $vl)))
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "open" (func $c-open))
        (export "get" (func $c-get))
        (export "set" (func $c-set))
        (export "bdrop" (func $c-bdrop))
        (export "incr" (func $c-incr))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  wat::parse_str(&wat).expect("parse wasi:keyvalue restart WAT")
}

#[tokio::test]
async fn wasi_guest_restart_persists_kv_values_and_skips_expired_ttls() {
  let tmp = TempDir::new("kv-wal-restart");
  let wal_path = tmp.path().join("kv.wal");
  let wasm = build_wasi_kv_restart_component();

  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("open WAL"));
    let kv = KvStore::new().with_backend(wal).expect("attach WAL");
    let loader = default_loader().with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);
    let ctx = Context::new();
    let (_fiber, handle) = mount_loaded(&ctx, &loader, "kv-wal-1", wasm.clone()).await.expect("mount guest 1");
    assert_eq!(handle.call_service("s", "write", Vec::new()).await.expect("write"), vec![1]);
    kv.set("app".to_owned(), "live_ttl".to_owned(), b"still-alive".to_vec(), Some(60_000)).expect("set live ttl");
    kv.set("app".to_owned(), "expired_ttl".to_owned(), b"gone-soon".to_vec(), Some(10)).expect("set short ttl");
  }

  let wal2 = Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen WAL"));
  let kv2 = KvStore::new();
  kv2.advance_clock(Duration::from_secs(5));
  let kv2 = kv2.with_backend(wal2).expect("replay WAL");
  let loader2 = default_loader().with_kv_store(kv2.clone()).with_allowed_kv_stores(["app"]);
  let ctx2 = Context::new();
  let (_fiber2, handle2) = mount_loaded(&ctx2, &loader2, "kv-wal-2", wasm).await.expect("mount guest 2");

  let got_k1 = handle2.call_service("s", "read", b"k1".to_vec()).await.expect("read k1");
  assert_eq!(got_k1, [&[1u8][..], b"hello-wal"].concat());
  let got_ctr = handle2.call_service("s", "read", b"ctr".to_vec()).await.expect("read ctr");
  assert_eq!(got_ctr, [&[1u8][..], b"7"].concat());
  let got_live = handle2.call_service("s", "read", b"live_ttl".to_vec()).await.expect("read live_ttl");
  assert_eq!(got_live, [&[1u8][..], b"still-alive"].concat());
  let got_expired = handle2.call_service("s", "read", b"expired_ttl".to_vec()).await.expect("read expired_ttl");
  assert_eq!(got_expired, vec![0], "expired TTL entry must be skipped on WAL replay");
}

#[test]
fn wal_persists_all_six_mutation_types_across_reopen() {
  let tmp = TempDir::new("kv-wal-6-ops");
  let wal_path = tmp.path().join("all_ops.wal");
  let cas_version_after_swap;

  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("open WAL"));
    let kv = KvStore::new().with_backend(wal).expect("attach WAL");
    // 1. set
    kv.set("s1".to_owned(), "k_set".to_owned(), b"v_set".to_vec(), None).expect("set");
    kv.set("s1".to_owned(), "k_del".to_owned(), b"v_del".to_vec(), None).expect("set k_del");
    // 2. delete
    assert!(kv.delete("s1", "k_del"));
    // 3. increment
    assert_eq!(kv.increment("s1".to_owned(), "k_inc".to_owned(), 10, None).expect("inc 1"), 10);
    assert_eq!(kv.increment("s1".to_owned(), "k_inc".to_owned(), -3, None).expect("inc 2"), 7);
    // 4. compare_and_swap
    let KvCasResult::Swapped { version: v1 } = kv.compare_and_swap("s1".to_owned(), "k_cas".to_owned(), None, b"cas1".to_vec(), None).expect("cas create") else {
      panic!("expected initial CAS swap");
    };
    let KvCasResult::Swapped { version: v2 } = kv.compare_and_swap("s1".to_owned(), "k_cas".to_owned(), Some(v1), b"cas2".to_vec(), None).expect("cas update") else {
      panic!("expected second CAS swap");
    };
    cas_version_after_swap = v2;
    // 5. set_many
    kv.set_many(
      "s1".to_owned(),
      vec![
        KvSetEntry { key: "b1".to_owned(), value: b"one".to_vec(), ttl_ms: None },
        KvSetEntry { key: "b2".to_owned(), value: b"two".to_vec(), ttl_ms: None },
        KvSetEntry { key: "b3".to_owned(), value: b"three".to_vec(), ttl_ms: None },
      ],
      None,
    )
    .expect("set_many");
    // 6. delete_many
    assert_eq!(kv.delete_many("s1", &["b2".to_owned(), "missing".to_owned()]).expect("delete_many"), 1);
  }

  let wal2 = Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen WAL"));
  let kv2 = KvStore::new().with_backend(wal2).expect("replay WAL");
  assert_eq!(kv2.get("s1", "k_set").as_deref(), Some(&b"v_set"[..]));
  assert_eq!(kv2.get("s1", "k_del"), None);
  assert_eq!(kv2.get("s1", "k_inc").as_deref(), Some(&b"7"[..]));
  assert_eq!(kv2.get("s1", "k_cas").as_deref(), Some(&b"cas2"[..]));
  assert_eq!(kv2.get("s1", "b1").as_deref(), Some(&b"one"[..]));
  assert_eq!(kv2.get("s1", "b2"), None);
  assert_eq!(kv2.get("s1", "b3").as_deref(), Some(&b"three"[..]));
  // Verify CAS version survived replay: stale version fails, current version succeeds.
  let stale = kv2.compare_and_swap("s1".to_owned(), "k_cas".to_owned(), Some(cas_version_after_swap.saturating_sub(1)), b"bad".to_vec(), None).expect("cas stale");
  assert!(matches!(stale, KvCasResult::Conflict { current_version: Some(v) } if v == cas_version_after_swap), "stale CAS version must fail after WAL replay");
  let fresh = kv2.compare_and_swap("s1".to_owned(), "k_cas".to_owned(), Some(cas_version_after_swap), b"cas3".to_vec(), None).expect("cas fresh");
  assert!(matches!(fresh, KvCasResult::Swapped { .. }), "current CAS version must succeed after WAL replay");
  assert_eq!(kv2.get("s1", "k_cas").as_deref(), Some(&b"cas3"[..]));
}

#[test]
fn wal_recovers_from_truncated_and_corrupted_trailing_frames() {
  let tmp = TempDir::new("kv-wal-corrupt");
  let wal_path = tmp.path().join("recover.wal");

  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("open WAL"));
    let kv = KvStore::new().with_backend(wal).expect("attach WAL");
    kv.set("app".to_owned(), "a".to_owned(), b"alpha".to_vec(), None).expect("set a");
    kv.set("app".to_owned(), "b".to_owned(), b"beta".to_vec(), None).expect("set b");
  }

  // Case 1: Append a truncated trailing frame header/body.
  {
    let mut f = OpenOptions::new().append(true).open(&wal_path).expect("open for truncate test");
    f.write_all(&[1u8, 50, 0, 0, 0, 0xAA, 0xBB, 0xCC]).expect("append truncated tail");
    f.flush().expect("flush");
  }
  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen after truncate"));
    let kv = KvStore::new().with_backend(wal).expect("replay after truncate");
    assert_eq!(kv.get("app", "a").as_deref(), Some(&b"alpha"[..]));
    assert_eq!(kv.get("app", "b").as_deref(), Some(&b"beta"[..]));
    // Subsequent write must append cleanly after truncated tail was repaired.
    kv.set("app".to_owned(), "c".to_owned(), b"gamma".to_vec(), None).expect("set c");
  }

  // Case 2: Append a full-length trailing frame with corrupted checksum/payload.
  {
    let mut f = OpenOptions::new().append(true).open(&wal_path).expect("open for corrupt test");
    let mut bogus = vec![1u8, 4, 0, 0, 0];
    bogus.extend_from_slice(&[0xDEu8; 32]);
    bogus.extend_from_slice(b"junk");
    f.write_all(&bogus).expect("append corrupt frame");
    f.flush().expect("flush");
  }
  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen after corrupt"));
    let kv = KvStore::new().with_backend(wal).expect("replay after corrupt");
    assert_eq!(kv.get("app", "a").as_deref(), Some(&b"alpha"[..]));
    assert_eq!(kv.get("app", "b").as_deref(), Some(&b"beta"[..]));
    assert_eq!(kv.get("app", "c").as_deref(), Some(&b"gamma"[..]));
  }
}

#[test]
fn wal_compaction_automatic_and_manual_atomic_rename() {
  let tmp = TempDir::new("kv-wal-compact");
  let wal_path = tmp.path().join("compact.wal");

  // Manual compaction test with high auto threshold first.
  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("open WAL").with_compact_threshold_ops(10_000).with_compact_threshold_bytes(64 * 1024 * 1024));
    let kv = KvStore::new().with_backend(wal).expect("attach WAL");
    for i in 0..80u32 {
      kv.set("app".to_owned(), "hot".to_owned(), format!("value-{i:04}-{}", "x".repeat(64)).into_bytes(), None).expect("overwrite hot");
    }
    let size_before = std::fs::metadata(&wal_path).expect("meta before").len();
    kv.compact().expect("manual compact");
    let size_after = std::fs::metadata(&wal_path).expect("meta after").len();
    assert!(size_after < size_before / 4, "expected compacted WAL ({size_after}) to be much smaller than uncompacted ({size_before})");
    kv.set("app".to_owned(), "after_compact".to_owned(), b"persisted".to_vec(), None).expect("write after compact");
  }

  // Reopen and verify manual compaction + subsequent write survived, then trigger auto-compaction.
  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen WAL").with_compact_threshold_ops(5).with_compact_threshold_bytes(64 * 1024 * 1024));
    let kv = KvStore::new().with_backend(wal).expect("replay WAL");
    assert_eq!(kv.get("app", "hot").as_deref(), Some(format!("value-0079-{}", "x".repeat(64)).as_bytes()));
    assert_eq!(kv.get("app", "after_compact").as_deref(), Some(&b"persisted"[..]));
    for i in 0..6u32 {
      kv.set("app".to_owned(), "auto".to_owned(), format!("auto-{i}").into_bytes(), None).expect("auto overwrite");
    }
  }

  let wal3 = Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen after auto compact"));
  let kv3 = KvStore::new().with_backend(wal3).expect("replay after auto compact");
  assert_eq!(kv3.get("app", "auto").as_deref(), Some(&b"auto-5"[..]));
  assert_eq!(kv3.get("app", "after_compact").as_deref(), Some(&b"persisted"[..]));
  let leftovers: Vec<_> = std::fs::read_dir(tmp.path()).expect("read dir").filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().contains(".tmp.")).collect();
  assert!(leftovers.is_empty(), "atomic compaction must not leave temporary files behind");
}

struct RecordingBackend {
  initial: KvLoadedState,
  mutations: Mutex<Vec<KvMutation>>,
  fail_writes: AtomicBool,
}

impl KvBackend for RecordingBackend {
  fn load(&self) -> Result<KvLoadedState, String> {
    Ok(self.initial.clone())
  }
  fn apply(&self, mutation: &KvMutation) -> Result<(), String> {
    if self.fail_writes.load(Ordering::Acquire) {
      return Err("injected backend failure".to_owned());
    }
    self.mutations.lock().expect("lock").push(mutation.clone());
    Ok(())
  }
}

#[test]
fn custom_per_store_backend_persists_target_store_while_other_stays_in_memory() {
  let backend = Arc::new(RecordingBackend {
    initial: KvLoadedState {
      entries: vec![KvLoadedEntry { store: "durable".to_owned(), key: "boot".to_owned(), value: b"seed".to_vec(), expires_at_unix_ms: None, version: 4 }],
      store_versions: vec![("durable".to_owned(), 4)],
    },
    mutations: Mutex::new(Vec::new()),
    fail_writes: AtomicBool::new(false),
  });

  let kv = KvStore::new().with_store_backend("durable", backend.clone()).expect("attach store backend");
  assert_eq!(kv.get("durable", "boot").as_deref(), Some(&b"seed"[..]));

  kv.set("durable".to_owned(), "k1".to_owned(), b"v1".to_vec(), None).expect("set durable");
  kv.set("ephemeral".to_owned(), "k2".to_owned(), b"v2".to_vec(), None).expect("set ephemeral");
  assert_eq!(kv.get("ephemeral", "k2").as_deref(), Some(&b"v2"[..]));
  assert_eq!(backend.mutations.lock().expect("lock").len(), 1, "only durable store mutations should hit custom backend");

  // Write-through error must fail closed without mutating in-memory state.
  backend.fail_writes.store(true, Ordering::Release);
  let err = kv.set("durable".to_owned(), "k_fail".to_owned(), b"nope".to_vec(), None).expect_err("expected backend error");
  assert!(err.contains("injected backend failure"));
  assert_eq!(kv.get("durable", "k_fail"), None, "failed backend write must not mutate in-memory state");
  // Ephemeral store still succeeds while durable backend is failing.
  kv.set("ephemeral".to_owned(), "k3".to_owned(), b"v3".to_vec(), None).expect("ephemeral unaffected");
  assert_eq!(kv.get("ephemeral", "k3").as_deref(), Some(&b"v3"[..]));
}

#[test]
fn per_store_wal_compaction_isolates_sibling_store_data() {
  let tmp = TempDir::new("kv-wal-tenant-iso");
  let wal_a_path = tmp.path().join("store_a.wal");
  let wal_b_path = tmp.path().join("store_b.wal");
  let wal_a = Arc::new(PostcardWalBackend::open(&wal_a_path).expect("open wal_a"));
  let wal_b = Arc::new(PostcardWalBackend::open(&wal_b_path).expect("open wal_b"));
  let kv = KvStore::new().with_store_backend("store_a", wal_a).expect("attach a").with_store_backend("store_b", wal_b).expect("attach b");
  kv.set("store_a".to_owned(), "alpha_key".to_owned(), b"ALPHA_SECRET_111".to_vec(), None).expect("set a");
  kv.set("store_b".to_owned(), "beta_key".to_owned(), b"BETA_SECRET_222".to_vec(), None).expect("set b");
  kv.set("store_c".to_owned(), "gamma_key".to_owned(), b"GAMMA_SECRET_333".to_vec(), None).expect("set c");
  kv.compact().expect("compact all");

  let raw_a = std::fs::read(&wal_a_path).expect("read wal_a");
  let raw_b = std::fs::read(&wal_b_path).expect("read wal_b");
  assert!(raw_a.windows(b"ALPHA_SECRET_111".len()).any(|w| w == b"ALPHA_SECRET_111"), "store_a WAL must contain its own value");
  assert!(!raw_a.windows(b"BETA_SECRET_222".len()).any(|w| w == b"BETA_SECRET_222"), "store_a WAL must never leak store_b values");
  assert!(!raw_a.windows(b"beta_key".len()).any(|w| w == b"beta_key"), "store_a WAL must never leak store_b keys");
  assert!(!raw_a.windows(b"GAMMA_SECRET_333".len()).any(|w| w == b"GAMMA_SECRET_333"), "store_a WAL must never leak sibling store_c values");
  assert!(!raw_b.windows(b"ALPHA_SECRET_111".len()).any(|w| w == b"ALPHA_SECRET_111"), "store_b WAL must never leak store_a values");

  let reloaded_a = KvStore::new().with_store_backend("store_a", Arc::new(PostcardWalBackend::open(&wal_a_path).expect("reopen a"))).expect("reload a");
  assert_eq!(reloaded_a.get("store_a", "alpha_key").as_deref(), Some(&b"ALPHA_SECRET_111"[..]));
  assert_eq!(reloaded_a.get("store_b", "beta_key"), None);
}

#[test]
fn concurrent_writes_and_repeated_compaction_preserve_all_acknowledged_mutations() {
  let tmp = TempDir::new("kv-wal-concurrent-compact");
  let wal_path = tmp.path().join("concurrent.wal");
  let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("open WAL").with_compact_threshold_ops(10_000));
  let kv = KvStore::new().with_backend(wal).expect("attach WAL");
  let done = Arc::new(AtomicBool::new(false));
  let start = Arc::new(std::sync::Barrier::new(5));

  let mut handles = Vec::new();
  for tid in 0..4usize {
    let (kv_cl, bar) = (kv.clone(), Arc::clone(&start));
    handles.push(std::thread::spawn(move || {
      bar.wait();
      for i in 0..40usize {
        let k = format!("t{tid}:k{i}");
        kv_cl.set("app".to_owned(), k.clone(), format!("v-{tid}-{i}").into_bytes(), None).expect("set");
        if i % 5 == 0 {
          kv_cl
            .set_many(
              "app".to_owned(),
              vec![KvSetEntry { key: format!("t{tid}:b{i}:a"), value: b"ba".to_vec(), ttl_ms: None }, KvSetEntry { key: format!("t{tid}:b{i}:b"), value: b"bb".to_vec(), ttl_ms: None }],
              None,
            )
            .expect("set_many");
          let _ = kv_cl.delete_many("app", &[format!("t{tid}:b{i}:b")]).expect("delete_many");
        }
        if i % 7 == 0 {
          let _ = kv_cl.try_delete("app", &k).expect("try_delete");
        }
      }
    }));
  }
  let (kv_cmp, bar_cmp, done_cl) = (kv.clone(), Arc::clone(&start), Arc::clone(&done));
  let compactor = std::thread::spawn(move || {
    bar_cmp.wait();
    while !done_cl.load(Ordering::Acquire) {
      kv_cmp.compact().expect("concurrent compact");
    }
    kv_cmp.compact().expect("final compact");
  });

  for h in handles {
    h.join().expect("writer thread");
  }
  done.store(true, Ordering::Release);
  compactor.join().expect("compactor thread");

  // Snapshot import also survives compaction + reload.
  let snap_src = KvStore::new();
  snap_src.set("app".to_owned(), "imported_k".to_owned(), b"imported_v".to_vec(), None).expect("snap set");
  let snap = snap_src.export_snapshot().expect("export");
  assert_eq!(kv.import_snapshot(&snap).expect("import_snapshot"), 1);

  let expected_keys = kv.list_keys("app", None);
  let expected: Vec<(String, Vec<u8>)> = expected_keys.iter().map(|k| (k.clone(), kv.get("app", k).expect("present"))).collect();
  drop(kv);

  let reloaded = KvStore::new().with_backend(Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen"))).expect("reload");
  assert_eq!(reloaded.list_keys("app", None), expected_keys, "key set after concurrent compaction reload must match exactly");
  for (k, v) in expected {
    assert_eq!(reloaded.get("app", &k).as_deref(), Some(v.as_slice()), "value mismatch for key {k}");
  }
}

struct BlockingApplyBackend {
  block_next: AtomicBool,
  entered: Arc<std::sync::Barrier>,
  release: Arc<std::sync::Barrier>,
}

impl KvBackend for BlockingApplyBackend {
  fn apply(&self, _mutation: &KvMutation) -> Result<(), String> {
    if self.block_next.swap(false, Ordering::AcqRel) {
      self.entered.wait();
      self.release.wait();
    }
    Ok(())
  }
}

#[test]
fn bucket_readers_are_not_blocked_while_wal_backend_apply_is_in_flight() {
  let entered = Arc::new(std::sync::Barrier::new(2));
  let release = Arc::new(std::sync::Barrier::new(2));
  let backend = Arc::new(BlockingApplyBackend { block_next: AtomicBool::new(false), entered: Arc::clone(&entered), release: Arc::clone(&release) });
  let kv = KvStore::new().with_backend(backend.clone()).expect("attach");
  kv.set("s".to_owned(), "existing".to_owned(), b"val1".to_vec(), None).expect("seed");

  backend.block_next.store(true, Ordering::Release);
  let kv_writer = kv.clone();
  let writer = std::thread::spawn(move || kv_writer.set("s".to_owned(), "inflight".to_owned(), b"val2".to_vec(), None));

  // Wait until writer is actively inside backend.apply().
  entered.wait();
  // Readers must complete immediately without blocking on backend.apply().
  assert_eq!(kv.get("s", "existing").as_deref(), Some(&b"val1"[..]));
  assert!(kv.exists("s", "existing"));
  assert_eq!(kv.list_keys("s", None), vec!["existing".to_owned()]);
  assert_eq!(kv.get("s", "inflight"), None, "uncommitted write must not be visible before backend.apply returns");

  release.wait();
  writer.join().expect("writer join").expect("set inflight");
  assert_eq!(kv.get("s", "inflight").as_deref(), Some(&b"val2"[..]));
}

#[test]
fn large_store_over_32_mib_compacts_into_bounded_chunks_and_reloads_intact() {
  let tmp = TempDir::new("kv-wal-large-chunked");
  let wal_path = tmp.path().join("large.wal");
  let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("open WAL").with_compact_threshold_bytes(u64::MAX).with_compact_threshold_ops(u64::MAX));
  let kv = KvStore::new().with_max_bytes_per_store(64 * 1024 * 1024).with_max_total_bytes(64 * 1024 * 1024).with_backend(wal).expect("attach WAL");

  let entry_count = 36usize;
  let value_len = 1024 * 1024;
  for i in 0..entry_count {
    let mut val = vec![(i as u8).wrapping_mul(7).wrapping_add(1); value_len];
    val[0] = i as u8;
    val[value_len - 1] = (i as u8) ^ 0xA5;
    kv.set("big".to_owned(), format!("k{i:02}"), val, None).expect("set 1MiB entry");
  }
  kv.compact().expect("compact >32MiB store");
  drop(kv);

  // Inspect raw WAL framing to confirm chunking and MAX_WAL_FRAME_BYTES compliance.
  let raw = std::fs::read(&wal_path).expect("read compacted WAL");
  assert_eq!(&raw[..8], b"CKVWAL01");
  let mut offset = 8usize;
  let mut frame_metas = Vec::new();
  while offset < raw.len() {
    let ftype = raw[offset];
    let payload_len = u32::from_le_bytes([raw[offset + 1], raw[offset + 2], raw[offset + 3], raw[offset + 4]]) as usize;
    assert!(payload_len <= 64 * 1024 * 1024, "frame payload_len {payload_len} exceeds MAX_WAL_FRAME_BYTES");
    let payload = &raw[offset + 37..offset + 37 + payload_len];
    assert!(payload.len() >= 8, "multi-chunk snapshot frame must carry 8-byte (chunk_idx, total_chunks) header");
    let chunk_idx = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let total_chunks = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
    frame_metas.push((ftype, chunk_idx, total_chunks));
    offset += 37 + payload_len;
  }
  assert_eq!(offset, raw.len(), "compacted WAL must end cleanly on frame boundary");
  assert!(frame_metas.len() > 1, "expected >32MiB store to compact into multiple bounded frames, got {}", frame_metas.len());
  let total_chunks = frame_metas.len() as u32;
  for (i, &(ftype, chunk_idx, total)) in frame_metas.iter().enumerate() {
    assert_eq!(ftype, 3, "multi-chunk compacted frame {i} must be KV_WAL_FRAME_SNAPSHOT_CHUNK");
    assert_eq!(chunk_idx, i as u32, "chunk_idx must be sequential");
    assert_eq!(total, total_chunks, "total_chunks must match frame count");
  }

  let reloaded = KvStore::new()
    .with_max_bytes_per_store(64 * 1024 * 1024)
    .with_max_total_bytes(64 * 1024 * 1024)
    .with_backend(Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen large WAL")))
    .expect("reload large WAL");
  assert_eq!(reloaded.list_keys("big", None).len(), entry_count);
  for i in 0..entry_count {
    let v = reloaded.get("big", &format!("k{i:02}")).expect("entry present");
    assert_eq!(v.len(), value_len);
    assert_eq!(v[0], i as u8);
    assert_eq!(v[value_len - 1], (i as u8) ^ 0xA5);
  }
}

#[test]
fn wal_fault_hardening_corrupt_header_max_bytes_torn_rollback_delete_errors_and_temp_collision() {
  let tmp = TempDir::new("kv-wal-faults");

  // 1. Corrupt non-empty WAL magic header (<8 bytes and mismatched 8+ bytes) must return Err.
  for (name, bytes) in [("short.wal", &b"BAD!"[..]), ("mismatch.wal", &b"NOTMAGIC123456"[..])] {
    let p = tmp.path().join(name);
    std::fs::write(&p, bytes).expect("write corrupt header");
    let wal = Arc::new(PostcardWalBackend::open(&p).expect("open corrupt file"));
    let err = KvStore::new().with_backend(wal).err().expect("corrupt header must fail load");
    assert!(err.contains("corrupt KV WAL header"), "unexpected err for {name}: {err}");
  }

  // 2. Externally truncated 0-byte WAL re-initializes header cleanly on load.
  let zero_path = tmp.path().join("zero.wal");
  let zero_wal = Arc::new(PostcardWalBackend::open(&zero_path).expect("open zero"));
  OpenOptions::new().write(true).truncate(true).open(&zero_path).expect("truncate to 0");
  let zero_kv = KvStore::new().with_backend(zero_wal).expect("load 0-byte WAL");
  zero_kv.set("s".to_owned(), "k".to_owned(), b"v".to_vec(), None).expect("set after 0-byte init");
  drop(zero_kv);
  let zero_reloaded = KvStore::new().with_backend(Arc::new(PostcardWalBackend::open(&zero_path).expect("reopen"))).expect("reload");
  assert_eq!(zero_reloaded.get("s", "k").as_deref(), Some(&b"v"[..]));

  // 3. load() rejects WAL files exceeding max_wal_bytes.
  let cap_path = tmp.path().join("capped.wal");
  {
    let kv = KvStore::new().with_backend(Arc::new(PostcardWalBackend::open(&cap_path).expect("open"))).expect("attach");
    kv.set("s".to_owned(), "big".to_owned(), vec![b'z'; 512], None).expect("set big");
  }
  let capped_wal = PostcardWalBackend::open(&cap_path).expect("reopen").with_max_wal_bytes(128);
  let cap_err = capped_wal.load().expect_err("WAL over max_wal_bytes must fail");
  assert!(cap_err.contains("exceeds maximum allowed"), "unexpected cap err: {cap_err}");

  // 4. Torn tail frame bytes on disk are truncated on reload so prior & subsequent writes survive.
  let torn_path = tmp.path().join("torn.wal");
  {
    let kv = KvStore::new().with_backend(Arc::new(PostcardWalBackend::open(&torn_path).expect("open torn"))).expect("attach torn");
    kv.set("s".to_owned(), "k1".to_owned(), b"first".to_vec(), None).expect("set k1");
  }
  let len_before = std::fs::metadata(&torn_path).expect("len before").len();
  {
    use std::io::Write;
    let mut f = OpenOptions::new().append(true).open(&torn_path).expect("open torn for append");
    f.write_all(&[1u8; 17]).expect("append torn tail");
  }
  {
    let kv = KvStore::new().with_backend(Arc::new(PostcardWalBackend::open(&torn_path).expect("reopen torn"))).expect("reload torn");
    assert_eq!(std::fs::metadata(&torn_path).expect("len after truncate").len(), len_before, "load must truncate torn tail bytes");
    assert_eq!(kv.get("s", "k1").as_deref(), Some(&b"first"[..]));
    kv.set("s".to_owned(), "k2".to_owned(), b"second".to_vec(), None).expect("set k2 after recovery");
  }
  let torn_reloaded = KvStore::new().with_backend(Arc::new(PostcardWalBackend::open(&torn_path).expect("reopen torn 2"))).expect("reload torn 2");
  assert_eq!(torn_reloaded.get("s", "k1").as_deref(), Some(&b"first"[..]));
  assert_eq!(torn_reloaded.get("s", "k2").as_deref(), Some(&b"second"[..]));

  // 5. try_delete, delete_many, set(ttl=0), and import_snapshot propagate WAL errors without mutating memory.
  let rec = Arc::new(RecordingBackend { initial: KvLoadedState::default(), mutations: Mutex::new(Vec::new()), fail_writes: AtomicBool::new(false) });
  let rec_kv = KvStore::new().with_backend(rec.clone()).expect("attach rec");
  rec_kv.set("s".to_owned(), "k1".to_owned(), b"v1".to_vec(), None).expect("seed k1");
  rec_kv.set("s".to_owned(), "k2".to_owned(), b"v2".to_vec(), None).expect("seed k2");
  let snap_src = KvStore::new();
  snap_src.set("s".to_owned(), "k_imp".to_owned(), b"v_imp".to_vec(), None).expect("seed snap");
  let snap_bytes = snap_src.export_snapshot().expect("export");

  rec.fail_writes.store(true, Ordering::Release);
  assert!(rec_kv.try_delete("s", "k1").expect_err("try_delete must propagate WAL error").contains("injected backend failure"));
  assert_eq!(rec_kv.get("s", "k1").as_deref(), Some(&b"v1"[..]), "failed delete must not remove key from memory");
  assert!(rec_kv.set("s".to_owned(), "k1".to_owned(), Vec::new(), Some(0)).expect_err("set ttl=0 must propagate WAL error").contains("injected backend failure"));
  assert_eq!(rec_kv.get("s", "k1").as_deref(), Some(&b"v1"[..]));
  assert!(rec_kv.delete_many("s", &["k1".to_owned(), "k2".to_owned()]).expect_err("delete_many must propagate WAL error").contains("injected backend failure"));
  assert_eq!(rec_kv.get("s", "k2").as_deref(), Some(&b"v2"[..]));
  assert!(rec_kv.import_snapshot(&snap_bytes).expect_err("import_snapshot must propagate WAL error").contains("injected backend failure"));
  assert_eq!(rec_kv.get("s", "k_imp"), None, "failed snapshot import must not mutate memory");

  // 6. Temp-file create_new(true) refuses to clobber pre-existing temp file.
  let collide_path = tmp.path().join("collide.wal");
  let collide_kv = KvStore::new().with_backend(Arc::new(PostcardWalBackend::open(&collide_path).expect("open collide"))).expect("attach collide");
  collide_kv.set("s".to_owned(), "k".to_owned(), b"v".to_vec(), None).expect("set collide");
  let pre_existing = tmp.path().join(format!(".collide.wal.tmp.{}.1", std::process::id()));
  std::fs::write(&pre_existing, b"DO_NOT_CLOBBER").expect("pre-create temp file");
  let collide_err = collide_kv.compact().expect_err("compact must refuse to clobber existing temp file");
  assert!(collide_err.contains("failed to create KV WAL temp file"), "unexpected collide err: {collide_err}");
  assert_eq!(std::fs::read(&pre_existing).expect("read sentinel"), b"DO_NOT_CLOBBER", "pre-existing temp file must remain untouched");
}

#[test]
fn concurrent_ttl_purge_during_backend_apply_never_underflows_counters() {
  let entered = Arc::new(std::sync::Barrier::new(2));
  let release = Arc::new(std::sync::Barrier::new(2));
  let backend = Arc::new(BlockingApplyBackend { block_next: AtomicBool::new(false), entered: Arc::clone(&entered), release: Arc::clone(&release) });
  // Capacity allows initial s1/k (101B) + s3/stale (85B) = 186B, leaving only 4B headroom.
  let kv = KvStore::new().with_max_total_bytes(190).with_backend(backend.clone()).expect("attach");
  kv.set("s1".to_owned(), "k".to_owned(), vec![b'a'; 100], Some(50)).expect("seed s1/k");
  kv.set("s3".to_owned(), "stale".to_owned(), vec![b'b'; 80], Some(50)).expect("seed s3/stale");
  assert_eq!(kv.total_keys(), 2);
  assert_eq!(kv.total_bytes(), 186);
  assert_eq!(kv.store_bytes("s1"), 101);
  assert_eq!(kv.store_bytes("s3"), 85);

  // Pause the overwrite of s1/k with a much smaller value ("tiny": 1 + 4 = 5B) inside backend.apply().
  // Global total_bytes is already decremented to 186 - 101 + 5 = 90B while s1's bucket still holds the 101B expiring entry.
  backend.block_next.store(true, Ordering::Release);
  let kv_writer = kv.clone();
  let writer = std::thread::spawn(move || kv_writer.set("s1".to_owned(), "k".to_owned(), b"tiny".to_vec(), None));

  // Wait until writer is actively paused inside backend.apply().
  entered.wait();

  // Advance the KV clock past both keys' TTLs while s1/k's backend.apply() is still in flight.
  kv.advance_clock(Duration::from_secs(1));

  // 1. Second store write hits max_total_bytes (90 + 123 = 213 > 190), triggering retry_in_bucket_lazy -> purge_all_expired.
  //    purge_all_expired must skip contended s1 via try_lock (avoiding underflow/deadlock) and reclaim idle s3/stale (85B).
  kv.set("s2".to_owned(), "new".to_owned(), vec![b'c'; 120], None).expect("s2 quota-retry write must reclaim s3 without blocking on s1");

  // 2. Metrics and key scans must complete immediately without blocking on backend.apply() or underflowing counters.
  let keys_during = kv.total_keys();
  let bytes_during = kv.total_bytes();
  assert!(keys_during <= 2, "total_keys must not underflow during paused apply: {keys_during}");
  assert!(bytes_during <= 190, "total_bytes must not underflow during paused apply: {bytes_during}");
  assert_eq!(kv.store_bytes("s1"), 101, "store_bytes on contended bucket must fall back to read lock without mutating");
  assert_eq!(kv.store_bytes("s2"), 123);
  assert_eq!(kv.store_bytes("s3"), 0);
  assert_eq!(kv.list_keys("s1", None), Vec::<String>::new(), "list_keys must skip contended purge and lazily filter expired keys");

  // 3. Snapshot import near global capacity triggers its fallback purge loop across non-target buckets (including contended s1).
  kv.set("s4".to_owned(), "exp4".to_owned(), vec![b'd'; 50], Some(50)).expect("seed s4/exp4");
  kv.advance_clock(Duration::from_secs(1));
  let snap_src = KvStore::new();
  snap_src.set("s5".to_owned(), "imp".to_owned(), vec![b'e'; 40], None).expect("seed snap");
  let snap = snap_src.export_snapshot().expect("export");
  assert_eq!(kv.import_snapshot(&snap).expect("import_snapshot must reclaim s4 and skip contended s1"), 1);

  // Resume backend.apply() and verify exact final counters and subsequent writes.
  release.wait();
  writer.join().expect("writer join").expect("s1/k overwrite");

  assert_eq!(kv.get("s1", "k").as_deref(), Some(&b"tiny"[..]));
  assert_eq!(kv.get("s2", "new").as_deref(), Some(&vec![b'c'; 120][..]));
  assert_eq!(kv.get("s3", "stale"), None);
  assert_eq!(kv.get("s4", "exp4"), None);
  assert_eq!(kv.get("s5", "imp").as_deref(), Some(&vec![b'e'; 40][..]));
  assert_eq!(kv.store_bytes("s1"), 5);
  assert_eq!(kv.store_bytes("s2"), 123);
  assert_eq!(kv.store_bytes("s3"), 0);
  assert_eq!(kv.store_bytes("s4"), 0);
  assert_eq!(kv.store_bytes("s5"), 43);
  assert_eq!(kv.total_keys(), 3);
  assert_eq!(kv.total_bytes(), 171);

  // Subsequent writes must succeed cleanly with exact delta accounting.
  kv.set("s1".to_owned(), "after".to_owned(), b"ok".to_vec(), None).expect("post-resume write");
  assert_eq!(kv.store_bytes("s1"), 12);
  assert_eq!(kv.total_keys(), 4);
  assert_eq!(kv.total_bytes(), 178);
}

struct YieldingBackend;

impl KvBackend for YieldingBackend {
  fn apply(&self, _mutation: &KvMutation) -> Result<(), String> {
    std::thread::yield_now();
    Ok(())
  }
}

#[test]
fn two_store_quota_retry_stress_with_active_ttl_never_deadlocks_or_underflows() {
  const MAX_TOTAL_BYTES: usize = 256;
  let kv = KvStore::new().with_max_total_bytes(MAX_TOTAL_BYTES).with_backend(Arc::new(YieldingBackend)).expect("attach");
  let start = Arc::new(std::sync::Barrier::new(4));
  let done = Arc::new(AtomicBool::new(false));

  let mut writers = Vec::new();
  for (tid, store_name) in [(0usize, "store_a"), (1usize, "store_b")] {
    let (kv_w, bar) = (kv.clone(), Arc::clone(&start));
    writers.push(std::thread::spawn(move || {
      bar.wait();
      for i in 0..200usize {
        let key = format!("k{}", i % 6);
        let val_len = 8 + ((i * 19 + tid * 7) % 64);
        let ttl = Some(15 + ((i as u64) % 25));
        let _ = kv_w.set(store_name.to_owned(), key.clone(), vec![b'x'; val_len], ttl);
        if i % 4 == 0 {
          let _ = kv_w.set_many(
            store_name.to_owned(),
            vec![KvSetEntry { key: format!("m{}:0", i % 3), value: vec![b'm'; 24], ttl_ms: Some(20) }, KvSetEntry { key: format!("m{}:1", i % 3), value: vec![b'n'; 12], ttl_ms: Some(20) }],
            None,
          );
        }
        if i % 5 == 0 {
          let _ = kv_w.increment(store_name.to_owned(), "ctr".to_owned(), 1, Some(20));
        }
        if i % 7 == 0 {
          let cur_ver = kv_w.get_versioned(store_name, &key).map(|v| v.version);
          let _ = kv_w.compare_and_swap(store_name.to_owned(), key, cur_ver, vec![b'c'; 10], Some(20));
        }
      }
    }));
  }

  let (kv_clk, bar_clk, done_clk) = (kv.clone(), Arc::clone(&start), Arc::clone(&done));
  let clock_and_purge = std::thread::spawn(move || {
    let snap_src = KvStore::new();
    snap_src.set("store_c".to_owned(), "snap".to_owned(), vec![b's'; 32], Some(20)).expect("seed snap");
    let snap = snap_src.export_snapshot().expect("export");
    bar_clk.wait();
    while !done_clk.load(Ordering::Acquire) {
      kv_clk.advance_clock(Duration::from_millis(10));
      let _ = kv_clk.total_keys();
      let _ = kv_clk.total_bytes();
      let _ = kv_clk.store_bytes("store_a");
      let _ = kv_clk.store_bytes("store_b");
      let _ = kv_clk.list_keys("store_a", None);
      let _ = kv_clk.list_keys("store_b", None);
      let _ = kv_clk.import_snapshot(&snap);
      std::thread::yield_now();
    }
  });

  let (kv_chk, bar_chk, done_chk) = (kv.clone(), Arc::clone(&start), Arc::clone(&done));
  let invariant_checker = std::thread::spawn(move || {
    bar_chk.wait();
    while !done_chk.load(Ordering::Acquire) {
      let tb = kv_chk.total_bytes();
      assert!(tb <= MAX_TOTAL_BYTES, "total_bytes underflowed or exceeded quota: {tb} > {MAX_TOTAL_BYTES}");
      let sa = kv_chk.store_bytes("store_a");
      let sb = kv_chk.store_bytes("store_b");
      assert!(sa <= MAX_TOTAL_BYTES, "store_a bytes underflowed: {sa}");
      assert!(sb <= MAX_TOTAL_BYTES, "store_b bytes underflowed: {sb}");
      std::thread::yield_now();
    }
  });

  for w in writers {
    w.join().expect("writer thread");
  }
  done.store(true, Ordering::Release);
  clock_and_purge.join().expect("clock_and_purge thread");
  invariant_checker.join().expect("invariant_checker thread");

  // Advance clock past all TTLs and verify zero leaked keys or bytes.
  kv.advance_clock(Duration::from_secs(10));
  assert_eq!(kv.total_keys(), 0, "all expired keys must be reclaimed");
  assert_eq!(kv.total_bytes(), 0, "total_bytes must return to 0 with no underflow or leak");
  assert_eq!(kv.store_bytes("store_a"), 0);
  assert_eq!(kv.store_bytes("store_b"), 0);
  assert_eq!(kv.store_bytes("store_c"), 0);

  kv.set("store_a".to_owned(), "final".to_owned(), b"clean".to_vec(), None).expect("post-stress write");
  assert_eq!(kv.total_keys(), 1);
  assert_eq!(kv.total_bytes(), 10);
  assert_eq!(kv.store_bytes("store_a"), 10);
}

#[test]
fn wal_live_data_above_threshold_does_not_compact_on_every_write() {
  let tmp = TempDir::new("kv-wal-no-storm");
  let wal_path = tmp.path().join("kv.wal");
  // Threshold of 2 KiB; live dataset will be ~4 KiB (> threshold).
  let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("open WAL").with_compact_threshold_bytes(2048).with_compact_threshold_ops(10_000));
  let kv = KvStore::new().with_backend(wal.clone()).expect("attach WAL");

  kv.set("app".to_owned(), "big".to_owned(), vec![b'A'; 4096], None).expect("seed big value");
  // Initial big write (> 2 KiB) triggered auto-compaction, leaving a compacted WAL > 4 KiB.
  let compacted_len = std::fs::metadata(&wal_path).expect("stat compacted wal").len();
  assert!(compacted_len > 4096, "compacted WAL should exceed compact_threshold_bytes (2048): {compacted_len}");
  assert!(!wal.needs_compaction(), "needs_compaction must be cleared after compaction");

  // Perform several small writes (< 2 KiB total); WAL file should grow monotonically without re-compacting.
  let mut prev_len = compacted_len;
  for i in 0..5 {
    kv.set("app".to_owned(), format!("k{i}"), b"small".to_vec(), None).expect("small write");
    let cur_len = std::fs::metadata(&wal_path).expect("stat after small write").len();
    assert!(cur_len > prev_len, "write {i} should append without triggering compaction (prev={prev_len}, cur={cur_len})");
    assert!(!wal.needs_compaction(), "write {i} must not trigger compaction");
    prev_len = cur_len;
  }

  // Now append > 2 KiB of new mutations; compaction should trigger once threshold is reached.
  kv.set("app".to_owned(), "trigger".to_owned(), vec![b'B'; 2500], None).expect("trigger write");
  let post_compact_len = std::fs::metadata(&wal_path).expect("stat post compact").len();
  // After compaction, the 5 small writes + trigger + big are folded into a single snapshot (smaller than prev_len + 2500 + overhead).
  assert!(!wal.needs_compaction(), "auto-compaction should have run and cleared needs_compaction");
  assert!(post_compact_len < prev_len + 2500, "compaction should have rewritten WAL (prev={prev_len}, post={post_compact_len})");
}

#[test]
fn wal_reload_preserves_bytes_since_compact_accounting() {
  let tmp = TempDir::new("kv-wal-reload-bytes");
  let wal_path = tmp.path().join("kv.wal");
  // Seed > 4 KiB live data, compact, then append ~1 KiB of mutations.
  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("open WAL").with_compact_threshold_bytes(2048).with_compact_threshold_ops(10_000));
    let kv = KvStore::new().with_backend(wal).expect("attach WAL");
    kv.set("app".to_owned(), "big".to_owned(), vec![b'Z'; 4096], None).expect("seed big");
    kv.set("app".to_owned(), "delta1".to_owned(), vec![b'd'; 1000], None).expect("delta1");
  }
  let len_before_reload = std::fs::metadata(&wal_path).expect("stat before reload").len();

  // Reload with the same 2 KiB threshold.
  let wal2 = Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen WAL").with_compact_threshold_bytes(2048).with_compact_threshold_ops(10_000));
  let kv2 = KvStore::new().with_backend(wal2.clone()).expect("attach WAL 2");
  assert_eq!(kv2.get("app", "big").expect("big").len(), 4096);
  assert_eq!(kv2.get("app", "delta1").expect("delta1").len(), 1000);

  // A small 100-byte write brings bytes_since_compact to ~1.2 KiB (< 2 KiB): must NOT compact yet.
  kv2.set("app".to_owned(), "delta2".to_owned(), vec![b'e'; 100], None).expect("delta2");
  let len_after_delta2 = std::fs::metadata(&wal_path).expect("stat after delta2").len();
  assert!(len_after_delta2 > len_before_reload, "small write after reload must append, not compact");
  assert!(!wal2.needs_compaction());

  // Another 1100-byte write pushes bytes_since_compact over 2 KiB: MUST compact now.
  kv2.set("app".to_owned(), "delta3".to_owned(), vec![b'f'; 1100], None).expect("delta3");
  let len_after_delta3 = std::fs::metadata(&wal_path).expect("stat after delta3").len();
  assert!(!wal2.needs_compaction(), "compaction should have run after exceeding remaining byte budget");
  // Verify snapshot was rewritten cleanly by checking that all keys survive a fresh reload.
  let wal3 = Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen WAL 3"));
  let kv3 = KvStore::new().with_backend(wal3).expect("attach WAL 3");
  assert_eq!(kv3.get("app", "delta1").expect("d1").len(), 1000);
  assert_eq!(kv3.get("app", "delta2").expect("d2").len(), 100);
  assert_eq!(kv3.get("app", "delta3").expect("d3").len(), 1100);
  assert!(len_after_delta3 < len_after_delta2 + 1100, "WAL should be compacted (before={len_after_delta2}, after={len_after_delta3})");
}

#[test]
fn wal_concurrent_deltas_during_compaction_accounted_in_bytes_since_compact() {
  let tmp = TempDir::new("kv-wal-concurrent-delta-bytes");
  let wal_path = tmp.path().join("kv.wal");
  let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("open WAL").with_compact_threshold_bytes(2048).with_compact_threshold_ops(10_000));

  // Seed initial state > threshold so file_bytes > 2048.
  let seed = KvMutation::Put { store: "app".to_owned(), key: "base".to_owned(), value: vec![b'X'; 4096], expires_at_unix_ms: None, version: 1 };
  wal.apply(&seed).expect("apply seed");
  let initial_state = KvLoadedState {
    entries: vec![KvLoadedEntry { store: "app".to_owned(), key: "base".to_owned(), value: vec![b'X'; 4096], expires_at_unix_ms: None, version: 1 }],
    store_versions: vec![("app".to_owned(), 1)],
  };

  // Case 1: Concurrent delta (~1200 bytes < 2048) applied during compact_live.
  let wal_ref = Arc::clone(&wal);
  wal
    .compact_live(&mut || {
      let delta = KvMutation::Put { store: "app".to_owned(), key: "d1".to_owned(), value: vec![b'D'; 1200], expires_at_unix_ms: None, version: 2 };
      wal_ref.apply(&delta).expect("concurrent delta 1");
      initial_state.clone()
    })
    .expect("compact_live case 1");
  assert!(!wal.needs_compaction(), "1200-byte concurrent delta is below 2048-byte threshold");

  // Applying a small 100-byte mutation keeps bytes_since_compact (~1400) < 2048.
  let small = KvMutation::Put { store: "app".to_owned(), key: "d2".to_owned(), value: vec![b'S'; 100], expires_at_unix_ms: None, version: 3 };
  wal.apply(&small).expect("small delta");
  assert!(!wal.needs_compaction(), "1200 + 100 bytes must remain below 2048-byte threshold");

  // Applying another 900-byte mutation crosses 2048 bytes_since_compact -> triggers needs_compaction.
  let cross = KvMutation::Put { store: "app".to_owned(), key: "d3".to_owned(), value: vec![b'C'; 900], expires_at_unix_ms: None, version: 4 };
  wal.apply(&cross).expect("crossing delta");
  assert!(wal.needs_compaction(), "concurrent delta bytes + subsequent writes must trigger needs_compaction");

  // Case 2: Concurrent delta (>= 2048 bytes) during compact_live sets needs_compaction immediately.
  let wal_ref2 = Arc::clone(&wal);
  wal
    .compact_live(&mut || {
      let big_delta = KvMutation::Put { store: "app".to_owned(), key: "d4".to_owned(), value: vec![b'M'; 2200], expires_at_unix_ms: None, version: 5 };
      wal_ref2.apply(&big_delta).expect("concurrent big delta");
      initial_state.clone()
    })
    .expect("compact_live case 2");
  assert!(wal.needs_compaction(), "concurrent delta exceeding threshold during compaction must set needs_compaction");
}

#[test]
fn in_memory_concurrent_cross_bucket_import_snapshot_quota_pressure_never_deadlocks() {
  use std::sync::Barrier;

  // Default in-memory KvStore::new() with NO backend: exercises try_purge_bucket under concurrent
  // cross-bucket import_snapshot quota pressure without ABBA lock inversion.
  let build_snap = |store: &str, prefix: &str| {
    let seed = KvStore::new();
    for i in 0..4usize {
      seed.set(store.to_owned(), format!("{prefix}-{i}"), vec![b'v'; 32], Some(1)).unwrap();
    }
    seed.export_snapshot().unwrap()
  };
  let snap_a = Arc::new(build_snap("bucket_a", "a"));
  let snap_b = Arc::new(build_snap("bucket_b", "b"));

  let kv = KvStore::new().with_max_keys_per_store(8).with_max_bytes_per_store(512).with_max_total_keys(8).with_max_total_bytes(512);
  let barrier = Arc::new(Barrier::new(4));
  let mut handles = Vec::new();
  for tid in 0..4usize {
    let kv = kv.clone();
    let barrier = Arc::clone(&barrier);
    let (store, snap) = if tid % 2 == 0 { ("bucket_a", Arc::clone(&snap_a)) } else { ("bucket_b", Arc::clone(&snap_b)) };
    handles.push(std::thread::spawn(move || {
      barrier.wait();
      for iter in 0..60usize {
        let _ = kv.import_snapshot(&snap);
        let _ = kv.set(store.to_owned(), format!("s-{tid}-{iter}"), vec![b'x'; 24], Some(1));
        let _ = kv.get(store, &format!("s-{tid}-{iter}"));
      }
    }));
  }
  for h in handles {
    h.join().expect("worker thread must not panic or deadlock");
  }
  // Verify accounting invariants: deleting all remaining keys returns counters to exact zero.
  for store in ["bucket_a", "bucket_b"] {
    for key in kv.list_keys(store, None) {
      let _ = kv.delete(store, &key);
    }
  }
  kv.set("bucket_a".to_owned(), "final".to_owned(), b"ok".to_vec(), None).expect("post-stress set must succeed");
  assert_eq!(kv.get("bucket_a", "final").as_deref(), Some(b"ok".as_slice()));
}

#[test]
fn import_snapshot_quota_retry_with_concurrent_reads_writes_and_new_store_creation_never_deadlocks() {
  use std::sync::Barrier;

  let seed = KvStore::new();
  for i in 0..4usize {
    seed.set("target_store".to_owned(), format!("k-{i}"), vec![b'v'; 32], Some(50)).unwrap();
  }
  let snap = Arc::new(seed.export_snapshot().unwrap());

  let kv = KvStore::new().with_max_keys_per_store(8).with_max_bytes_per_store(1024).with_max_total_keys(8).with_max_total_bytes(1024);
  for i in 0..6usize {
    kv.set("other_store".to_owned(), format!("exp-{i}"), vec![b'e'; 32], Some(10)).unwrap();
  }
  kv.advance_clock(Duration::from_millis(15));

  let barrier = Arc::new(Barrier::new(4));
  let kv_import = kv.clone();
  let b_import = Arc::clone(&barrier);
  let snap_import = Arc::clone(&snap);
  let importer = std::thread::spawn(move || {
    b_import.wait();
    for _ in 0..120usize {
      let _ = kv_import.import_snapshot(&snap_import);
    }
  });

  let kv_rw = kv.clone();
  let b_rw = Arc::clone(&barrier);
  let target_rw = std::thread::spawn(move || {
    let keys: Vec<String> = (0..4usize).map(|i| format!("k-{i}")).collect();
    b_rw.wait();
    for iter in 0..120usize {
      let _ = kv_rw.get("target_store", "k-0");
      let _ = kv_rw.get_many_bounded("target_store", &keys, 4096);
      let _ = kv_rw.list_keys("target_store", None);
      let wkey = format!("w-{iter}");
      let _ = kv_rw.set("target_store".to_owned(), wkey.clone(), vec![b'w'; 24], Some(10));
      let _ = kv_rw.delete("target_store", &wkey);
    }
  });

  let kv_new = kv.clone();
  let b_new = Arc::clone(&barrier);
  let store_creator = std::thread::spawn(move || {
    b_new.wait();
    for iter in 0..120usize {
      let _ = kv_new.set(format!("dyn_store_{iter}"), "k".to_owned(), vec![b'n'; 16], Some(10));
    }
  });

  let kv_clk = kv.clone();
  let b_clk = Arc::clone(&barrier);
  let clock_driver = std::thread::spawn(move || {
    b_clk.wait();
    for iter in 0..120usize {
      let _ = kv_clk.set("other_store".to_owned(), format!("o-{iter}"), vec![b'o'; 32], Some(10));
      kv_clk.advance_clock(Duration::from_millis(15));
    }
  });

  importer.join().expect("importer thread must not panic or deadlock");
  target_rw.join().expect("target reader/writer thread must not panic or deadlock");
  store_creator.join().expect("new-store creator thread must not panic or deadlock");
  clock_driver.join().expect("clock driver thread must not panic or deadlock");

  // Advance clock past all TTLs and verify exact zero-counter cleanup with no accounting drift.
  kv.advance_clock(Duration::from_secs(10));
  assert_eq!(kv.total_keys(), 0, "all expired keys must be reclaimed");
  assert_eq!(kv.total_bytes(), 0, "total_bytes must return to 0 with no leak or underflow");
  assert_eq!(kv.store_bytes("target_store"), 0);
  assert_eq!(kv.store_bytes("other_store"), 0);

  kv.set("target_store".to_owned(), "final".to_owned(), b"ok".to_vec(), None).expect("post-stress set must succeed");
  assert_eq!(kv.total_keys(), 1);
  assert_eq!(kv.total_bytes(), 7);
  assert_eq!(kv.store_bytes("target_store"), 7);
  assert!(kv.delete("target_store", "final"));
  assert_eq!(kv.total_keys(), 0);
  assert_eq!(kv.total_bytes(), 0);
}

#[cfg(feature = "bridges")]
#[tokio::test]
async fn kv_rpc_backed_write_offloads_off_tokio_worker_and_respects_timeout() {
  use crate::common::GatedKvBackend;
  use cordis_package_wasm::bridges::kv_rpc_service;
  use cordis_package_wasm::wire::services::kv::{KvGetRequest as GetRequest, KvGetResponse as GetResponse, KvSetRequest as SetRequest};
  use cordis_package_wasm::{WasmRpcCallerContext, encode_postcard};

  let backend = Arc::new(GatedKvBackend::new());
  let kv = KvStore::new().with_store_backend("backed", backend.clone()).expect("attach backed store");
  let svc = kv_rpc_service(kv);
  let caller = WasmRpcCallerContext::host();

  let svc_write = svc.clone();
  let caller_write = caller.clone();
  let write_task = tokio::spawn(async move {
    let payload = encode_postcard(&SetRequest { store: "backed".into(), key: "k1".into(), value: b"v1".to_vec() }).unwrap();
    svc_write.call_with_context(&caller_write, "set", payload).await
  });

  // Wait on a blocking thread until KvBackend::apply is entered.
  let backend_wait = Arc::clone(&backend);
  tokio::task::spawn_blocking(move || backend_wait.wait_entered()).await.unwrap();

  // While the backed write is blocked in spawn_blocking, Tokio worker remains responsive:
  // 1) An unbacked store write + read completes immediately.
  let unbacked_set = encode_postcard(&SetRequest { store: "mem".into(), key: "fast".into(), value: b"yes".to_vec() }).unwrap();
  svc.call_with_context(&caller, "set", unbacked_set).await.expect("unbacked set must not block");
  let unbacked_get = encode_postcard(&GetRequest { store: "mem".into(), key: "fast".into() }).unwrap();
  let raw = svc.call_with_context(&caller, "get", unbacked_get).await.expect("unbacked get");
  let resp: GetResponse = cordis_package_wasm::decode_postcard(&raw).unwrap();
  assert_eq!(resp.value.as_deref(), Some(b"yes".as_slice()));

  // 2) Concurrent Tokio timer ticks without starvation.
  tokio::time::timeout(Duration::from_secs(2), async {
    for _ in 0..8 {
      tokio::task::yield_now().await;
    }
  })
  .await
  .expect("Tokio worker must not be starved by backed KV write");

  // 3) A second backed write wrapped in a short timeout times out cleanly while backend is blocked.
  let stalled_payload = encode_postcard(&SetRequest { store: "backed".into(), key: "k2".into(), value: b"v2".to_vec() }).unwrap();
  let timed_out = tokio::time::timeout(Duration::from_millis(20), svc.call_with_context(&caller, "set", stalled_payload)).await;
  let _: tokio::time::error::Elapsed = timed_out.expect_err("stalled backed KV RPC write must respect caller timeout");

  // Release backend and verify the first write finishes cleanly.
  backend.release_all();
  write_task.await.unwrap().expect("backed set must succeed after release");
  let get_backed = encode_postcard(&GetRequest { store: "backed".into(), key: "k1".into() }).unwrap();
  let raw_backed = svc.call_with_context(&caller, "get", get_backed).await.unwrap();
  let resp_backed: GetResponse = cordis_package_wasm::decode_postcard(&raw_backed).unwrap();
  assert_eq!(resp_backed.value.as_deref(), Some(b"v1".as_slice()));
}

#[test]
fn wal_auto_compaction_single_flight_delta_cap_and_failure_backoff() {
  use std::sync::{
    Barrier,
    atomic::{AtomicUsize, Ordering},
  };

  // Part 1: N concurrent writers crossing compaction threshold execute only 1 compaction.
  struct CountingCompactBackend {
    inner: Arc<PostcardWalBackend>,
    compactions: AtomicUsize,
  }
  impl KvBackend for CountingCompactBackend {
    fn load(&self) -> Result<KvLoadedState, String> {
      self.inner.load()
    }
    fn apply(&self, mutation: &KvMutation) -> Result<(), String> {
      self.inner.apply(mutation)
    }
    fn needs_compaction(&self) -> bool {
      self.inner.needs_compaction()
    }
    fn try_begin_auto_compact(&self) -> bool {
      self.inner.try_begin_auto_compact()
    }
    fn finish_auto_compact(&self) {
      self.inner.finish_auto_compact();
    }
    fn compact_live(&self, snapshot: &mut dyn FnMut() -> KvLoadedState) -> Result<(), String> {
      self.compactions.fetch_add(1, Ordering::AcqRel);
      self.inner.compact_live(snapshot)
    }
    fn compact_live_if_needed(&self, snapshot: &mut dyn FnMut() -> KvLoadedState) -> Result<(), String> {
      let mut counted = || {
        self.compactions.fetch_add(1, Ordering::AcqRel);
        snapshot()
      };
      self.inner.compact_live_if_needed(&mut counted)
    }
  }

  let tmp1 = TempDir::new("kv-wal-single-flight");
  let wal1 = Arc::new(PostcardWalBackend::open(tmp1.path().join("kv.wal")).unwrap().with_compact_threshold_ops(8).with_compact_threshold_bytes(u64::MAX));
  let counting = Arc::new(CountingCompactBackend { inner: wal1, compactions: AtomicUsize::new(0) });
  let kv1 = KvStore::new().with_backend(counting.clone()).unwrap();
  let barrier = Arc::new(Barrier::new(8));
  let mut threads = Vec::new();
  for i in 0..8usize {
    let kv = kv1.clone();
    let b = Arc::clone(&barrier);
    threads.push(std::thread::spawn(move || {
      b.wait();
      kv.set("app".into(), format!("k{i}"), vec![b'a'; 16], None).unwrap();
    }));
  }
  for t in threads {
    t.join().unwrap();
  }
  assert_eq!(counting.compactions.load(Ordering::Acquire), 1, "8 concurrent writers crossing ops threshold=8 must trigger exactly 1 compaction");

  // Part 2: Strict byte cap on compaction_deltas aborts compaction cleanly without data loss.
  let tmp2 = TempDir::new("kv-wal-delta-cap");
  let wal2_path = tmp2.path().join("kv.wal");
  let wal2 = Arc::new(PostcardWalBackend::open(&wal2_path).unwrap().with_max_compaction_delta_bytes(64));
  wal2.apply(&KvMutation::Put { store: "app".into(), key: "base".into(), value: vec![b'B'; 64], expires_at_unix_ms: None, version: 1 }).unwrap();
  let snap =
    KvLoadedState { entries: vec![KvLoadedEntry { store: "app".into(), key: "base".into(), value: vec![b'B'; 64], expires_at_unix_ms: None, version: 1 }], store_versions: vec![("app".into(), 1)] };
  let wal2_ref = Arc::clone(&wal2);
  let err = wal2
    .compact_live(&mut || {
      // Write > 64 bytes while compaction is capturing deltas -> exceeds cap and aborts compaction.
      wal2_ref.apply(&KvMutation::Put { store: "app".into(), key: "overflow".into(), value: vec![b'Z'; 128], expires_at_unix_ms: None, version: 2 }).unwrap();
      snap.clone()
    })
    .unwrap_err();
  assert!(err.contains("exceeded byte cap"), "expected delta byte cap error, got: {err}");
  // Both base and overflow mutations remain intact on disk.
  let reopened = PostcardWalBackend::open(&wal2_path).unwrap().load().unwrap();
  assert!(reopened.entries.iter().any(|e| e.key == "base"));
  assert!(reopened.entries.iter().any(|e| e.key == "overflow"));

  // Part 3: Compaction failure triggers exponential backoff cooldown while explicit KvStore::compact() runs immediately.
  // Placing a colliding directory at the deterministic temp path `.{file_name}.tmp.{pid}.{seq}` causes
  // create_new(true) temp-file creation to fail reliably under both root and non-root UIDs.
  let tmp3 = TempDir::new("kv-wal-backoff");
  let wal3_path = tmp3.path().join("kv.wal");
  let wal3 = Arc::new(PostcardWalBackend::open(&wal3_path).unwrap().with_compact_threshold_ops(1).with_compact_threshold_bytes(1));
  let kv3 = KvStore::new().with_backend(wal3.clone()).unwrap();
  {
    let wal3_fail = Arc::new(PostcardWalBackend::open(&wal3_path).unwrap().with_compact_threshold_ops(1).with_compact_threshold_bytes(1));
    wal3_fail.apply(&KvMutation::Put { store: "app".into(), key: "k1".into(), value: b"v1".to_vec(), expires_at_unix_ms: None, version: 1 }).unwrap();
    assert!(wal3_fail.needs_compaction());
    let collide_path = tmp3.path().join(format!(".kv.wal.tmp.{}.1", std::process::id()));
    std::fs::create_dir(&collide_path).unwrap();
    let fail_err = wal3_fail.compact_live(&mut || KvLoadedState::default()).expect_err("compaction with colliding temp path must fail");
    let _ = std::fs::remove_dir(&collide_path);
    assert!(fail_err.contains("failed to create KV WAL temp file"), "unexpected compaction error: {fail_err}");
    // Immediately after failure, needs_compaction() must return false due to exponential backoff cooldown.
    assert!(!wal3_fail.needs_compaction(), "needs_compaction must be suppressed during exponential backoff cooldown");
    // Explicit KvStore::compact() must still run immediately and succeed on the next sequence number.
    let kv_explicit = KvStore::new().with_backend(wal3_fail.clone()).unwrap();
    kv_explicit.compact().expect("explicit KvStore::compact() must bypass auto-compaction backoff");
  }
  let _ = kv3;
}

#[test]
fn multi_chunk_wal_snapshot_rejects_truncation_corruption_missing_and_out_of_order_without_truncating_disk() {
  let tmp = TempDir::new("kv-wal-multichunk-crash");
  let src_path = tmp.path().join("src.wal");
  let wal = Arc::new(PostcardWalBackend::open(&src_path).unwrap().with_compact_threshold_bytes(u64::MAX).with_compact_threshold_ops(u64::MAX));
  let kv = KvStore::new().with_max_bytes_per_store(32 * 1024 * 1024).with_max_total_bytes(32 * 1024 * 1024).with_backend(wal).unwrap();
  // > 4 MiB so compaction emits multiple KV_WAL_FRAME_SNAPSHOT_CHUNK frames.
  for i in 0..7usize {
    kv.set("s".to_owned(), format!("k{i}"), vec![(i as u8) + 1; 1024 * 1024], None).unwrap();
  }
  kv.compact().unwrap();
  drop(kv);

  let raw = std::fs::read(&src_path).unwrap();
  let mut frames: Vec<Vec<u8>> = Vec::new();
  let mut offset = 8usize;
  while offset < raw.len() {
    let payload_len = u32::from_le_bytes([raw[offset + 1], raw[offset + 2], raw[offset + 3], raw[offset + 4]]) as usize;
    let end = offset + 37 + payload_len;
    frames.push(raw[offset..end].to_vec());
    offset = end;
  }
  assert!(frames.len() >= 2, "expected >= 2 snapshot chunks, got {}", frames.len());

  let build_wal = |chunks: &[&[u8]]| -> Vec<u8> {
    let mut out = b"CKVWAL01".to_vec();
    for c in chunks {
      out.extend_from_slice(c);
    }
    out
  };

  // Case 1: Truncated continuation chunk (cut off last 128 bytes).
  let mut truncated = raw.clone();
  truncated.truncate(truncated.len() - 128);

  // Case 2: Corrupted chunk checksum (flip a byte in the second chunk's payload).
  let mut corrupted = raw.clone();
  let last_idx = corrupted.len() - 1;
  corrupted[last_idx] ^= 0xFF;

  // Case 3: Missing trailing chunk (drop the final chunk).
  let missing_refs: Vec<&[u8]> = frames[..frames.len() - 1].iter().map(Vec::as_slice).collect();
  let missing_trailing = build_wal(&missing_refs);

  // Case 4: Out-of-order chunks (swap chunk 0 and chunk 1).
  let mut swapped_refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
  swapped_refs.swap(0, 1);
  let out_of_order = build_wal(&swapped_refs);

  // Case 5: Orphaned non-zero chunk (only chunk 1).
  let orphaned = build_wal(&[frames[1].as_slice()]);

  for (name, bytes) in [("truncated.wal", truncated), ("corrupted.wal", corrupted), ("missing_trailing.wal", missing_trailing), ("out_of_order.wal", out_of_order), ("orphaned.wal", orphaned)] {
    let path = tmp.path().join(name);
    std::fs::write(&path, &bytes).unwrap();
    let backend = PostcardWalBackend::open(&path).unwrap();
    let err = backend.load().expect_err(&format!("{name} must fail load"));
    assert!(err.contains("corrupt KV WAL"), "{name}: unexpected error: {err}");
    assert_eq!(std::fs::read(&path).unwrap(), bytes, "{name}: load() must NOT truncate or modify WAL bytes on disk");
  }
}

#[test]
fn wal_compaction_handle_swap_persists_post_compact_writes_and_preserves_handle_on_pre_rename_failure() {
  let tmp = TempDir::new("kv-wal-handle-swap");
  let wal_path = tmp.path().join("swap.wal");
  let wal = Arc::new(PostcardWalBackend::open(&wal_path).unwrap().with_compact_threshold_ops(2).with_compact_threshold_bytes(u64::MAX));
  let kv = KvStore::new().with_backend(wal.clone()).unwrap();

  // Manual compaction + post-compaction writes persist across restart.
  kv.set("app".to_owned(), "before_manual".to_owned(), b"v1".to_vec(), None).unwrap();
  kv.compact().unwrap();
  kv.set("app".to_owned(), "after_manual".to_owned(), b"v2".to_vec(), None).unwrap();

  // Trigger auto-compaction (threshold = 2 ops) + post-auto-compaction write.
  kv.set("app".to_owned(), "trigger_auto".to_owned(), b"v3".to_vec(), None).unwrap();
  kv.set("app".to_owned(), "after_auto".to_owned(), b"v4".to_vec(), None).unwrap();

  // Pre-rename compaction failure via deterministic temp-path collision (seq=3 after 1 manual + 1 auto)
  // must leave original WAL handle intact under both root and non-root UIDs.
  {
    let collide_path = tmp.path().join(format!(".swap.wal.tmp.{}.3", std::process::id()));
    std::fs::create_dir(&collide_path).unwrap();
    let compact_err = kv.compact().expect_err("pre-rename compaction with colliding temp path must fail");
    let _ = std::fs::remove_dir(&collide_path);
    assert!(compact_err.contains("failed to create KV WAL temp file"), "unexpected compaction error: {compact_err}");
  }
  kv.set("app".to_owned(), "after_failed_compact".to_owned(), b"v5".to_vec(), None).unwrap();
  drop(kv);

  let reloaded = KvStore::new().with_backend(Arc::new(PostcardWalBackend::open(&wal_path).unwrap())).unwrap();
  for (k, v) in [("before_manual", &b"v1"[..]), ("after_manual", &b"v2"[..]), ("trigger_auto", &b"v3"[..]), ("after_auto", &b"v4"[..]), ("after_failed_compact", &b"v5"[..])] {
    assert_eq!(reloaded.get("app", k).as_deref(), Some(v), "key {k} must persist on active WAL inode");
  }
}

#[test]
fn shared_backend_compaction_preserves_all_routed_stores_manual_auto_and_default() {
  let tmp = TempDir::new("kv-wal-shared-backend");

  // 1. Two per_store registrations sharing one PostcardWalBackend survive manual & auto compaction.
  let shared_path = tmp.path().join("shared.wal");
  let shared_wal: Arc<dyn KvBackend> = Arc::new(PostcardWalBackend::open(&shared_path).unwrap().with_compact_threshold_ops(3).with_compact_threshold_bytes(u64::MAX));
  let kv = KvStore::new().with_store_backend("store_a", Arc::clone(&shared_wal)).unwrap().with_store_backend("store_b", Arc::clone(&shared_wal)).unwrap();
  kv.set("store_a".to_owned(), "ka".to_owned(), b"va1".to_vec(), None).unwrap();
  kv.set("store_b".to_owned(), "kb".to_owned(), b"vb1".to_vec(), None).unwrap();
  // Manual compaction must preserve both stores.
  kv.compact().unwrap();
  // Trigger auto-compaction solely via writes to store_a (threshold = 3 ops).
  kv.set("store_a".to_owned(), "ka2".to_owned(), b"va2".to_vec(), None).unwrap();
  kv.set("store_a".to_owned(), "ka3".to_owned(), b"va3".to_vec(), None).unwrap();
  kv.set("store_a".to_owned(), "ka4".to_owned(), b"va4".to_vec(), None).unwrap();
  drop(kv);

  let reloaded_wal: Arc<dyn KvBackend> = Arc::new(PostcardWalBackend::open(&shared_path).unwrap());
  let reloaded = KvStore::new().with_store_backend("store_a", Arc::clone(&reloaded_wal)).unwrap().with_store_backend("store_b", Arc::clone(&reloaded_wal)).unwrap();
  assert_eq!(reloaded.get("store_a", "ka").as_deref(), Some(&b"va1"[..]));
  assert_eq!(reloaded.get("store_a", "ka4").as_deref(), Some(&b"va4"[..]));
  assert_eq!(reloaded.get("store_b", "kb").as_deref(), Some(&b"vb1"[..]));

  // 2. Backend registered as BOTH default_backend and per_store alongside an isolated store backend.
  let def_path = tmp.path().join("default_and_explicit.wal");
  let iso_path = tmp.path().join("isolated.wal");
  let def_wal: Arc<dyn KvBackend> = Arc::new(PostcardWalBackend::open(&def_path).unwrap().with_compact_threshold_ops(u64::MAX).with_compact_threshold_bytes(u64::MAX));
  let iso_wal: Arc<dyn KvBackend> = Arc::new(PostcardWalBackend::open(&iso_path).unwrap().with_compact_threshold_ops(u64::MAX).with_compact_threshold_bytes(u64::MAX));
  let kv2 = KvStore::new().with_backend(Arc::clone(&def_wal)).unwrap().with_store_backend("explicit", Arc::clone(&def_wal)).unwrap().with_store_backend("isolated", Arc::clone(&iso_wal)).unwrap();
  kv2.set("default_bucket".to_owned(), "d1".to_owned(), b"dv".to_vec(), None).unwrap();
  kv2.set("explicit".to_owned(), "e1".to_owned(), b"ev".to_vec(), None).unwrap();
  kv2.set("isolated".to_owned(), "i1".to_owned(), b"iv".to_vec(), None).unwrap();
  kv2.compact().unwrap();
  drop(kv2);

  let def_loaded = PostcardWalBackend::open(&def_path).unwrap().load().unwrap();
  assert!(def_loaded.entries.iter().any(|e| e.store == "default_bucket" && e.key == "d1"));
  assert!(def_loaded.entries.iter().any(|e| e.store == "explicit" && e.key == "e1"));
  assert!(!def_loaded.entries.iter().any(|e| e.store == "isolated"), "isolated store must not leak into default WAL");

  let iso_loaded = PostcardWalBackend::open(&iso_path).unwrap().load().unwrap();
  assert!(iso_loaded.entries.iter().any(|e| e.store == "isolated" && e.key == "i1"));
  assert_eq!(iso_loaded.entries.len(), 1);
}

#[cfg(unix)]
#[test]
fn wal_open_rejects_symlink_leaf_and_symlink_parent_dir() {
  use std::os::unix::fs::symlink;

  let tmp = TempDir::new("kv-wal-symlink");

  // 1. Symlink at WAL path pointing to an existing regular file must be rejected without touching the target.
  let victim = tmp.path().join("victim.txt");
  std::fs::write(&victim, b"DO_NOT_OVERWRITE").expect("write victim");
  let sym_wal = tmp.path().join("linked.wal");
  symlink(&victim, &sym_wal).expect("create symlink to victim");
  let err = PostcardWalBackend::open(&sym_wal).err().expect("open must reject symlink WAL path");
  assert!(err.contains("failed to open KV WAL"), "unexpected symlink open err: {err}");
  assert_eq!(std::fs::read(&victim).expect("read victim"), b"DO_NOT_OVERWRITE", "symlink target must remain untouched");

  // 2. Dangling symlink at WAL path must be rejected without creating the target file.
  let missing_target = tmp.path().join("never_created.wal");
  let dangling_wal = tmp.path().join("dangling.wal");
  symlink(&missing_target, &dangling_wal).expect("create dangling symlink");
  let dangling_err = PostcardWalBackend::open(&dangling_wal).err().expect("open must reject dangling symlink");
  assert!(dangling_err.contains("failed to open KV WAL"), "unexpected dangling symlink err: {dangling_err}");
  assert!(!missing_target.exists(), "dangling symlink target must not be created");

  // 3. Symlink parent directory must be rejected.
  let real_dir = tmp.path().join("real_dir");
  std::fs::create_dir(&real_dir).expect("create real_dir");
  let sym_dir = tmp.path().join("sym_dir");
  symlink(&real_dir, &sym_dir).expect("create symlink parent dir");
  let parent_err = PostcardWalBackend::open(sym_dir.join("kv.wal")).err().expect("open must reject symlink parent dir");
  assert!(parent_err.contains("failed to create WAL directory"), "unexpected symlink parent err: {parent_err}");
  assert!(!real_dir.join("kv.wal").exists(), "WAL file must not be created through symlink parent");

  // 4. Existing directory at WAL path must be rejected as non-regular file.
  let dir_as_wal = tmp.path().join("dir.wal");
  std::fs::create_dir(&dir_as_wal).expect("create dir at wal path");
  let dir_err = PostcardWalBackend::open(&dir_as_wal).err().expect("open must reject directory at WAL path");
  assert!(dir_err.contains("failed to open KV WAL") || dir_err.contains("path is not a regular file"), "unexpected directory WAL err: {dir_err}");
}

#[test]
fn wal_confined_capdir_sync_on_write_compaction_and_truncation_recovery() {
  let tmp = TempDir::new("kv-wal-confined-ops");
  let wal_path = tmp.path().join("nested").join("confined.wal");

  // Open creates missing nested parent dir safely, writes with sync_on_write(true), and compacts via CapDir::rename + dir fsync.
  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("open nested WAL").with_sync_on_write(true).with_compact_threshold_ops(10_000).with_compact_threshold_bytes(u64::MAX));
    let kv = KvStore::new().with_backend(wal).expect("attach WAL");
    for i in 0..16u32 {
      kv.set("app".to_owned(), "k".to_owned(), format!("val-{i:02}").into_bytes(), None).expect("set");
    }
    kv.compact().expect("sync_on_write compaction must succeed");
    kv.set("app".to_owned(), "post".to_owned(), b"after-compact".to_vec(), None).expect("post-compact write");
  }

  // Append a partial/corrupt trailing frame and verify CapDir-anchored truncation & reopen repair it cleanly.
  {
    let mut f = OpenOptions::new().append(true).open(&wal_path).expect("open for tail append");
    f.write_all(&[1u8, 64, 0, 0, 0, 0x11, 0x22]).expect("append truncated tail");
    f.flush().expect("flush");
  }
  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen WAL").with_sync_on_write(true));
    let kv = KvStore::new().with_backend(wal).expect("replay and truncate tail");
    assert_eq!(kv.get("app", "k").as_deref(), Some(&b"val-15"[..]));
    assert_eq!(kv.get("app", "post").as_deref(), Some(&b"after-compact"[..]));
    kv.set("app".to_owned(), "repaired".to_owned(), b"ok".to_vec(), None).expect("write after truncation repair");
  }

  let reloaded = KvStore::new().with_backend(Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen final"))).expect("reload final");
  assert_eq!(reloaded.get("app", "k").as_deref(), Some(&b"val-15"[..]));
  assert_eq!(reloaded.get("app", "post").as_deref(), Some(&b"after-compact"[..]));
  assert_eq!(reloaded.get("app", "repaired").as_deref(), Some(&b"ok"[..]));
}

#[test]
fn wal_manual_compaction_preserves_concurrent_writes_via_delta_buffering() {
  use cordis_package_wasm::{KvLoadedEntry, KvLoadedState};
  use std::sync::Barrier;

  let tmp = TempDir::new("kv-wal-manual-compact-concurrent");
  let wal_path = tmp.path().join("concurrent.wal");
  let wal = Arc::new(PostcardWalBackend::open(&wal_path).unwrap().with_compact_threshold_ops(u64::MAX).with_compact_threshold_bytes(u64::MAX));
  let kv = Arc::new(KvStore::new().with_backend(Arc::clone(&wal) as Arc<dyn KvBackend>).unwrap());

  // Seed initial entries so snapshot writing does real work.
  for i in 0..64u32 {
    kv.set("seed".to_owned(), format!("s-{i:03}"), vec![b's'; 256], None).unwrap();
  }

  let barrier = Arc::new(Barrier::new(3));
  let mut handles = Vec::new();
  for worker in 0..2u32 {
    let kv_w = Arc::clone(&kv);
    let b = Arc::clone(&barrier);
    handles.push(std::thread::spawn(move || {
      b.wait();
      for i in 0..80u32 {
        kv_w.set("live".to_owned(), format!("w{worker}-k{i:03}"), format!("val-{worker}-{i:03}").into_bytes(), None).unwrap();
      }
    }));
  }

  // Concurrently run manual PostcardWalBackend::compact AND KvStore::compact while writers are active.
  let wal_c = Arc::clone(&wal);
  let kv_c = Arc::clone(&kv);
  let b_c = Arc::clone(&barrier);
  let compactor = std::thread::spawn(move || {
    b_c.wait();
    for round in 0..4u32 {
      if round % 2 == 0 {
        let snap = KvLoadedState {
          entries: (0..64u32).map(|i| KvLoadedEntry { store: "seed".to_owned(), key: format!("s-{i:03}"), value: vec![b's'; 256], expires_at_unix_ms: None, version: u64::from(i) + 1 }).collect(),
          store_versions: vec![("seed".to_owned(), 64)],
        };
        wal_c.compact(&snap).unwrap();
      } else {
        kv_c.compact().unwrap();
      }
    }
  });

  for h in handles {
    h.join().unwrap();
  }
  compactor.join().unwrap();
  drop(kv);
  drop(wal);

  // Every concurrent write must survive reload from disk without any dropped deltas.
  let reloaded = KvStore::new().with_backend(Arc::new(PostcardWalBackend::open(&wal_path).unwrap())).unwrap();
  for i in 0..64u32 {
    assert_eq!(reloaded.get("seed", &format!("s-{i:03}")).as_deref(), Some(&vec![b's'; 256][..]));
  }
  for worker in 0..2u32 {
    for i in 0..80u32 {
      let key = format!("w{worker}-k{i:03}");
      let expected = format!("val-{worker}-{i:03}");
      assert_eq!(reloaded.get("live", &key).as_deref(), Some(expected.as_bytes()), "concurrent write {key} must not be dropped during manual compaction");
    }
  }
}

#[test]
fn wal_load_restores_ops_since_compact_and_evaluates_needs_compaction_thresholds() {
  let tmp = TempDir::new("kv-wal-load-needs-compact");
  let wal_path = tmp.path().join("thresholds.wal");

  // 1. Write 6 mutations without compacting.
  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).unwrap().with_compact_threshold_ops(u64::MAX).with_compact_threshold_bytes(u64::MAX));
    let kv = KvStore::new().with_backend(wal).unwrap();
    for i in 0..6u32 {
      kv.set("app".to_owned(), format!("k{i}"), vec![b'a'; 64], None).unwrap();
    }
  }

  // 2. Reopen with low op threshold (5): load() must restore ops_since_compact=6 and set needs_compaction()=true.
  let ops_wal = PostcardWalBackend::open(&wal_path).unwrap().with_compact_threshold_ops(5).with_compact_threshold_bytes(u64::MAX);
  let loaded = ops_wal.load().unwrap();
  assert_eq!(loaded.entries.len(), 6);
  assert!(ops_wal.needs_compaction(), "load() must set needs_compaction when replayed ops >= compact_threshold_ops");

  // 3. Reopen with low byte threshold (128 bytes): load() must set needs_compaction()=true.
  let bytes_wal = PostcardWalBackend::open(&wal_path).unwrap().with_compact_threshold_ops(u64::MAX).with_compact_threshold_bytes(128);
  let _ = bytes_wal.load().unwrap();
  assert!(bytes_wal.needs_compaction(), "load() must set needs_compaction when WAL file bytes >= compact_threshold_bytes");

  // 4. Compact once and reload with ops threshold=5: snapshot resets ops_since_compact to 0 so needs_compaction()=false.
  ops_wal.compact(&loaded).unwrap();
  let after_wal = PostcardWalBackend::open(&wal_path).unwrap().with_compact_threshold_ops(5).with_compact_threshold_bytes(u64::MAX);
  let after_loaded = after_wal.load().unwrap();
  assert_eq!(after_loaded.entries.len(), 6);
  assert!(!after_wal.needs_compaction(), "compacted snapshot with 0 trailing ops must not report needs_compaction");
}

#[test]
fn kv_zero_ttl_cas_on_uninitialized_bucket_advances_version_monotonically_across_reload() {
  use cordis_package_wasm::wire::services::kv::KvCasResult;

  let tmp = TempDir::new("kv-wal-zero-ttl-cas");
  let wal_path = tmp.path().join("zero_ttl_cas.wal");

  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).unwrap());
    let kv = KvStore::new().with_backend(wal).unwrap();

    // Uninitialized bucket "fresh": zero-TTL CAS with expected_version=None must advance version to 1 and then 2 (no ABA reuse).
    let r1 = kv.compare_and_swap("fresh".to_owned(), "k".to_owned(), None, b"v1".to_vec(), Some(0)).unwrap();
    assert_eq!(r1, KvCasResult::Swapped { version: 1 });
    assert_eq!(kv.get("fresh", "k"), None);

    let r2 = kv.compare_and_swap("fresh".to_owned(), "k".to_owned(), None, b"v2".to_vec(), Some(0)).unwrap();
    assert_eq!(r2, KvCasResult::Swapped { version: 2 });
    assert_eq!(kv.get("fresh", "k"), None);

    // Non-None expected_version on a still-uninitialized bucket must still return Conflict(None) without creating a bucket.
    let c = kv.compare_and_swap("never_created".to_owned(), "k".to_owned(), Some(1), b"v".to_vec(), Some(0)).unwrap();
    assert_eq!(c, KvCasResult::Conflict { current_version: None });
  }

  // Reload from WAL: bucket version must be persisted at >= 2 so the next CAS advances to 3 without reusing version 1.
  let reloaded = KvStore::new().with_backend(Arc::new(PostcardWalBackend::open(&wal_path).unwrap())).unwrap();
  assert_eq!(reloaded.get("fresh", "k"), None);
  let r3 = reloaded.compare_and_swap("fresh".to_owned(), "k".to_owned(), None, b"v3".to_vec(), None).unwrap();
  assert_eq!(r3, KvCasResult::Swapped { version: 3 }, "reloaded bucket must not reuse version 1 after zero-TTL CAS");
  let stale = reloaded.compare_and_swap("fresh".to_owned(), "k".to_owned(), Some(1), b"stale".to_vec(), None).unwrap();
  assert_eq!(stale, KvCasResult::Conflict { current_version: Some(3) });
}

#[test]
fn wal_group_commit_multi_thread_durable_writes_survive_reopen() {
  let tmp = TempDir::new("kv-wal-group-commit");
  let wal_path = tmp.path().join("group_commit.wal");
  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).unwrap().with_sync_on_write(true).with_compact_threshold_ops(10_000));
    let kv = Arc::new(KvStore::new().with_backend(wal).unwrap());
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for t in 0..8usize {
      let kv = Arc::clone(&kv);
      let barrier = Arc::clone(&barrier);
      handles.push(std::thread::spawn(move || {
        barrier.wait();
        for i in 0..20usize {
          kv.set("gc".to_owned(), format!("t{t}-k{i}"), format!("val-{t}-{i}").into_bytes(), None).unwrap();
        }
      }));
    }
    for h in handles {
      h.join().unwrap();
    }
  }
  let reloaded = KvStore::new().with_backend(Arc::new(PostcardWalBackend::open(&wal_path).unwrap())).unwrap();
  assert_eq!(reloaded.total_keys(), 160);
  for t in 0..8usize {
    for i in 0..20usize {
      assert_eq!(reloaded.get("gc", &format!("t{t}-k{i}")).as_deref(), Some(format!("val-{t}-{i}").as_bytes()));
    }
  }
}

#[test]
fn wal_concurrent_durable_compaction_and_writes_preserve_all_keys() {
  let tmp = TempDir::new("kv-wal-durable-compact");
  let wal_path = tmp.path().join("durable_compact.wal");
  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).unwrap().with_sync_on_write(true).with_compact_threshold_ops(10_000));
    let kv = Arc::new(KvStore::new().with_backend(wal).unwrap());
    for i in 0..16usize {
      kv.set("app".to_owned(), format!("seed-{i}"), b"seed".to_vec(), None).unwrap();
    }
    let done = Arc::new(AtomicBool::new(false));
    let kv_w = Arc::clone(&kv);
    let done_w = Arc::clone(&done);
    let writer = std::thread::spawn(move || {
      for i in 0..64usize {
        kv_w.set("app".to_owned(), format!("w-{i}"), format!("payload-{i}").into_bytes(), None).unwrap();
      }
      done_w.store(true, Ordering::Release);
    });
    while !done.load(Ordering::Acquire) {
      kv.compact().unwrap();
    }
    writer.join().unwrap();
    kv.compact().unwrap();
  }
  let reloaded = KvStore::new().with_backend(Arc::new(PostcardWalBackend::open(&wal_path).unwrap())).unwrap();
  assert_eq!(reloaded.total_keys(), 80);
  for i in 0..16usize {
    assert_eq!(reloaded.get("app", &format!("seed-{i}")).as_deref(), Some(&b"seed"[..]));
  }
  for i in 0..64usize {
    assert_eq!(reloaded.get("app", &format!("w-{i}")).as_deref(), Some(format!("payload-{i}").as_bytes()));
  }
}

#[test]
fn wal_kv_mutation_ref_single_buffer_wire_compatibility() {
  use cordis_package_wasm::{KvBatchMutation, KvMutationRef};
  let tmp = TempDir::new("kv-wal-mutation-ref");
  let wal_path = tmp.path().join("mutation_ref.wal");
  {
    let wal = PostcardWalBackend::open(&wal_path).unwrap();
    wal.apply_ref(KvMutationRef::Put { store: "s", key: "k1", value: b"v1", expires_at_unix_ms: None, version: 1 }).unwrap();
    wal.apply_ref(KvMutationRef::Put { store: "s", key: "k2", value: b"v2", expires_at_unix_ms: None, version: 2 }).unwrap();
    wal.apply_ref(KvMutationRef::Delete { store: "s", key: "k2", next_version: Some(3) }).unwrap();
    wal.apply_ref(KvMutationRef::Batch { store: "s", ops: &[KvBatchMutation::Put { key: "k3".into(), value: b"v3".to_vec(), expires_at_unix_ms: None, version: 8 }] }).unwrap();
  }
  let loaded = PostcardWalBackend::open(&wal_path).unwrap().load().unwrap();
  assert_eq!(loaded.entries.len(), 2);
  assert!(loaded.entries.iter().any(|e| e.store == "s" && e.key == "k1" && e.value == b"v1" && e.version == 1));
  assert!(loaded.entries.iter().any(|e| e.store == "s" && e.key == "k3" && e.value == b"v3" && e.version == 8));
  assert!(loaded.store_versions.iter().any(|(s, v)| s == "s" && *v == 8));
}

#[test]
fn wal_rejects_mutation_frame_with_trailing_bytes_despite_valid_checksum() {
  let tmp = TempDir::new("kv-wal-trailing-bytes");
  let wal_path = tmp.path().join("trailing_bytes.wal");

  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("open WAL"));
    let kv = KvStore::new().with_backend(wal).expect("attach WAL");
    kv.set("app".to_owned(), "before".to_owned(), b"ok".to_vec(), None).expect("set before");
  }
  let valid_len = std::fs::metadata(&wal_path).expect("stat valid WAL").len();

  // Append a WAL mutation frame containing a valid postcard-encoded KvMutation followed by
  // trailing garbage bytes, sealed with a valid BLAKE3 frame checksum.
  {
    let poisoned = KvMutation::Put { store: "app".to_owned(), key: "poisoned".to_owned(), value: b"bad".to_vec(), expires_at_unix_ms: None, version: 99 };
    let mut payload = postcard::to_allocvec(&poisoned).expect("encode poisoned mutation");
    payload.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let frame_type = 1u8;
    let len_le = u32::try_from(payload.len()).expect("payload fits u32").to_le_bytes();
    let mut hasher = cordis_integrity::Blake3Hasher::new();
    hasher.update(&[frame_type]);
    hasher.update(&len_le);
    hasher.update(&payload);
    let checksum = *hasher.finalize().as_bytes();

    let mut f = OpenOptions::new().append(true).open(&wal_path).expect("open WAL for append");
    f.write_all(&[frame_type]).expect("write frame type");
    f.write_all(&len_le).expect("write payload len");
    f.write_all(&checksum).expect("write checksum");
    f.write_all(&payload).expect("write payload");
    f.flush().expect("flush");
  }

  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen WAL"));
    let kv = KvStore::new().with_backend(wal).expect("replay WAL");
    assert_eq!(kv.get("app", "before").as_deref(), Some(&b"ok"[..]));
    assert_eq!(kv.get("app", "poisoned"), None, "mutation frame with trailing bytes must be rejected");
    assert_eq!(std::fs::metadata(&wal_path).expect("stat truncated WAL").len(), valid_len, "WAL must be truncated back to the last valid frame");
    // Subsequent writes must append cleanly after truncation repair.
    kv.set("app".to_owned(), "after".to_owned(), b"clean".to_vec(), None).expect("set after");
  }

  let wal2 = Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen repaired WAL"));
  let kv2 = KvStore::new().with_backend(wal2).expect("replay repaired WAL");
  assert_eq!(kv2.get("app", "before").as_deref(), Some(&b"ok"[..]));
  assert_eq!(kv2.get("app", "poisoned"), None);
  assert_eq!(kv2.get("app", "after").as_deref(), Some(&b"clean"[..]));
}

#[test]
fn wal_snapshot_trailing_bytes_and_streaming_kv_snapshot_import_limits() {
  use std::fs::OpenOptions;
  use std::io::Write;

  // 1. Streaming KvStore::import_snapshot rejects trailing bytes, quota overflows, and bogus length prefixes.
  let src = KvStore::new();
  src.set("s1".into(), "k1".into(), b"val1".to_vec(), None).unwrap();
  src.set("s1".into(), "k2".into(), b"val2".to_vec(), None).unwrap();
  src.set("s2".into(), "k3".into(), b"val3".to_vec(), None).unwrap();
  let snap = src.export_snapshot().unwrap();

  let mut trailing = snap.clone();
  trailing.push(0x42);
  let err_trailing = KvStore::new().import_snapshot(&trailing).unwrap_err();
  assert!(err_trailing.contains("trailing"), "expected trailing bytes error, got: {err_trailing}");

  let tight_total_keys = KvStore::new().with_max_total_keys(2);
  let err_total_keys = tight_total_keys.import_snapshot(&snap).unwrap_err();
  assert!(err_total_keys.contains("key") || err_total_keys.contains("limit"), "expected total key limit error, got: {err_total_keys}");

  let tight_keys = KvStore::new().with_max_keys_per_store(1);
  let err_keys = tight_keys.import_snapshot(&snap).unwrap_err();
  assert!(err_keys.contains("key limit") || err_keys.contains("max"), "expected key limit error, got: {err_keys}");

  let tight_bytes = KvStore::new().with_max_total_bytes(4);
  let err_bytes = tight_bytes.import_snapshot(&snap).unwrap_err();
  assert!(err_bytes.contains("byte") || err_bytes.contains("limit"), "expected byte limit error, got: {err_bytes}");

  // Inflated postcard varint count (version 1, 1 store, name "a", 1_000_000 entries claimed in 5 bytes).
  let bogus = vec![1u8, 1, 1, b'a', 0xC0, 0x84, 0x3D];
  let err_bogus = KvStore::new().import_snapshot(&bogus).unwrap_err();
  assert!(err_bogus.contains("exceeds") || err_bogus.contains("decode"), "expected bounded rejection, got: {err_bogus}");

  // 2. WAL FRAME_SNAPSHOT (type 2) with trailing bytes after a valid postcard payload must be rejected and truncated.
  let tmp = TempDir::new("wal-snap-trailing");
  let wal_path = tmp.path().join("kv.wal");
  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("open WAL"));
    let kv = KvStore::new().with_backend(wal).expect("init WAL");
    kv.set("app".into(), "keep".into(), b"good".to_vec(), None).unwrap();
  }
  let valid_len = std::fs::metadata(&wal_path).unwrap().len();

  {
    // Frame type 2 = FRAME_SNAPSHOT; valid empty snapshot (Vec<(_, Vec<_>)> = [0x00]) + 1 trailing byte [0xFF].
    let frame_type = 2u8;
    let payload = vec![0x00u8, 0xFFu8];
    let len_le = (payload.len() as u32).to_le_bytes();
    let mut hasher = cordis_integrity::Blake3Hasher::new();
    hasher.update(&[frame_type]);
    hasher.update(&len_le);
    hasher.update(&payload);
    let checksum = *hasher.finalize().as_bytes();

    let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
    f.write_all(&[frame_type]).unwrap();
    f.write_all(&len_le).unwrap();
    f.write_all(&checksum).unwrap();
    f.write_all(&payload).unwrap();
    f.flush().unwrap();
  }

  let wal_reopen = Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen WAL"));
  let err = KvStore::new().with_backend(wal_reopen).err().expect("WAL snapshot frame with trailing bytes must be rejected");
  assert!(err.contains("corrupt KV WAL") && err.contains("snapshot"), "expected corrupt snapshot error, got: {err}");
  assert!(std::fs::metadata(&wal_path).unwrap().len() > valid_len, "corrupt checksum-valid frame is rejected rather than silently truncated");
}

#[cfg(unix)]
const WAL_SIGKILL_MODE_ENV: &str = "CORDIS_WAL_SIGKILL_CHILD_MODE";
#[cfg(unix)]
const WAL_SIGKILL_PATH_ENV: &str = "CORDIS_WAL_SIGKILL_WAL_PATH";

#[cfg(unix)]
const WAL_SIGKILL_COMPACT_SLOTS: usize = 48;
#[cfg(unix)]
const WAL_SIGKILL_COMPACT_PAD_LEN: usize = 16 * 1024;

#[cfg(unix)]
#[test]
#[ignore = "worker invoked by wal_sigkill_mid_* tests"]
fn wal_sigkill_child_worker() {
  let Ok(mode) = std::env::var(WAL_SIGKILL_MODE_ENV) else {
    return;
  };
  let wal_path = std::env::var(WAL_SIGKILL_PATH_ENV).expect("WAL path env var");
  let mut stdout = std::io::stdout().lock();

  match mode.as_str() {
    "append" | "append_sync" => {
      let mut wal = PostcardWalBackend::open(&wal_path).expect("child open WAL").with_compact_threshold_ops(u64::MAX).with_compact_threshold_bytes(u64::MAX);
      if mode == "append_sync" {
        wal = wal.with_sync_on_write(true);
      }
      let wal = Arc::new(wal);
      let kv = KvStore::new().with_backend(wal).expect("child attach WAL");
      for i in 0..10_000usize {
        let payload_len = 64 + ((i * 137) % 4096);
        let mut val = vec![((i % 251) as u8).wrapping_add(1); payload_len];
        val[0] = (i & 0xFF) as u8;
        val[payload_len - 1] = ((i >> 8) & 0xFF) as u8;
        kv.set("app".to_owned(), format!("k{i:05}"), val, None).expect("child set");

        let del_key = format!("del_{i:05}");
        kv.set("app".to_owned(), del_key.clone(), b"ephemeral".to_vec(), None).expect("child set ephemeral");
        assert!(kv.delete("app", &del_key), "child delete must remove ephemeral key {del_key}");

        if i.is_multiple_of(3) {
          let keep_key = format!("batch_{i:05}_keep");
          let drop_key = format!("batch_{i:05}_drop");
          kv.set_many(
            "app".to_owned(),
            vec![
              KvSetEntry { key: keep_key, value: format!("batch-keep-{i:05}").into_bytes(), ttl_ms: None },
              KvSetEntry { key: drop_key.clone(), value: format!("batch-drop-{i:05}").into_bytes(), ttl_ms: None },
            ],
            None,
          )
          .expect("child set_many");
          assert_eq!(kv.delete_many("app", &[drop_key]).expect("child delete_many"), 1);
        }

        let _ = writeln!(stdout, "ACK {i}");
        let _ = stdout.flush();
      }
    }
    "group_commit" => {
      drop(stdout);
      let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("child open WAL").with_compact_threshold_ops(u64::MAX).with_compact_threshold_bytes(u64::MAX).with_sync_on_write(true));
      let kv = Arc::new(KvStore::new().with_backend(wal).expect("child attach WAL"));
      let out_mu = Arc::new(std::sync::Mutex::new(std::io::stdout()));
      let barrier = Arc::new(std::sync::Barrier::new(4));
      std::thread::scope(|s| {
        for tid in 0..4usize {
          let kv = Arc::clone(&kv);
          let out_mu = Arc::clone(&out_mu);
          let barrier = Arc::clone(&barrier);
          s.spawn(move || {
            barrier.wait();
            for seq in 0..5_000usize {
              let key = format!("gc_{tid}_{seq:05}");
              let val = format!("val-{tid}-{seq:05}").into_bytes();
              kv.set("app".to_owned(), key, val, None).expect("child group_commit set");
              let mut guard = out_mu.lock().unwrap();
              let _ = writeln!(guard, "GC {tid} {seq}");
              let _ = guard.flush();
            }
          });
        }
      });
    }
    "compact" => {
      let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("child open WAL").with_compact_threshold_ops(u64::MAX).with_compact_threshold_bytes(u64::MAX));
      let kv = KvStore::new().with_backend(wal).expect("child attach WAL");
      let pad = "v".repeat(WAL_SIGKILL_COMPACT_PAD_LEN);
      for round in 0..1_000usize {
        for slot in 0..WAL_SIGKILL_COMPACT_SLOTS {
          let val = format!("round-{round:04}-slot-{slot:02}-{pad}").into_bytes();
          kv.set("app".to_owned(), format!("slot_{slot:02}"), val, None).expect("child round set");
        }
        let _ = writeln!(stdout, "COMPACTING {round}");
        let _ = stdout.flush();
        kv.compact().expect("child compact");
        let _ = writeln!(stdout, "ROUND {round}");
        let _ = stdout.flush();
      }
    }
    other => panic!("unknown WAL SIGKILL child mode: {other}"),
  }
}

#[cfg(unix)]
fn collect_wal_temp_files(dir: &std::path::Path, wal_file_name: &str, label: &str) -> std::collections::BTreeSet<String> {
  let tmp_prefix = format!(".{wal_file_name}.tmp.");
  let mut temps = std::collections::BTreeSet::new();
  for entry in std::fs::read_dir(dir).expect("read WAL dir").flatten() {
    let name = entry.file_name().to_string_lossy().into_owned();
    if name == wal_file_name {
      continue;
    }
    assert!(name.starts_with(&tmp_prefix), "{label}: unexpected sibling file {name:?} in WAL directory {}", dir.display());
    temps.insert(name);
  }
  temps
}

#[cfg(unix)]
#[test]
fn wal_sigkill_mid_append_recovers_all_acknowledged_writes_and_repairs_tail() {
  use std::io::{BufRead, BufReader};
  use std::os::unix::process::ExitStatusExt as _;
  use std::process::{Command, Stdio};

  let exe = std::env::current_exe().expect("current_exe");
  let tmp = TempDir::new("kv-wal-sigkill-append");

  for attempt in 0..4usize {
    let attempt_dir = tmp.path().join(format!("attempt_{attempt}"));
    std::fs::create_dir_all(&attempt_dir).expect("create attempt dir");
    let wal_path = attempt_dir.join("append.wal");
    let target_ack = 25 + attempt * 15;
    let mut child = Command::new(&exe)
      .arg("--exact")
      .arg("kv_wal::wal_sigkill_child_worker")
      .arg("--ignored")
      .arg("--nocapture")
      .env(WAL_SIGKILL_MODE_ENV, "append")
      .env(WAL_SIGKILL_PATH_ENV, &wal_path)
      .stdout(Stdio::piped())
      .stderr(Stdio::inherit())
      .spawn()
      .expect("spawn append child");

    let mut reader = BufReader::new(child.stdout.take().expect("child stdout"));
    let mut line = String::new();
    let mut last_acked: Option<usize> = None;
    loop {
      line.clear();
      let n = reader.read_line(&mut line).expect("read child stdout");
      if n == 0 {
        break;
      }
      if let Some(rest) = line.trim().strip_prefix("ACK ")
        && let Ok(idx) = rest.parse::<usize>()
      {
        last_acked = Some(idx);
        if idx >= target_ack {
          child.kill().expect("SIGKILL append child");
          break;
        }
      }
    }
    let status = child.wait().expect("wait append child");
    assert_eq!(status.signal(), Some(9), "attempt {attempt}: child must have been terminated by SIGKILL (9), got {status:?}");
    let acked = last_acked.expect("child must acknowledge writes before SIGKILL");
    assert!(acked >= target_ack, "attempt {attempt}: expected >= {target_ack} acks, got {acked}");

    let pre_temps = collect_wal_temp_files(&attempt_dir, "append.wal", &format!("append attempt {attempt} post-kill"));
    assert!(pre_temps.is_empty(), "attempt {attempt}: append mode must not leave compaction temp files: {pre_temps:?}");

    // Also verify recovery handles a truncated trailing WAL frame gracefully on the final attempt.
    if attempt == 3 {
      let mut f = OpenOptions::new().append(true).open(&wal_path).expect("open for trailing truncation");
      f.write_all(&[1u8, 80, 0, 0, 0, 0xCA, 0xFE, 0xBA, 0xBE]).expect("append partial frame");
      f.flush().expect("flush partial frame");
    }

    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen after SIGKILL"));
    let kv = KvStore::new().with_backend(wal).expect("replay after SIGKILL must succeed without corruption");
    for i in 0..=acked {
      let key = format!("k{i:05}");
      let payload_len = 64 + ((i * 137) % 4096);
      let mut expected = vec![((i % 251) as u8).wrapping_add(1); payload_len];
      expected[0] = (i & 0xFF) as u8;
      expected[payload_len - 1] = ((i >> 8) & 0xFF) as u8;
      let got = kv.get("app", &key).unwrap_or_else(|| panic!("attempt {attempt}: acknowledged key {key} missing after SIGKILL"));
      assert_eq!(got, expected, "attempt {attempt}: value corruption for acknowledged key {key}");

      let del_key = format!("del_{i:05}");
      assert!(kv.get("app", &del_key).is_none(), "attempt {attempt}: acknowledged deleted key {del_key} resurrected after SIGKILL");

      if i.is_multiple_of(3) {
        let keep_key = format!("batch_{i:05}_keep");
        let drop_key = format!("batch_{i:05}_drop");
        assert_eq!(kv.get("app", &keep_key), Some(format!("batch-keep-{i:05}").into_bytes()), "attempt {attempt}: acknowledged batch key {keep_key} missing or corrupt after SIGKILL");
        assert!(kv.get("app", &drop_key).is_none(), "attempt {attempt}: acknowledged batch-deleted key {drop_key} resurrected after SIGKILL");
      }
    }
    // Subsequent writes and compaction after recovery must succeed cleanly with zero temp leaks.
    kv.set("app".to_owned(), "post_recovery".to_owned(), b"healthy".to_vec(), None).expect("post-recovery set");
    kv.compact().expect("post-recovery compact");
    drop(kv);

    let post_temps = collect_wal_temp_files(&attempt_dir, "append.wal", &format!("append attempt {attempt} post-recovery"));
    assert!(post_temps.is_empty(), "attempt {attempt}: post-recovery compaction leaked temp files: {post_temps:?}");

    let kv2 = KvStore::new().with_backend(Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen post-recovery"))).expect("replay post-recovery");
    assert_eq!(kv2.get("app", "post_recovery").as_deref(), Some(&b"healthy"[..]));
    assert!(kv2.get("app", &format!("k{acked:05}")).is_some());
    assert!(kv2.get("app", &format!("del_{acked:05}")).is_none());
  }
}

#[cfg(unix)]
#[test]
fn wal_sigkill_mid_compaction_preserves_atomic_committed_state() {
  use std::io::{BufRead, BufReader};
  use std::os::unix::process::ExitStatusExt as _;
  use std::process::{Command, Stdio};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::{Duration, Instant};

  let exe = std::env::current_exe().expect("current_exe");
  let tmp = TempDir::new("kv-wal-sigkill-compact");
  let pad = "v".repeat(WAL_SIGKILL_COMPACT_PAD_LEN);
  let mut observed_in_flight_compaction_tmp = 0usize;

  for attempt in 0..3usize {
    let attempt_dir = tmp.path().join(format!("attempt_{attempt}"));
    std::fs::create_dir_all(&attempt_dir).expect("create compact attempt dir");
    let wal_path = attempt_dir.join("compact.wal");
    let target_round = 1 + attempt;
    let mut child = Command::new(&exe)
      .arg("--exact")
      .arg("kv_wal::wal_sigkill_child_worker")
      .arg("--ignored")
      .arg("--nocapture")
      .env(WAL_SIGKILL_MODE_ENV, "compact")
      .env(WAL_SIGKILL_PATH_ENV, &wal_path)
      .stdout(Stdio::piped())
      .stderr(Stdio::inherit())
      .spawn()
      .expect("spawn compact child");

    let last_committed = Arc::new(AtomicUsize::new(usize::MAX));
    let last_compacting = Arc::new(AtomicUsize::new(usize::MAX));
    let stdout = child.stdout.take().expect("child stdout");
    let reader_committed = Arc::clone(&last_committed);
    let reader_compacting = Arc::clone(&last_compacting);
    let reader_handle = std::thread::spawn(move || {
      let mut reader = BufReader::new(stdout);
      let mut line = String::new();
      loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("read child stdout");
        if n == 0 {
          break;
        }
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("COMPACTING ")
          && let Ok(r) = rest.parse::<usize>()
        {
          reader_compacting.store(r, Ordering::Release);
        } else if let Some(rest) = trimmed.strip_prefix("ROUND ")
          && let Ok(r) = rest.parse::<usize>()
        {
          reader_committed.store(r, Ordering::Release);
        }
      }
    });

    // Wait until at least `target_round` has committed AND the child has emitted the pre-compaction marker
    // for a subsequent round, then detect the active compaction temp file before delivering SIGKILL.
    let wait_deadline = Instant::now() + Duration::from_secs(15);
    loop {
      let committed = last_committed.load(Ordering::Acquire);
      let compacting = last_compacting.load(Ordering::Acquire);
      if committed != usize::MAX && committed >= target_round && compacting != usize::MAX && compacting > committed {
        break;
      }
      assert!(Instant::now() < wait_deadline, "attempt {attempt}: timed out waiting for COMPACTING marker after ROUND {target_round}");
      std::thread::yield_now();
    }

    let tmp_prefix = ".compact.wal.tmp.";
    let tmp_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < tmp_deadline {
      let has_active_tmp = std::fs::read_dir(&attempt_dir).expect("read compact attempt dir").flatten().any(|e| e.file_name().to_str().is_some_and(|n| n.starts_with(tmp_prefix)));
      if has_active_tmp {
        observed_in_flight_compaction_tmp += 1;
        break;
      }
      std::thread::yield_now();
    }

    child.kill().expect("SIGKILL compact child");
    let status = child.wait().expect("wait compact child");
    reader_handle.join().expect("join stdout reader");
    assert_eq!(status.signal(), Some(9), "attempt {attempt}: compact child must have been terminated by SIGKILL (9), got {status:?}");
    let committed_round = last_committed.load(Ordering::Acquire);
    assert_ne!(committed_round, usize::MAX, "attempt {attempt}: child must complete at least one compaction round before SIGKILL");
    assert!(committed_round >= target_round);

    // Startup recovery must sweep all crash-orphaned compaction temp files automatically without manual deletion.
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen compacted WAL after SIGKILL"));
    let immediately_after_open_temps = collect_wal_temp_files(&attempt_dir, "compact.wal", &format!("compact attempt {attempt} immediately after open"));
    assert!(immediately_after_open_temps.is_empty(), "attempt {attempt}: PostcardWalBackend::open must sweep all crash-orphaned temp files, remaining: {immediately_after_open_temps:?}");
    let kv = KvStore::new().with_backend(wal).expect("replay compacted WAL after SIGKILL must succeed");
    for slot in 0..WAL_SIGKILL_COMPACT_SLOTS {
      let key = format!("slot_{slot:02}");
      let val = kv.get("app", &key).unwrap_or_else(|| panic!("attempt {attempt}: slot {key} missing after compaction SIGKILL"));
      let text = std::str::from_utf8(&val).unwrap_or_else(|e| panic!("attempt {attempt}: corrupt UTF-8 for {key}: {e}"));
      let round_str = text.strip_prefix("round-").and_then(|s| s.get(..4)).unwrap_or_else(|| panic!("attempt {attempt}: malformed value for {key}: {text:?}"));
      let seen_round: usize = round_str.parse().unwrap_or_else(|e| panic!("attempt {attempt}: bad round number in {key}: {e}"));
      assert!(seen_round >= committed_round, "attempt {attempt}: {key} regressed to round {seen_round} < committed {committed_round}");
      let expected = format!("round-{seen_round:04}-slot-{slot:02}-{pad}");
      assert_eq!(text, expected, "attempt {attempt}: torn value for {key}");
    }

    kv.set("app".to_owned(), "after_compact_kill".to_owned(), b"ok".to_vec(), None).expect("write after compact SIGKILL");
    kv.compact().expect("compact after compact SIGKILL");
    drop(kv);

    let post_recovery_temps = collect_wal_temp_files(&attempt_dir, "compact.wal", &format!("compact attempt {attempt} post-recovery"));
    assert!(post_recovery_temps.is_empty(), "attempt {attempt}: post-recovery compaction leaked temp files: {post_recovery_temps:?}");

    let kv2 = KvStore::new().with_backend(Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen 2"))).expect("replay 2");
    assert_eq!(kv2.get("app", "after_compact_kill").as_deref(), Some(&b"ok"[..]));
  }

  assert!(observed_in_flight_compaction_tmp > 0, "expected to observe at least one active compaction temp file before SIGKILL");
}

#[cfg(unix)]
#[test]
fn wal_sigkill_sync_on_write_and_concurrent_group_commit_recover_cleanly() {
  use std::io::{BufRead, BufReader};
  use std::os::unix::process::ExitStatusExt as _;
  use std::process::{Command, Stdio};

  let exe = std::env::current_exe().expect("current_exe");
  let tmp = TempDir::new("kv-wal-sigkill-sync-gc");

  // 1. with_sync_on_write(true) subprocess SIGKILL recovery.
  {
    let sync_dir = tmp.path().join("sync_on_write");
    std::fs::create_dir_all(&sync_dir).expect("create sync_on_write dir");
    let wal_path = sync_dir.join("sync.wal");
    let mut child = Command::new(&exe)
      .arg("--exact")
      .arg("kv_wal::wal_sigkill_child_worker")
      .arg("--ignored")
      .arg("--nocapture")
      .env(WAL_SIGKILL_MODE_ENV, "append_sync")
      .env(WAL_SIGKILL_PATH_ENV, &wal_path)
      .stdout(Stdio::piped())
      .stderr(Stdio::inherit())
      .spawn()
      .expect("spawn append_sync child");

    let mut reader = BufReader::new(child.stdout.take().expect("child stdout"));
    let mut line = String::new();
    let mut last_acked: Option<usize> = None;
    loop {
      line.clear();
      if reader.read_line(&mut line).expect("read stdout") == 0 {
        break;
      }
      if let Some(rest) = line.trim().strip_prefix("ACK ")
        && let Ok(idx) = rest.parse::<usize>()
      {
        last_acked = Some(idx);
        if idx >= 12 {
          child.kill().expect("SIGKILL append_sync child");
          break;
        }
      }
    }
    let status = child.wait().expect("wait append_sync child");
    assert_eq!(status.signal(), Some(9), "append_sync child must terminate via SIGKILL (9), got {status:?}");
    let acked = last_acked.expect("append_sync child must acknowledge writes before SIGKILL");
    assert!(acked >= 12, "expected >= 12 acks, got {acked}");

    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen sync.wal after SIGKILL"));
    assert!(collect_wal_temp_files(&sync_dir, "sync.wal", "sync_on_write after open").is_empty());
    let kv = KvStore::new().with_backend(wal).expect("replay sync.wal after SIGKILL");
    for i in 0..=acked {
      let key = format!("k{i:05}");
      assert!(kv.get("app", &key).is_some(), "acknowledged sync_on_write key {key} missing after SIGKILL");
      assert!(kv.get("app", &format!("del_{i:05}")).is_none(), "acknowledged deleted key del_{i:05} resurrected");
    }
  }

  // 2. Concurrent group-commit subprocess SIGKILL recovery.
  {
    let gc_dir = tmp.path().join("group_commit");
    std::fs::create_dir_all(&gc_dir).expect("create group_commit dir");
    let wal_path = gc_dir.join("gc.wal");
    let mut child = Command::new(&exe)
      .arg("--exact")
      .arg("kv_wal::wal_sigkill_child_worker")
      .arg("--ignored")
      .arg("--nocapture")
      .env(WAL_SIGKILL_MODE_ENV, "group_commit")
      .env(WAL_SIGKILL_PATH_ENV, &wal_path)
      .stdout(Stdio::piped())
      .stderr(Stdio::inherit())
      .spawn()
      .expect("spawn group_commit child");

    let mut reader = BufReader::new(child.stdout.take().expect("child stdout"));
    let mut line = String::new();
    let mut acked_pairs: Vec<(usize, usize)> = Vec::new();
    let mut per_thread = [0usize; 4];
    loop {
      line.clear();
      if reader.read_line(&mut line).expect("read stdout") == 0 {
        break;
      }
      if let Some(rest) = line.trim().strip_prefix("GC ") {
        let mut parts = rest.split_whitespace();
        if let (Some(t), Some(s)) = (parts.next().and_then(|v| v.parse::<usize>().ok()), parts.next().and_then(|v| v.parse::<usize>().ok()))
          && t < 4
        {
          acked_pairs.push((t, s));
          per_thread[t] += 1;
          if per_thread.iter().all(|&c| c >= 8) {
            child.kill().expect("SIGKILL group_commit child");
            break;
          }
        }
      }
    }
    let status = child.wait().expect("wait group_commit child");
    assert_eq!(status.signal(), Some(9), "group_commit child must terminate via SIGKILL (9), got {status:?}");
    assert!(per_thread.iter().all(|&c| c >= 8), "all 4 group-commit threads must acknowledge writes before SIGKILL: {per_thread:?}");

    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen gc.wal after SIGKILL"));
    assert!(collect_wal_temp_files(&gc_dir, "gc.wal", "group_commit after open").is_empty());
    let kv = KvStore::new().with_backend(wal).expect("replay gc.wal after SIGKILL");
    for (tid, seq) in &acked_pairs {
      let key = format!("gc_{tid}_{seq:05}");
      let expected = format!("val-{tid}-{seq:05}").into_bytes();
      let got = kv.get("app", &key).unwrap_or_else(|| panic!("acknowledged group-commit key {key} missing after SIGKILL"));
      assert_eq!(got, expected, "value corruption for group-commit key {key}");
    }
  }
}

struct SplitMix64(u64);

impl SplitMix64 {
  fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
  }
  fn gen_range(&mut self, upper: usize) -> usize {
    (self.next_u64() as usize) % upper
  }
  fn gen_bytes(&mut self, max_len: usize) -> Vec<u8> {
    let len = self.gen_range(max_len + 1);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
      out.push((self.next_u64() & 0xFF) as u8);
    }
    out
  }
}

#[test]
fn wal_seeded_splitmix64_differential_against_btreemap_model() {
  use std::collections::BTreeMap;

  const STORES: [&str; 3] = ["s0", "s1", "s2"];
  const KEYS: [&str; 14] = ["k0", "k1", "k2", "k3", "k4", "k5", "prefix/a", "prefix/b", "prefix/sub/deep", "café/日本語", "café/naïve", "a/b/c/d", "🦀/key", "space key/v1"];
  const PREFIXES: [Option<&str>; 7] = [None, Some(""), Some("prefix/"), Some("prefix/sub/"), Some("café/"), Some("k"), Some("missing/")];
  const SEEDS: [u64; 6] = [0x0123_4567_89AB_CDEF, 0xCAFE_BABE_DEAD_BEEF, 0x1111_2222_3333_4444, 0x9999_8888_7777_6666, 0x0000_0000_0000_002A, 0xFFFF_FFFF_0000_0001];

  let pick_ttl = |rng: &mut SplitMix64| -> Option<u64> {
    match rng.gen_range(5) {
      0 => Some(0),       // deterministic immediate expiration
      1 => Some(600_000), // long-lived TTL surviving compaction and reopen
      _ => None,
    }
  };

  let tmp = TempDir::new("kv-wal-diff-splitmix64");

  for &seed in &SEEDS {
    let mut rng = SplitMix64(seed);
    let wal_path = tmp.path().join(format!("diff_{seed:016x}.wal"));
    let open_kv = || {
      let wal = Arc::new(PostcardWalBackend::open(&wal_path).unwrap_or_else(|e| panic!("seed={seed:#018x}: open WAL failed: {e}")).with_compact_threshold_ops(16));
      KvStore::new().with_backend(wal).unwrap_or_else(|e| panic!("seed={seed:#018x}: replay WAL failed: {e}"))
    };

    let mut kv = open_kv();
    let mut model: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    for s in STORES {
      model.insert(s.to_owned(), BTreeMap::new());
    }

    for step in 0..220usize {
      let store = STORES[rng.gen_range(STORES.len())];
      let op = rng.gen_range(100);
      match op {
        0..=34 => {
          let key = KEYS[rng.gen_range(KEYS.len())];
          let val = rng.gen_bytes(128);
          let ttl_ms = pick_ttl(&mut rng);
          kv.set(store.to_owned(), key.to_owned(), val.clone(), ttl_ms).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step}: set failed: {e}"));
          if ttl_ms == Some(0) {
            model.get_mut(store).unwrap().remove(key);
          } else {
            model.get_mut(store).unwrap().insert(key.to_owned(), val);
          }
        }
        35..=52 => {
          let key = KEYS[rng.gen_range(KEYS.len())];
          let deleted = kv.try_delete(store, key).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step}: try_delete failed: {e}"));
          let expected = model.get_mut(store).unwrap().remove(key).is_some();
          assert_eq!(deleted, expected, "seed={seed:#018x} step={step}: delete mismatch for ({store}, {key})");
        }
        53..=67 => {
          let count = 1 + rng.gen_range(5);
          let mut entries = Vec::with_capacity(count);
          for _ in 0..count {
            let key = KEYS[rng.gen_range(KEYS.len())];
            let val = rng.gen_bytes(64);
            let ttl_ms = pick_ttl(&mut rng);
            entries.push(KvSetEntry { key: key.to_owned(), value: val.clone(), ttl_ms });
            if ttl_ms == Some(0) {
              model.get_mut(store).unwrap().remove(key);
            } else {
              model.get_mut(store).unwrap().insert(key.to_owned(), val);
            }
          }
          kv.set_many(store.to_owned(), entries, None).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step}: set_many failed: {e}"));
        }
        68..=79 => {
          let count = 1 + rng.gen_range(4);
          let mut keys = Vec::with_capacity(count);
          let mut expected_deleted = 0u32;
          for _ in 0..count {
            let key = KEYS[rng.gen_range(KEYS.len())];
            keys.push(key.to_owned());
            if model.get_mut(store).unwrap().remove(key).is_some() {
              expected_deleted += 1;
            }
          }
          let deleted = kv.delete_many(store, &keys).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step}: delete_many failed: {e}"));
          assert_eq!(deleted, expected_deleted, "seed={seed:#018x} step={step}: delete_many count mismatch");
        }
        80..=87 => {
          let key = KEYS[rng.gen_range(KEYS.len())];
          let cur = kv.get_versioned(store, key).map(|v| v.version);
          let use_stale = rng.gen_range(3) == 0;
          let expected_ver = if use_stale { cur.map(|v| v.wrapping_add(1)).or(Some(999)) } else { cur };
          let val = rng.gen_bytes(48);
          let ttl_ms = pick_ttl(&mut rng);
          let res = kv.compare_and_swap(store.to_owned(), key.to_owned(), expected_ver, val.clone(), ttl_ms).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step}: cas failed: {e}"));
          if use_stale {
            assert!(matches!(res, KvCasResult::Conflict { .. }), "seed={seed:#018x} step={step}: expected CAS conflict, got {res:?}");
          } else {
            assert!(matches!(res, KvCasResult::Swapped { .. }), "seed={seed:#018x} step={step}: expected CAS swap, got {res:?}");
            if ttl_ms == Some(0) {
              model.get_mut(store).unwrap().remove(key);
            } else {
              model.get_mut(store).unwrap().insert(key.to_owned(), val);
            }
          }
        }
        88..=93 => {
          kv.compact().unwrap_or_else(|e| panic!("seed={seed:#018x} step={step}: compact failed: {e}"));
        }
        _ => {
          drop(kv);
          kv = open_kv();
        }
      }

      // Check full state equivalence on every compaction/reopen and every 10th step.
      if op >= 88 || step % 10 == 0 {
        for s in STORES {
          let expected_map = &model[s];
          for prefix in PREFIXES {
            let expected_keys: Vec<String> = expected_map.keys().filter(|k| prefix.is_none_or(|p| k.starts_with(p))).cloned().collect();
            let actual_keys = kv.list_keys(s, prefix);
            assert_eq!(actual_keys, expected_keys, "seed={seed:#018x} step={step}: list_keys(prefix={prefix:?}) mismatch in store {s}");
          }
          for k in KEYS {
            let expected_val = expected_map.get(k).cloned();
            let actual_val = kv.get(s, k);
            assert_eq!(actual_val, expected_val, "seed={seed:#018x} step={step}: get mismatch for ({s}, {k})");
            assert_eq!(kv.exists(s, k), expected_val.is_some(), "seed={seed:#018x} step={step}: exists mismatch for ({s}, {k})");
          }
        }
      }
    }

    // Final reopen verification for each seed (including prefix queries).
    drop(kv);
    let reopened = open_kv();
    for s in STORES {
      let expected_map = &model[s];
      for prefix in PREFIXES {
        let expected_keys: Vec<String> = expected_map.keys().filter(|k| prefix.is_none_or(|p| k.starts_with(p))).cloned().collect();
        assert_eq!(reopened.list_keys(s, prefix), expected_keys, "seed={seed:#018x} final reopen: list_keys(prefix={prefix:?}) mismatch in store {s}");
      }
      for (k, v) in expected_map {
        assert_eq!(reopened.get(s, k).as_deref(), Some(v.as_slice()), "seed={seed:#018x} final reopen: value mismatch for ({s}, {k})");
      }
    }
  }
}

#[test]
fn wal_corrupt_tail_truncation_syncs_and_propagates_io_errors() {
  let tmp = TempDir::new("kv-wal-trunc-sync");
  let wal_path = tmp.path().join("sync.wal");

  // 1. Corrupt-tail truncation with sync_on_write(true) truncates cleanly to the exact valid offset
  //    and allows subsequent O_APPEND writes to replay cleanly on reopen.
  let valid_len = {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("open WAL").with_sync_on_write(true));
    let kv = KvStore::new().with_backend(wal).expect("attach WAL");
    kv.set("app".to_owned(), "k1".to_owned(), b"v1".to_vec(), None).expect("set k1");
    std::fs::metadata(&wal_path).expect("stat WAL").len()
  };
  {
    let mut f = OpenOptions::new().append(true).open(&wal_path).expect("open for corrupt tail");
    f.write_all(&[0xFF, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x42]).expect("append corrupt tail");
    f.sync_data().expect("sync corrupt tail");
  }
  assert!(std::fs::metadata(&wal_path).expect("stat corrupt WAL").len() > valid_len);
  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen WAL").with_sync_on_write(true));
    let kv = KvStore::new().with_backend(wal).expect("load and truncate corrupt tail");
    assert_eq!(std::fs::metadata(&wal_path).expect("stat truncated WAL").len(), valid_len, "corrupt tail must be truncated to exact valid offset");
    assert_eq!(kv.get("app", "k1").as_deref(), Some(b"v1".as_slice()));
    kv.set("app".to_owned(), "k2".to_owned(), b"v2".to_vec(), None).expect("set k2 after truncation");
  }
  {
    let wal = Arc::new(PostcardWalBackend::open(&wal_path).expect("reopen WAL 2").with_sync_on_write(true));
    let kv = KvStore::new().with_backend(wal).expect("replay post-truncation writes");
    assert_eq!(kv.get("app", "k1").as_deref(), Some(b"v1".as_slice()));
    assert_eq!(kv.get("app", "k2").as_deref(), Some(b"v2".as_slice()));
  }

  // 2. When truncating a corrupt tail fails (e.g. read-only WAL file), load() must propagate the error.
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let ro_path = tmp.path().join("readonly.wal");
    let wal = Arc::new(PostcardWalBackend::open(&ro_path).expect("open ro WAL"));
    let kv = KvStore::new().with_backend(Arc::clone(&wal) as Arc<dyn KvBackend>).expect("attach ro WAL");
    kv.set("app".to_owned(), "k1".to_owned(), b"v1".to_vec(), None).expect("write frame");
    drop(kv);
    {
      let mut f = OpenOptions::new().append(true).open(&ro_path).expect("append corrupt tail");
      f.write_all(&[0xFF, 0x01, 0x02, 0x03]).expect("write corrupt tail");
    }
    let orig_perms = std::fs::metadata(&ro_path).expect("stat ro WAL").permissions();
    std::fs::set_permissions(&ro_path, std::fs::Permissions::from_mode(0o444)).expect("chmod 0444");
    let err = wal.load().expect_err("corrupt-tail truncation I/O error must be propagated, not swallowed");
    std::fs::set_permissions(&ro_path, orig_perms).expect("restore permissions");
    assert!(err.contains("truncation") || err.contains("truncate"), "unexpected error: {err}");
  }
}
