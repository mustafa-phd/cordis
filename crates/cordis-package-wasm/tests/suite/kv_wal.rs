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
