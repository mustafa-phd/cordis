//! Real compiled WASI cloud (`wasi:config/store`, `wasi:keyvalue/{store,atomics,batch}`, `wasi:logging/logging`) component tests.

use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, escape_wat_bytes};
use cordis_core::{Context, Fiber, FiberOptions, FiberSnapshot};
use cordis_package_wasm::{
  ComponentOptions, KvStore, VariablesStore, WasmHostError, WasmLogLevel, WasmPluginConfig, WasmPluginHandle, WasmPluginLoader, WasmPluginObserver, WasmResourceLimits, WasmTrapKind, WasmTrustPolicy,
};
use std::sync::{Arc, Mutex};

const CORE_ALLOC_WAT: &str = r#"
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 16384))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32) (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
"#;

async fn load_guest_handle(loader: &WasmPluginLoader, name: &str, wasm: Vec<u8>) -> Result<(Context, Fiber, WasmPluginHandle), WasmHostError> {
  let obs = WasmPluginObserver::default();
  let comp = loader.load_bytes(name, wasm, ComponentOptions::new().with_observer(obs.clone())).await?;
  let ctx = Context::new();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).map_err(|e| WasmHostError::GuestError(e.to_string()))?;
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().expect("WasmPluginHandle registered");
  Ok((ctx, fiber, handle))
}

/// Builds a `cordis:plugin/guest@1.0.0` component importing `wasi:config/store@<ver>`.
/// `on-call`:
///   - method `"get"` with key in payload -> returns `[0]` if Ok(None), `[1, val..]` if Ok(Some(val)), `[2, err..]` if Err(upstream/io)
///   - method `"get_all"` -> returns `[1, count, (klen, k.., vlen, v..)...]` if Ok, `[2, err..]` if Err
fn build_wasi_config_component(ver: &str) -> Vec<u8> {
  let wat = format!(
    r#"(component
  (import "wasi:config/store@{ver}" (instance $cfg
    (type $err-def (variant (case "upstream" string) (case "io" string)))
    (export "error" (type $err (eq $err-def)))
    (export "get" (func (param "key" string) (result (result (option string) (error $err)))))
    (export "get-all" (func (result (result (list (tuple string string)) (error $err)))))
  ))
  (alias export $cfg "get" (func $cfg-get))
  (alias export $cfg "get-all" (func $cfg-get-all))

  (core module $mem-mod {CORE_ALLOC_WAT})
  (core instance $mem-inst (instantiate $mem-mod))
  (alias core export $mem-inst "memory" (core memory $memory))
  (alias core export $mem-inst "realloc" (core func $realloc))

  (core func $c-get (canon lower (func $cfg-get) (memory $memory) (realloc $realloc)))
  (core func $c-get-all (canon lower (func $cfg-get-all) (memory $memory) (realloc $realloc)))

  (core module $impl
    (import "env" "memory" (memory 2))
    (import "env" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
    (import "env" "cfg-get" (func $cfg-get (param i32 i32 i32)))
    (import "env" "cfg-get-all" (func $cfg-get-all (param i32)))

    (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
    (func (export "dispose"))

    (func $ret-bytes (param $ptr i32) (param $len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get $ptr))
      (i32.store (i32.const 264) (local.get $len))
      (i32.const 256)
    )

    (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
      (local $out i32)
      (local $p i32)
      (local $l i32)
      (local $i i32)
      (local $n i32)
      (local $pos i32)
      (local $kp i32)
      (local $kl i32)
      (local $vp i32)
      (local $vl i32)
      ;; method len == 3 => "get", else "get_all"
      (if (i32.eq (local.get $ml) (i32.const 3))
        (then
          ;; result<option<string>, error>:
          ;; offset 0: result disc (0=Ok, 1=Err)
          ;; if Ok: offset 4: option disc (0=None, 1=Some), offset 8: ptr, offset 12: len
          ;; if Err: offset 4: error disc (0=upstream, 1=io), offset 8: ptr, offset 12: len
          (call $cfg-get (local.get $pp) (local.get $pl) (i32.const 512))
          (if (i32.eqz (i32.load8_u (i32.const 512)))
            (then
              (if (i32.eqz (i32.load8_u (i32.const 516)))
                (then
                  (i32.store8 (i32.const 1024) (i32.const 0))
                  (return (call $ret-bytes (i32.const 1024) (i32.const 1)))
                )
                (else
                  (local.set $p (i32.load (i32.const 520)))
                  (local.set $l (i32.load (i32.const 524)))
                  (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $l) (i32.const 1))))
                  (i32.store8 (local.get $out) (i32.const 1))
                  (memory.copy (i32.add (local.get $out) (i32.const 1)) (local.get $p) (local.get $l))
                  (return (call $ret-bytes (local.get $out) (i32.add (local.get $l) (i32.const 1))))
                )
              )
            )
            (else
              (local.set $p (i32.load (i32.const 520)))
              (local.set $l (i32.load (i32.const 524)))
              (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $l) (i32.const 1))))
              (i32.store8 (local.get $out) (i32.const 2))
              (memory.copy (i32.add (local.get $out) (i32.const 1)) (local.get $p) (local.get $l))
              (return (call $ret-bytes (local.get $out) (i32.add (local.get $l) (i32.const 1))))
            )
          )
        )
      )
      ;; get-all:
      ;; result<list<tuple<string, string>>, error>:
      ;; offset 0: result disc (0=Ok, 1=Err)
      ;; if Ok: offset 4: list ptr, offset 8: list len (each item is 16 bytes: kptr, klen, vptr, vlen)
      ;; if Err: offset 4: err disc, offset 8: ptr, offset 12: len
      (call $cfg-get-all (i32.const 512))
      (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0))
        (then
          (local.set $p (i32.load (i32.const 520)))
          (local.set $l (i32.load (i32.const 524)))
          (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $l) (i32.const 1))))
          (i32.store8 (local.get $out) (i32.const 2))
          (memory.copy (i32.add (local.get $out) (i32.const 1)) (local.get $p) (local.get $l))
          (return (call $ret-bytes (local.get $out) (i32.add (local.get $l) (i32.const 1))))
        )
      )
      (local.set $p (i32.load (i32.const 516)))
      (local.set $n (i32.load (i32.const 520)))
      (local.set $out (i32.const 2048))
      (i32.store8 (local.get $out) (i32.const 1))
      (i32.store8 (i32.add (local.get $out) (i32.const 1)) (local.get $n))
      (local.set $pos (i32.add (local.get $out) (i32.const 2)))
      (local.set $i (i32.const 0))
      (block $done
        (loop $lp
          (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
          (local.set $kp (i32.load (i32.add (local.get $p) (i32.mul (local.get $i) (i32.const 16)))))
          (local.set $kl (i32.load (i32.add (local.get $p) (i32.add (i32.mul (local.get $i) (i32.const 16)) (i32.const 4)))))
          (local.set $vp (i32.load (i32.add (local.get $p) (i32.add (i32.mul (local.get $i) (i32.const 16)) (i32.const 8)))))
          (local.set $vl (i32.load (i32.add (local.get $p) (i32.add (i32.mul (local.get $i) (i32.const 16)) (i32.const 12)))))
          (i32.store8 (local.get $pos) (local.get $kl))
          (local.set $pos (i32.add (local.get $pos) (i32.const 1)))
          (memory.copy (local.get $pos) (local.get $kp) (local.get $kl))
          (local.set $pos (i32.add (local.get $pos) (local.get $kl)))
          (i32.store8 (local.get $pos) (local.get $vl))
          (local.set $pos (i32.add (local.get $pos) (i32.const 1)))
          (memory.copy (local.get $pos) (local.get $vp) (local.get $vl))
          (local.set $pos (i32.add (local.get $pos) (local.get $vl)))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br $lp)
        )
      )
      (call $ret-bytes (local.get $out) (i32.sub (local.get $pos) (local.get $out)))
    )
  )

  (core instance $impl_inst (instantiate $impl (with "env" (instance
    (export "memory" (memory $memory))
    (export "realloc" (func $realloc))
    (export "cfg-get" (func $c-get))
    (export "cfg-get-all" (func $c-get-all))
  ))))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)"#
  );
  wat::parse_str(&wat).expect("parse wasi:config component WAT")
}

#[tokio::test]
async fn wasi_config_store_rc1_and_draft_get_and_get_all() {
  for ver in ["0.2.0-rc.1", "0.2.0-draft-2024-09-27"] {
    let vars = VariablesStore::new();
    vars.set("allowed_a", "alpha");
    vars.set("allowed_b", "beta");
    vars.set("secret_key", "do-not-leak");

    let loader =
      WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_variables_store(vars).with_allowed_variables(["allowed_a", "allowed_b", "missing_ok"]);

    let (_ctx, _fiber, handle) = load_guest_handle(&loader, "cfg-plugin", build_wasi_config_component(ver)).await.unwrap();

    // Permitted existing key -> [1, b"alpha"]
    let res = handle.call_service("s", "get", b"allowed_a".to_vec()).await.unwrap();
    assert_eq!(res[0], 1, "version {ver} expected Ok(Some)");
    assert_eq!(&res[1..], b"alpha");

    // Permitted missing key -> [0]
    let res = handle.call_service("s", "get", b"missing_ok".to_vec()).await.unwrap();
    assert_eq!(res, vec![0], "version {ver} expected Ok(None)");

    // Denied key -> [2, err...]
    let res = handle.call_service("s", "get", b"secret_key".to_vec()).await.unwrap();
    assert_eq!(res[0], 2, "version {ver} expected Err(upstream)");
    let msg = String::from_utf8_lossy(&res[1..]);
    assert!(msg.contains("capability denied"), "unexpected error: {msg}");

    // get-all -> filtered strictly through allowed_variables (sorted: allowed_a, allowed_b)
    let res = handle.call_service("s", "get_all", Vec::new()).await.unwrap();
    assert_eq!(res[0], 1, "version {ver} expected Ok(list)");
    assert_eq!(res[1], 2, "only 2 permitted keys should be returned");
    let mut off = 2usize;
    let mut pairs = Vec::new();
    for _ in 0..res[1] {
      let kl = res[off] as usize;
      off += 1;
      let k = String::from_utf8(res[off..off + kl].to_vec()).unwrap();
      off += kl;
      let vl = res[off] as usize;
      off += 1;
      let v = String::from_utf8(res[off..off + vl].to_vec()).unwrap();
      off += vl;
      pairs.push((k, v));
    }
    assert_eq!(pairs, vec![("allowed_a".to_owned(), "alpha".to_owned()), ("allowed_b".to_owned(), "beta".to_owned())]);
  }
}

#[tokio::test]
async fn wasi_config_store_fails_closed_without_store_and_enforces_payload_limit() {
  // 1. Missing VariablesStore fails closed
  let loader_no_store = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_variables(["allowed_a"]);
  let (_ctx1, _fiber1, handle1) = load_guest_handle(&loader_no_store, "cfg-no-store", build_wasi_config_component("0.2.0-rc.1")).await.unwrap();
  let res_get = handle1.call_service("s", "get", b"allowed_a".to_vec()).await.unwrap();
  assert_eq!(res_get[0], 2);
  assert!(String::from_utf8_lossy(&res_get[1..]).contains("not attached"));
  let res_all = handle1.call_service("s", "get_all", Vec::new()).await.unwrap();
  assert_eq!(res_all[0], 2);
  assert!(String::from_utf8_lossy(&res_all[1..]).contains("not attached"));

  // 2. Payload limit enforced on key and value
  let vars = VariablesStore::new();
  vars.set("big", "x".repeat(120));
  let limits = WasmResourceLimits { max_payload_bytes: 96, ..WasmResourceLimits::default() };
  let loader_small = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_variables_store(vars).with_allowed_variables(["big"]);
  let (_ctx2, _fiber2, handle2) = load_guest_handle(&loader_small, "cfg-small", build_wasi_config_component("0.2.0-rc.1")).await.unwrap();
  let res_big_val = handle2.call_service("s", "get", b"big".to_vec()).await.unwrap();
  assert_eq!(res_big_val[0], 2);
  assert!(String::from_utf8_lossy(&res_big_val[1..]).contains("exceeds maximum allowed"));
  let res_big_all = handle2.call_service("s", "get_all", Vec::new()).await.unwrap();
  assert_eq!(res_big_all[0], 2);
  assert!(String::from_utf8_lossy(&res_big_all[1..]).contains("exceeds maximum allowed"));
}

/// Builds a `cordis:plugin/guest@1.0.0` component importing `wasi:keyvalue/{store,atomics,batch}@<ver>`.
/// `is_draft2`: controls `batch.get-many` return layout (`list<tuple<string, option<list<u8>>>>` vs `list<option<tuple<string, list<u8>>>>`).
/// `on-call` methods:
///   - `"crud"`: open("app"), set("k1","v1"), exists("k1"), get("k1"), delete("k1"), exists("k1") -> `[exists1, exists2, v1..]`
///   - `"list"`: open("app"), loops `list-keys` with cursor until cursor is None -> `[pages_count, total_keys]`
///   - `"incr"`: open("app"), increment("ctr", 5), increment("ctr", -2) -> 8-byte LE i64
///   - `"cas_ok"`: open("app"), cas::new("ck"), swap(cas, "v2") -> `[0]` on Ok, `[1]` on CasFailed, `[2]` on StoreError
///   - `"cas_conflict"`: open("app"), cas::new("ck"), set("ck","host-race"), swap(cas, "v2") -> retries on CasFailed after reading current() -> `[1, cur_len, cur.., retry_ok]`
///   - `"batch"`: open("app"), set-many([("a","1"),("b","2")]), get-many(["a","missing","b"]), delete-many(["a","b"]), exists("a") -> `[hit_count, exists_after]`
///   - `"open"` (payload = store name): open(payload) -> `[0]` if Ok, `[1]` if no-such-store, `[2]` if access-denied, `[3]` if other
///   - `"set_big"` (payload = value): open("app"), set("k", payload) -> `[0]` if Ok, `[1..=3]` if Err
///   - `"leak_buckets"` (payload = count byte): opens `count` buckets without dropping -> `[opened_count, last_err_tag]`
fn build_wasi_kv_component(ver: &str, is_draft2: bool) -> Vec<u8> {
  let get_many_ret = if is_draft2 { "(list (tuple string (option (list u8))))" } else { "(list (option (tuple string (list u8))))" };
  // In draft2: each element is tuple<string, option<list<u8>>> = 20 bytes: [kptr:4, klen:4, opt_disc:4, vptr:4, vlen:4]
  // In draft:  each element is option<tuple<string, list<u8>>> = 20 bytes: [opt_disc:4, kptr:4, klen:4, vptr:4, vlen:4]
  let hit_check_offset = if is_draft2 { 8 } else { 0 };
  let wat = format!(
    r#"(component
  (import "wasi:keyvalue/store@{ver}" (instance $kv-store
    (type $err-def (variant (case "no-such-store") (case "access-denied") (case "other" string)))
    (export "error" (type $err (eq $err-def)))
    (type $kr-def (record (field "keys" (list string)) (field "cursor" (option string))))
    (export "key-response" (type $kr (eq $kr-def)))
    (export "bucket" (type $bucket (sub resource)))
    (export "open" (func (param "identifier" string) (result (result (own $bucket) (error $err)))))
    (export "[method]bucket.get" (func (param "self" (borrow $bucket)) (param "key" string) (result (result (option (list u8)) (error $err)))))
    (export "[method]bucket.set" (func (param "self" (borrow $bucket)) (param "key" string) (param "value" (list u8)) (result (result (error $err)))))
    (export "[method]bucket.delete" (func (param "self" (borrow $bucket)) (param "key" string) (result (result (error $err)))))
    (export "[method]bucket.exists" (func (param "self" (borrow $bucket)) (param "key" string) (result (result bool (error $err)))))
    (export "[method]bucket.list-keys" (func (param "self" (borrow $bucket)) (param "cursor" (option string)) (result (result $kr (error $err)))))
  ))
  (alias export $kv-store "bucket" (type $bucket-ty))
  (alias export $kv-store "error" (type $err-ty))

  (import "wasi:keyvalue/atomics@{ver}" (instance $kv-atomics
    (alias outer 1 $bucket-ty (type $b-outer))
    (export "bucket" (type $b (eq $b-outer)))
    (alias outer 1 $err-ty (type $e-outer))
    (export "error" (type $e (eq $e-outer)))
    (export "cas" (type $cas (sub resource)))
    (type $ce-def (variant (case "store-error" $e) (case "cas-failed" (own $cas))))
    (export "cas-error" (type $ce (eq $ce-def)))
    (export "increment" (func (param "bucket" (borrow $b)) (param "key" string) (param "delta" s64) (result (result s64 (error $e)))))
    (export "swap" (func (param "cas" (own $cas)) (param "value" (list u8)) (result (result (error $ce)))))
    (export "[static]cas.new" (func (param "bucket" (borrow $b)) (param "key" string) (result (result (own $cas) (error $e)))))
    (export "[method]cas.current" (func (param "self" (borrow $cas)) (result (result (option (list u8)) (error $e)))))
  ))
  (alias export $kv-atomics "cas" (type $cas-ty))

  (import "wasi:keyvalue/batch@{ver}" (instance $kv-batch
    (alias outer 1 $bucket-ty (type $b-outer))
    (export "bucket" (type $b (eq $b-outer)))
    (alias outer 1 $err-ty (type $e-outer))
    (export "error" (type $e (eq $e-outer)))
    (export "get-many" (func (param "bucket" (borrow $b)) (param "keys" (list string)) (result (result {get_many_ret} (error $e)))))
    (export "set-many" (func (param "bucket" (borrow $b)) (param "key-values" (list (tuple string (list u8)))) (result (result (error $e)))))
    (export "delete-many" (func (param "bucket" (borrow $b)) (param "keys" (list string)) (result (result (error $e)))))
  ))

  (alias export $kv-store "open" (func $f-open))
  (alias export $kv-store "[method]bucket.get" (func $f-get))
  (alias export $kv-store "[method]bucket.set" (func $f-set))
  (alias export $kv-store "[method]bucket.delete" (func $f-del))
  (alias export $kv-store "[method]bucket.exists" (func $f-exists))
  (alias export $kv-store "[method]bucket.list-keys" (func $f-list))
  (alias export $kv-atomics "increment" (func $f-incr))
  (alias export $kv-atomics "swap" (func $f-swap))
  (alias export $kv-atomics "[static]cas.new" (func $f-cas-new))
  (alias export $kv-atomics "[method]cas.current" (func $f-cas-cur))
  (alias export $kv-batch "get-many" (func $f-get-many))
  (alias export $kv-batch "set-many" (func $f-set-many))
  (alias export $kv-batch "delete-many" (func $f-del-many))

  (core module $mem-mod
    {CORE_ALLOC_WAT}
    (data (i32.const 1024) "app")
    (data (i32.const 1032) "k1")
    (data (i32.const 1040) "v1")
    (data (i32.const 1048) "ctr")
    (data (i32.const 1056) "ck")
    (data (i32.const 1064) "v2")
    (data (i32.const 1072) "host-race")
    (data (i32.const 1088) "a")
    (data (i32.const 1096) "1")
    (data (i32.const 1104) "b")
    (data (i32.const 1112) "2")
    (data (i32.const 1120) "missing")
  )
  (core instance $mem-inst (instantiate $mem-mod))
  (alias core export $mem-inst "memory" (core memory $memory))
  (alias core export $mem-inst "realloc" (core func $realloc))

  (core func $c-open (canon lower (func $f-open) (memory $memory) (realloc $realloc)))
  (core func $c-get (canon lower (func $f-get) (memory $memory) (realloc $realloc)))
  (core func $c-set (canon lower (func $f-set) (memory $memory) (realloc $realloc)))
  (core func $c-del (canon lower (func $f-del) (memory $memory) (realloc $realloc)))
  (core func $c-exists (canon lower (func $f-exists) (memory $memory) (realloc $realloc)))
  (core func $c-list (canon lower (func $f-list) (memory $memory) (realloc $realloc)))
  (core func $c-bdrop (canon resource.drop $bucket-ty))
  (core func $c-incr (canon lower (func $f-incr) (memory $memory) (realloc $realloc)))
  (core func $c-swap (canon lower (func $f-swap) (memory $memory) (realloc $realloc)))
  (core func $c-cas-new (canon lower (func $f-cas-new) (memory $memory) (realloc $realloc)))
  (core func $c-cas-cur (canon lower (func $f-cas-cur) (memory $memory) (realloc $realloc)))
  (core func $c-cdrop (canon resource.drop $cas-ty))
  (core func $c-get-many (canon lower (func $f-get-many) (memory $memory) (realloc $realloc)))
  (core func $c-set-many (canon lower (func $f-set-many) (memory $memory) (realloc $realloc)))
  (core func $c-del-many (canon lower (func $f-del-many) (memory $memory) (realloc $realloc)))

  (core module $impl
    (import "env" "memory" (memory 2))
    (import "env" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
    (import "env" "open" (func $open (param i32 i32 i32)))
    (import "env" "get" (func $get (param i32 i32 i32 i32)))
    (import "env" "set" (func $set (param i32 i32 i32 i32 i32 i32)))
    (import "env" "del" (func $del (param i32 i32 i32 i32)))
    (import "env" "exists" (func $exists (param i32 i32 i32 i32)))
    (import "env" "list" (func $list (param i32 i32 i32 i32 i32)))
    (import "env" "bdrop" (func $bdrop (param i32)))
    (import "env" "incr" (func $incr (param i32 i32 i32 i64 i32)))
    (import "env" "swap" (func $swap (param i32 i32 i32 i32)))
    (import "env" "cas-new" (func $cas-new (param i32 i32 i32 i32)))
    (import "env" "cas-cur" (func $cas-cur (param i32 i32)))
    (import "env" "cdrop" (func $cdrop (param i32)))
    (import "env" "get-many" (func $get-many (param i32 i32 i32 i32)))
    (import "env" "set-many" (func $set-many (param i32 i32 i32 i32)))
    (import "env" "del-many" (func $del-many (param i32 i32 i32 i32)))

    (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
    (func (export "dispose"))

    (func $ret (param $p i32) (param $l i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get $p))
      (i32.store (i32.const 264) (local.get $l))
      (i32.const 256)
    )

    ;; Returns bucket handle or -1 on error (stores error disc+1 at 2048)
    (func $open-app (result i32)
      (call $open (i32.const 1024) (i32.const 3) (i32.const 512))
      (if (i32.eqz (i32.load8_u (i32.const 512)))
        (then (return (i32.load (i32.const 516))))
      )
      (i32.store8 (i32.const 2048) (i32.add (i32.load8_u (i32.const 516)) (i32.const 1)))
      (i32.const -1)
    )

    (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
      (local $b i32)
      (local $c1 i32)
      (local $c2 i32)
      (local $e1 i32)
      (local $e2 i32)
      (local $vp i32)
      (local $vl i32)
      (local $pages i32)
      (local $total i32)
      (local $has_cur i32)
      (local $cp i32)
      (local $cl i32)
      (local $i i32)
      (local $n i32)
      (local $hits i32)
      (local $m0 i32)
      (local.set $m0 (i32.load8_u (local.get $mp)))

      ;; "open" (m0 == 'o' = 111)
      (if (i32.eq (local.get $m0) (i32.const 111))
        (then
          (call $open (local.get $pp) (local.get $pl) (i32.const 512))
          (if (i32.eqz (i32.load8_u (i32.const 512)))
            (then
              (call $bdrop (i32.load (i32.const 516)))
              (i32.store8 (i32.const 2048) (i32.const 0))
            )
            (else
              ;; error variant: 0=no-such-store -> 1, 1=access-denied -> 2, 2=other -> 3
              (i32.store8 (i32.const 2048) (i32.add (i32.load8_u (i32.const 516)) (i32.const 1)))
            )
          )
          (return (call $ret (i32.const 2048) (i32.const 1)))
        )
      )

      ;; "crud" (m0 == 'c' = 99 && ml == 4)
      (if (i32.and (i32.eq (local.get $m0) (i32.const 99)) (i32.eq (local.get $ml) (i32.const 4)))
        (then
          (local.set $b (call $open-app))
          (call $set (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 1040) (i32.const 2) (i32.const 512))
          (call $exists (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 512))
          (local.set $e1 (i32.load8_u (i32.const 516)))
          (call $get (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 512))
          ;; result<option<list<u8>>, error>: 0:res_disc, 4:opt_disc, 8:ptr, 12:len
          (local.set $vp (i32.load (i32.const 520)))
          (local.set $vl (i32.load (i32.const 524)))
          (call $del (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 512))
          (call $exists (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 512))
          (local.set $e2 (i32.load8_u (i32.const 516)))
          (call $bdrop (local.get $b))
          (i32.store8 (i32.const 2048) (local.get $e1))
          (i32.store8 (i32.const 2049) (local.get $e2))
          (memory.copy (i32.const 2050) (local.get $vp) (local.get $vl))
          (return (call $ret (i32.const 2048) (i32.add (i32.const 2) (local.get $vl))))
        )
      )

      ;; "list" (m0 == 'l' = 108 && ml == 4)
      (if (i32.and (i32.eq (local.get $m0) (i32.const 108)) (i32.eq (local.get $ml) (i32.const 4)))
        (then
          (local.set $b (call $open-app))
          (local.set $has_cur (i32.const 0))
          (local.set $cp (i32.const 0))
          (local.set $cl (i32.const 0))
          (local.set $pages (i32.const 0))
          (local.set $total (i32.const 0))
          (block $ldone
            (loop $llp
              ;; list-keys(bucket, has_cur, cur_ptr, cur_len, retptr)
              ;; result<key-response, error>:
              ;; 0: res_disc, 4: keys_ptr, 8: keys_len, 12: cur_opt_disc, 16: cur_ptr, 20: cur_len
              (call $list (local.get $b) (local.get $has_cur) (local.get $cp) (local.get $cl) (i32.const 512))
              (br_if $ldone (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)))
              (local.set $pages (i32.add (local.get $pages) (i32.const 1)))
              (local.set $total (i32.add (local.get $total) (i32.load (i32.const 520))))
              (local.set $has_cur (i32.load8_u (i32.const 524)))
              (br_if $ldone (i32.eqz (local.get $has_cur)))
              (local.set $cp (i32.load (i32.const 528)))
              (local.set $cl (i32.load (i32.const 532)))
              (br $llp)
            )
          )
          (call $bdrop (local.get $b))
          (i32.store8 (i32.const 2048) (local.get $pages))
          (i32.store8 (i32.const 2049) (local.get $total))
          (return (call $ret (i32.const 2048) (i32.const 2)))
        )
      )

      ;; "incr" (m0 == 'i' = 105)
      (if (i32.eq (local.get $m0) (i32.const 105))
        (then
          (local.set $b (call $open-app))
          ;; result<s64, error>: align 8 => 0: res_disc, 8: i64 val
          (call $incr (local.get $b) (i32.const 1048) (i32.const 3) (i64.const 5) (i32.const 512))
          (call $incr (local.get $b) (i32.const 1048) (i32.const 3) (i64.const -2) (i32.const 512))
          (call $bdrop (local.get $b))
          (i64.store (i32.const 2048) (i64.load (i32.const 520)))
          (return (call $ret (i32.const 2048) (i32.const 8)))
        )
      )

      ;; "cas_ok" (m0 == 'c' && ml == 6)
      (if (i32.and (i32.eq (local.get $m0) (i32.const 99)) (i32.eq (local.get $ml) (i32.const 6)))
        (then
          (local.set $b (call $open-app))
          (call $cas-new (local.get $b) (i32.const 1056) (i32.const 2) (i32.const 512))
          (local.set $c1 (i32.load (i32.const 516)))
          (call $swap (local.get $c1) (i32.const 1064) (i32.const 2) (i32.const 512))
          (call $bdrop (local.get $b))
          (i32.store8 (i32.const 2048) (i32.load8_u (i32.const 512)))
          (return (call $ret (i32.const 2048) (i32.const 1)))
        )
      )

      ;; "cas_conflict" (m0 == 'c' && ml == 12)
      (if (i32.and (i32.eq (local.get $m0) (i32.const 99)) (i32.eq (local.get $ml) (i32.const 12)))
        (then
          (local.set $b (call $open-app))
          (call $cas-new (local.get $b) (i32.const 1056) (i32.const 2) (i32.const 512))
          (local.set $c1 (i32.load (i32.const 516)))
          ;; Concurrent update before swap
          (call $set (local.get $b) (i32.const 1056) (i32.const 2) (i32.const 1072) (i32.const 9) (i32.const 512))
          ;; swap returns result<_, cas-error>:
          ;; 0: res_disc (1=Err), 4: cas-error disc (0=store-error, 1=cas-failed), 8: new_cas handle
          (call $swap (local.get $c1) (i32.const 1064) (i32.const 2) (i32.const 512))
          (local.set $e1 (i32.load8_u (i32.const 516)))
          (local.set $c2 (i32.load (i32.const 520)))
          ;; Read current() from returned cas handle
          (call $cas-cur (local.get $c2) (i32.const 512))
          (local.set $vp (i32.load (i32.const 520)))
          (local.set $vl (i32.load (i32.const 524)))
          ;; Retry swap with refreshed cas handle
          (call $swap (local.get $c2) (i32.const 1064) (i32.const 2) (i32.const 512))
          (local.set $e2 (i32.load8_u (i32.const 512)))
          (call $bdrop (local.get $b))
          (i32.store8 (i32.const 2048) (local.get $e1))
          (i32.store8 (i32.const 2049) (local.get $vl))
          (memory.copy (i32.const 2050) (local.get $vp) (local.get $vl))
          (i32.store8 (i32.add (i32.const 2050) (local.get $vl)) (local.get $e2))
          (return (call $ret (i32.const 2048) (i32.add (i32.const 3) (local.get $vl))))
        )
      )

      ;; "batch" (m0 == 'b' = 98)
      (if (i32.eq (local.get $m0) (i32.const 98))
        (then
          (local.set $b (call $open-app))
          ;; set-many: 2 entries at 3072: [("a","1"), ("b","2")] (16 bytes each)
          (i32.store (i32.const 3072) (i32.const 1088))
          (i32.store (i32.const 3076) (i32.const 1))
          (i32.store (i32.const 3080) (i32.const 1096))
          (i32.store (i32.const 3084) (i32.const 1))
          (i32.store (i32.const 3088) (i32.const 1104))
          (i32.store (i32.const 3092) (i32.const 1))
          (i32.store (i32.const 3096) (i32.const 1112))
          (i32.store (i32.const 3100) (i32.const 1))
          (call $set-many (local.get $b) (i32.const 3072) (i32.const 2) (i32.const 512))
          ;; get-many keys at 3200: ["a", "missing", "b"] (8 bytes each)
          (i32.store (i32.const 3200) (i32.const 1088))
          (i32.store (i32.const 3204) (i32.const 1))
          (i32.store (i32.const 3208) (i32.const 1120))
          (i32.store (i32.const 3212) (i32.const 7))
          (i32.store (i32.const 3216) (i32.const 1104))
          (i32.store (i32.const 3220) (i32.const 1))
          (call $get-many (local.get $b) (i32.const 3200) (i32.const 3) (i32.const 512))
          (local.set $vp (i32.load (i32.const 516)))
          (local.set $n (i32.load (i32.const 520)))
          (local.set $hits (i32.const 0))
          (local.set $i (i32.const 0))
          (block $bdone
            (loop $blp
              (br_if $bdone (i32.ge_u (local.get $i) (local.get $n)))
              (if (i32.ne (i32.load8_u (i32.add (local.get $vp) (i32.add (i32.mul (local.get $i) (i32.const 20)) (i32.const {hit_check_offset})))) (i32.const 0))
                (then (local.set $hits (i32.add (local.get $hits) (i32.const 1))))
              )
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $blp)
            )
          )
          ;; delete-many ["a", "b"] at 3264
          (i32.store (i32.const 3264) (i32.const 1088))
          (i32.store (i32.const 3268) (i32.const 1))
          (i32.store (i32.const 3272) (i32.const 1104))
          (i32.store (i32.const 3276) (i32.const 1))
          (call $del-many (local.get $b) (i32.const 3264) (i32.const 2) (i32.const 512))
          (call $exists (local.get $b) (i32.const 1088) (i32.const 1) (i32.const 512))
          (local.set $e1 (i32.load8_u (i32.const 516)))
          (call $bdrop (local.get $b))
          (i32.store8 (i32.const 2048) (local.get $hits))
          (i32.store8 (i32.const 2049) (local.get $e1))
          (return (call $ret (i32.const 2048) (i32.const 2)))
        )
      )

      ;; "set_big" (m0 == 's' = 115): pl==0 writes 64-byte slice from guest memory; pl==1 reads "k1"; else writes payload
      (if (i32.eq (local.get $m0) (i32.const 115))
        (then
          (local.set $b (call $open-app))
          (if (i32.eqz (local.get $pl))
            (then
              (call $set (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 4096) (i32.const 64) (i32.const 512))
            )
            (else
              (if (i32.eq (local.get $pl) (i32.const 1))
                (then (call $get (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 512)))
                (else (call $set (local.get $b) (i32.const 1032) (i32.const 2) (local.get $pp) (local.get $pl) (i32.const 512)))
              )
            )
          )
          (if (i32.eqz (i32.load8_u (i32.const 512)))
            (then (i32.store8 (i32.const 2048) (i32.const 0)))
            (else (i32.store8 (i32.const 2048) (i32.add (i32.load8_u (i32.const 516)) (i32.const 1))))
          )
          (call $bdrop (local.get $b))
          (return (call $ret (i32.const 2048) (i32.const 1)))
        )
      )

      ;; "leak_buckets" (m0 == 'l' && ml > 4)
      (local.set $n (i32.load8_u (local.get $pp)))
      (local.set $i (i32.const 0))
      (local.set $e1 (i32.const 0))
      (block $kdone
        (loop $klp
          (br_if $kdone (i32.ge_u (local.get $i) (local.get $n)))
          (call $open (i32.const 1024) (i32.const 3) (i32.const 512))
          (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0))
            (then
              (local.set $e1 (i32.add (i32.load8_u (i32.const 516)) (i32.const 1)))
              (br $kdone)
            )
          )
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br $klp)
        )
      )
      (i32.store8 (i32.const 2048) (local.get $i))
      (i32.store8 (i32.const 2049) (local.get $e1))
      (call $ret (i32.const 2048) (i32.const 2))
    )
  )

  (core instance $impl_inst (instantiate $impl (with "env" (instance
    (export "memory" (memory $memory))
    (export "realloc" (func $realloc))
    (export "open" (func $c-open))
    (export "get" (func $c-get))
    (export "set" (func $c-set))
    (export "del" (func $c-del))
    (export "exists" (func $c-exists))
    (export "list" (func $c-list))
    (export "bdrop" (func $c-bdrop))
    (export "incr" (func $c-incr))
    (export "swap" (func $c-swap))
    (export "cas-new" (func $c-cas-new))
    (export "cas-cur" (func $c-cas-cur))
    (export "cdrop" (func $c-cdrop))
    (export "get-many" (func $c-get-many))
    (export "set-many" (func $c-set-many))
    (export "del-many" (func $c-del-many))
  ))))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)"#
  );
  wat::parse_str(&wat).expect("parse wasi:keyvalue component WAT")
}

#[tokio::test]
async fn wasi_keyvalue_store_atomics_and_batch_draft_and_draft2() {
  for (ver, is_draft2) in [("0.2.0-draft", false), ("0.2.0-draft2", true)] {
    let kv = KvStore::new();
    let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);

    let (_ctx, _fiber, handle) = load_guest_handle(&loader, "kv-plugin", build_wasi_kv_component(ver, is_draft2)).await.unwrap();

    // 1. CRUD: set, exists(true), get, delete, exists(false)
    let crud = handle.call_service("s", "crud", Vec::new()).await.unwrap();
    assert_eq!(crud, b"\x01\x00v1", "CRUD mismatch on {ver}");

    // 2. Atomics: increment (+5, -2 -> 3)
    let incr = handle.call_service("s", "incr", Vec::new()).await.unwrap();
    assert_eq!(i64::from_le_bytes(incr.try_into().unwrap()), 3, "increment mismatch on {ver}");

    // 3. Atomics: CAS success on missing key -> sets "v2"
    let cas_ok = handle.call_service("s", "cas_ok", Vec::new()).await.unwrap();
    assert_eq!(cas_ok, vec![0], "cas_ok mismatch on {ver}");
    assert_eq!(kv.get("app", "ck").as_deref(), Some(&b"v2"[..]));

    // 4. Atomics: CAS conflict -> returns cas-failed with refreshed current() = "host-race", then retry succeeds
    let cas_conflict = handle.call_service("s", "cas_conflict", Vec::new()).await.unwrap();
    assert_eq!(cas_conflict[0], 1, "expected CasFailed discriminant on {ver}");
    let cur_len = cas_conflict[1] as usize;
    assert_eq!(&cas_conflict[2..2 + cur_len], b"host-race");
    assert_eq!(cas_conflict[2 + cur_len], 0, "expected retry swap Ok on {ver}");
    assert_eq!(kv.get("app", "ck").as_deref(), Some(&b"v2"[..]));

    // 5. Batch: set-many, get-many (2 hits out of 3), delete-many, exists(false)
    let batch = handle.call_service("s", "batch", Vec::new()).await.unwrap();
    assert_eq!(batch, vec![2, 0], "batch mismatch on {ver}");
  }
}

#[tokio::test]
async fn wasi_keyvalue_list_keys_cursor_pagination() {
  let kv = KvStore::new();
  for i in 0..8 {
    kv.set("app".to_owned(), format!("key_{i:02}"), b"v".to_vec(), None).unwrap();
  }
  // Small max_payload_bytes forces multiple cursor pages
  let limits = WasmResourceLimits { max_payload_bytes: 28, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_kv_store(kv).with_allowed_kv_stores(["app"]);

  let (_ctx, _fiber, handle) = load_guest_handle(&loader, "kv-list", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();
  let res = handle.call_service("s", "list", Vec::new()).await.unwrap();
  assert!(res[0] >= 2, "expected multiple pages, got {} pages", res[0]);
  assert_eq!(res[1], 8, "expected all 8 keys across pages");
}

#[tokio::test]
async fn wasi_keyvalue_capability_denial_missing_store_payload_and_resource_limits() {
  // 1. Denied store -> access-denied (tag 2)
  let kv = KvStore::new();
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);
  let (_ctx, _fiber, handle) = load_guest_handle(&loader, "kv-neg", build_wasi_kv_component("0.2.0-draft", false)).await.unwrap();
  assert_eq!(handle.call_service("s", "open", b"forbidden".to_vec()).await.unwrap(), vec![2]);
  assert_eq!(kv.total_keys(), 0);

  // 2. Missing KvStore -> no-such-store (tag 1)
  let loader_no_kv = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_kv_stores(["app"]);
  let (_ctx_no, _fiber_no, handle_no) = load_guest_handle(&loader_no_kv, "kv-none", build_wasi_kv_component("0.2.0-draft", false)).await.unwrap();
  assert_eq!(handle_no.call_service("s", "open", b"app".to_vec()).await.unwrap(), vec![1]);

  // 3. Payload limit on value -> other (tag 3) on both write and read; host store untouched on rejected write
  let limits_small = WasmResourceLimits { max_payload_bytes: 16, ..WasmResourceLimits::default() };
  let kv_small = KvStore::new();
  let loader_small = WasmPluginLoader::new(limits_small).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_kv_store(kv_small.clone()).with_allowed_kv_stores(["app"]);
  let (_ctx_sm, _fiber_sm, handle_sm) = load_guest_handle(&loader_small, "kv-small", build_wasi_kv_component("0.2.0-draft", false)).await.unwrap();
  // Write 64 bytes -> rejected with Error::Other (tag 3) and store remains empty
  assert_eq!(handle_sm.call_service("s", "set_big", Vec::new()).await.unwrap(), vec![3]);
  assert_eq!(kv_small.total_keys(), 0);
  // Write 16 bytes -> accepted
  assert_eq!(handle_sm.call_service("s", "set_big", vec![b'a'; 16]).await.unwrap(), vec![0]);
  // Read pre-populated 64-byte value -> rejected with Error::Other (tag 3)
  kv_small.set("app".to_owned(), "k1".to_owned(), vec![b'z'; 64], None).unwrap();
  assert_eq!(handle_sm.call_service("s", "set_big", vec![1]).await.unwrap(), vec![3]);

  // 4. Resource table limit (max_wasi_resources = 3)
  let limits_res = WasmResourceLimits { max_wasi_resources: 3, ..WasmResourceLimits::default() };
  let loader_res = WasmPluginLoader::new(limits_res).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_kv_store(KvStore::new()).with_allowed_kv_stores(["app"]);
  let (_ctx_r, _fiber_r, handle_r) = load_guest_handle(&loader_res, "kv-res", build_wasi_kv_component("0.2.0-draft", false)).await.unwrap();
  let leak = handle_r.call_service("s", "leak_buckets", vec![10]).await.unwrap();
  assert_eq!(leak[0], 3, "expected exactly 3 buckets before max_wasi_resources cap");
  assert_eq!(leak[1], 3, "expected Error::Other (tag 3) when resource table is full");
}

/// Builds a `cordis:plugin/guest@1.0.0` component importing `wasi:logging/logging@0.1.0-draft`.
/// `on-call`:
///   - method `"all"`: emits all 6 WASI log levels (trace..critical), with and without context
///   - method `"long"`: emits a 200-byte message
///   - method `"spin"` (payload = count byte): calls `log` `count` times
fn build_wasi_logging_component() -> Vec<u8> {
  let long_msg = "L".repeat(200);
  let wat = format!(
    r#"(component
  (import "wasi:logging/logging@0.1.0-draft" (instance $wlog
    (type $lvl-def (enum "trace" "debug" "info" "warn" "error" "critical"))
    (export "level" (type $lvl (eq $lvl-def)))
    (export "log" (func (param "level" $lvl) (param "context" string) (param "message" string)))
  ))
  (alias export $wlog "log" (func $f-log))

  (core module $mem-mod
    {CORE_ALLOC_WAT}
    (data (i32.const 1024) "ctx")
    (data (i32.const 1032) "hello")
    (data (i32.const 1040) "{long_msg}")
  )
  (core instance $mem-inst (instantiate $mem-mod))
  (alias core export $mem-inst "memory" (core memory $memory))
  (alias core export $mem-inst "realloc" (core func $realloc))
  (core func $c-log (canon lower (func $f-log) (memory $memory) (realloc $realloc)))

  (core module $impl
    (import "env" "memory" (memory 2))
    (import "env" "log" (func $log (param i32 i32 i32 i32 i32)))

    (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
    (func (export "dispose"))

    (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
      (local $i i32)
      (local $n i32)
      (local $m0 i32)
      (local.set $m0 (i32.load8_u (local.get $mp)))
      ;; "all" ('a' = 97)
      (if (i32.eq (local.get $m0) (i32.const 97))
        (then
          (call $log (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1032) (i32.const 5))
          (call $log (i32.const 1) (i32.const 1024) (i32.const 3) (i32.const 1032) (i32.const 5))
          (call $log (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 1032) (i32.const 5))
          (call $log (i32.const 3) (i32.const 1024) (i32.const 3) (i32.const 1032) (i32.const 5))
          (call $log (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 1032) (i32.const 5))
          (call $log (i32.const 5) (i32.const 1024) (i32.const 3) (i32.const 1032) (i32.const 5))
        )
      )
      ;; "long" ('l' = 108)
      (if (i32.eq (local.get $m0) (i32.const 108))
        (then
          (call $log (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 1040) (i32.const 200))
        )
      )
      ;; "spin" ('s' = 115)
      (if (i32.eq (local.get $m0) (i32.const 115))
        (then
          (local.set $n (i32.load8_u (local.get $pp)))
          (local.set $i (i32.const 0))
          (block $done
            (loop $lp
              (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
              (call $log (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 1032) (i32.const 5))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $lp)
            )
          )
        )
      )
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl (with "env" (instance
    (export "memory" (memory $memory))
    (export "log" (func $c-log))
  ))))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)"#
  );
  wat::parse_str(&wat).expect("parse wasi:logging component WAT")
}

#[tokio::test]
async fn wasi_logging_routes_all_levels_and_enforces_payload_bound() {
  let captured: Arc<Mutex<Vec<(String, WasmLogLevel, String)>>> = Arc::new(Mutex::new(Vec::new()));
  let sink_cap = Arc::clone(&captured);
  let sink = Arc::new(move |plugin: &str, level: WasmLogLevel, msg: &str| {
    sink_cap.lock().unwrap().push((plugin.to_owned(), level, msg.to_owned()));
  });

  let limits = WasmResourceLimits { max_payload_bytes: 32, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(sink);
  let (_ctx, _fiber, handle) = load_guest_handle(&loader, "log-plugin", build_wasi_logging_component()).await.unwrap();

  handle.call_service("s", "all", Vec::new()).await.unwrap();
  {
    let logs = captured.lock().unwrap();
    assert_eq!(logs.len(), 6);
    assert_eq!(logs[0], ("log-plugin".to_owned(), WasmLogLevel::Trace, "hello".to_owned()));
    assert_eq!(logs[1], ("log-plugin".to_owned(), WasmLogLevel::Debug, "[ctx] hello".to_owned()));
    assert_eq!(logs[2], ("log-plugin".to_owned(), WasmLogLevel::Info, "hello".to_owned()));
    assert_eq!(logs[3], ("log-plugin".to_owned(), WasmLogLevel::Warn, "[ctx] hello".to_owned()));
    assert_eq!(logs[4], ("log-plugin".to_owned(), WasmLogLevel::Error, "hello".to_owned()));
    assert_eq!(logs[5], ("log-plugin".to_owned(), WasmLogLevel::Error, "[ctx] hello".to_owned()));
  }

  captured.lock().unwrap().clear();
  handle.call_service("s", "long", Vec::new()).await.unwrap();
  {
    let logs = captured.lock().unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].2.len(), 32, "log line must be bounded to max_payload_bytes (32)");
  }
}

#[tokio::test]
async fn wasi_cloud_host_call_limit_and_fuel_exhaustion() {
  // 1. max_host_calls caps wasi:logging calls without trapping
  let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let cap_clone = Arc::clone(&captured);
  let limits_calls = WasmResourceLimits { max_host_calls: Some(2), ..WasmResourceLimits::default() };
  let loader_calls =
    WasmPluginLoader::new(limits_calls).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(Arc::new(move |_, _, m| cap_clone.lock().unwrap().push(m.to_owned())));
  let (_ctx1, _fiber1, handle1) = load_guest_handle(&loader_calls, "log-cap", build_wasi_logging_component()).await.unwrap();
  handle1.call_service("s", "spin", vec![5]).await.unwrap();
  assert_eq!(captured.lock().unwrap().len(), 2, "only 2 log calls should be accepted under max_host_calls=2");

  // 2. host_call_fuel_cost + initial_fuel causes OutOfFuel trap on WASI cloud calls
  let limits_fuel = WasmResourceLimits { initial_fuel: Some(5_000), init_fuel: Some(50_000), host_call_fuel_cost: Some(3_000), ..WasmResourceLimits::default() };
  let loader_fuel = WasmPluginLoader::new(limits_fuel).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let (_ctx2, _fiber2, handle2) = load_guest_handle(&loader_fuel, "log-fuel", build_wasi_logging_component()).await.unwrap();
  let err = handle2.call_service("s", "spin", vec![4]).await.expect_err("expected OutOfFuel trap");
  let trap = err.context().and_then(|c| c.trap.as_ref());
  assert!(matches!(trap, Some(WasmTrapKind::OutOfFuel { .. })), "expected OutOfFuel trap, got: {err:?}");
}

#[cfg(feature = "wasi-http")]
#[tokio::test]
async fn portable_wasi_http_component_with_config_kv_and_logging() {
  use cordis_package_wasm::WasiHttpIncomingRequestData;

  let key_bytes = escape_wat_bytes(b"greeting");
  let store_bytes = escape_wat_bytes(b"app");
  let kv_key_bytes = escape_wat_bytes(b"last");
  let wat = format!(
    r#"(component
  (import "wasi:io/error@0.2.0" (instance $io-error (export "error" (type $e (sub resource)))))
  (alias export $io-error "error" (type $error))
  (import "wasi:io/poll@0.2.0" (instance $io-poll (export "pollable" (type $p (sub resource)))))
  (alias export $io-poll "pollable" (type $pollable))
  (import "wasi:io/streams@0.2.0" (instance $io-streams
    (alias outer 1 $error (type $e-outer)) (export "error" (type $e (eq $e-outer)))
    (alias outer 1 $pollable (type $p-outer)) (export "pollable" (type $p (eq $p-outer)))
    (type $se-def (variant (case "last-operation-failed" (own $e)) (case "closed")))
    (export "stream-error" (type $se (eq $se-def)))
    (export "input-stream" (type $is (sub resource)))
    (export "output-stream" (type $os (sub resource)))
    (export "[method]output-stream.blocking-write-and-flush" (func (param "self" (borrow $os)) (param "contents" (list u8)) (result (result (error $se)))))
  ))
  (alias export $io-streams "input-stream" (type $input-stream))
  (alias export $io-streams "output-stream" (type $output-stream))
  (import "wasi:http/types@0.2.0" (instance $http-types
    (alias outer 1 $input-stream (type $is-outer)) (export "input-stream" (type $is (eq $is-outer)))
    (alias outer 1 $output-stream (type $os-outer)) (export "output-stream" (type $os (eq $os-outer)))
    (alias outer 1 $pollable (type $p-outer)) (export "pollable" (type $p (eq $p-outer)))
    (type $dns-def (record (field "rcode" (option string)) (field "info-code" (option u16))))
    (export "DNS-error-payload" (type $dns (eq $dns-def)))
    (type $tls-def (record (field "alert-id" (option u8)) (field "alert-message" (option string))))
    (export "TLS-alert-received-payload" (type $tls (eq $tls-def)))
    (type $fsp-def (record (field "field-name" (option string)) (field "field-size" (option u32))))
    (export "field-size-payload" (type $fsp (eq $fsp-def)))
    (type $ec-def (variant
      (case "DNS-timeout") (case "DNS-error" $dns) (case "destination-not-found") (case "destination-unavailable")
      (case "destination-IP-prohibited") (case "destination-IP-unroutable") (case "connection-refused")
      (case "connection-terminated") (case "connection-timeout") (case "connection-read-timeout")
      (case "connection-write-timeout") (case "connection-limit-reached") (case "TLS-protocol-error")
      (case "TLS-certificate-error") (case "TLS-alert-received" $tls) (case "HTTP-request-denied")
      (case "HTTP-request-length-required") (case "HTTP-request-body-size" (option u64)) (case "HTTP-request-method-invalid")
      (case "HTTP-request-URI-invalid") (case "HTTP-request-URI-too-long") (case "HTTP-request-header-section-size" (option u32))
      (case "HTTP-request-header-size" (option $fsp)) (case "HTTP-request-trailer-section-size" (option u32))
      (case "HTTP-request-trailer-size" $fsp) (case "HTTP-response-incomplete") (case "HTTP-response-header-section-size" (option u32))
      (case "HTTP-response-header-size" $fsp) (case "HTTP-response-body-size" (option u64))
      (case "HTTP-response-trailer-section-size" (option u32)) (case "HTTP-response-trailer-size" $fsp)
      (case "HTTP-response-transfer-coding" (option string)) (case "HTTP-response-content-coding" (option string))
      (case "HTTP-response-timeout") (case "HTTP-upgrade-failed") (case "HTTP-protocol-error")
      (case "loop-detected") (case "configuration-error") (case "internal-error" (option string))
    ))
    (export "error-code" (type $ec (eq $ec-def)))
    (export "fields" (type $fields (sub resource)))
    (export "incoming-request" (type $inc-req (sub resource)))
    (export "response-outparam" (type $resp-out (sub resource)))
    (export "outgoing-response" (type $out-resp (sub resource)))
    (export "outgoing-body" (type $out-body (sub resource)))
    (export "[constructor]fields" (func (result (own $fields))))
    (export "[constructor]outgoing-response" (func (param "headers" (own $fields)) (result (own $out-resp))))
    (export "[method]outgoing-response.set-status-code" (func (param "self" (borrow $out-resp)) (param "status-code" u16) (result (result))))
    (export "[method]outgoing-response.body" (func (param "self" (borrow $out-resp)) (result (result (own $out-body)))))
    (export "[method]outgoing-body.write" (func (param "self" (borrow $out-body)) (result (result (own $os)))))
    (export "[static]outgoing-body.finish" (func (param "this" (own $out-body)) (param "trailers" (option (own $fields))) (result (result (error $ec)))))
    (export "[static]response-outparam.set" (func (param "param" (own $resp-out)) (param "response" (result (own $out-resp) (error $ec)))))
  ))
  (import "wasi:config/store@0.2.0-rc.1" (instance $cfg
    (type $err-def (variant (case "upstream" string) (case "io" string)))
    (export "error" (type $err (eq $err-def)))
    (export "get" (func (param "key" string) (result (result (option string) (error $err)))))
  ))
  (import "wasi:keyvalue/store@0.2.0-draft" (instance $kv
    (type $err-def (variant (case "no-such-store") (case "access-denied") (case "other" string)))
    (export "error" (type $err (eq $err-def)))
    (export "bucket" (type $bucket (sub resource)))
    (export "open" (func (param "identifier" string) (result (result (own $bucket) (error $err)))))
    (export "[method]bucket.set" (func (param "self" (borrow $bucket)) (param "key" string) (param "value" (list u8)) (result (result (error $err)))))
  ))
  (import "wasi:logging/logging@0.1.0-draft" (instance $wlog
    (type $lvl-def (enum "trace" "debug" "info" "warn" "error" "critical"))
    (export "level" (type $lvl (eq $lvl-def)))
    (export "log" (func (param "level" $lvl) (param "context" string) (param "message" string)))
  ))

  (core module $mem-mod
    {CORE_ALLOC_WAT}
    (data (i32.const 1024) "{key_bytes}")
    (data (i32.const 1040) "{store_bytes}")
    (data (i32.const 1056) "{kv_key_bytes}")
    (data (i32.const 1072) "http")
  )
  (core instance $mem-inst (instantiate $mem-mod))
  (alias core export $mem-inst "memory" (core memory $memory))
  (alias core export $mem-inst "realloc" (core func $realloc))

  (alias export $http-types "[constructor]fields" (func $f-fields))
  (alias export $http-types "[constructor]outgoing-response" (func $f-resp))
  (alias export $http-types "[method]outgoing-response.set-status-code" (func $f-status))
  (alias export $http-types "[method]outgoing-response.body" (func $f-body))
  (alias export $http-types "[method]outgoing-body.write" (func $f-write))
  (alias export $http-types "[static]outgoing-body.finish" (func $f-finish))
  (alias export $http-types "[static]response-outparam.set" (func $f-outparam))
  (alias export $io-streams "[method]output-stream.blocking-write-and-flush" (func $f-swrite))
  (alias export $cfg "get" (func $f-cfg-get))
  (alias export $kv "open" (func $f-kv-open))
  (alias export $kv "[method]bucket.set" (func $f-kv-set))
  (alias export $kv "bucket" (type $bucket-ty))
  (alias export $wlog "log" (func $f-log))

  (core func $c-fields (canon lower (func $f-fields)))
  (core func $c-resp (canon lower (func $f-resp)))
  (core func $c-status (canon lower (func $f-status)))
  (core func $c-body (canon lower (func $f-body) (memory $memory)))
  (core func $c-write (canon lower (func $f-write) (memory $memory)))
  (core func $c-finish (canon lower (func $f-finish) (memory $memory) (realloc $realloc)))
  (core func $c-outparam (canon lower (func $f-outparam) (memory $memory)))
  (core func $c-swrite (canon lower (func $f-swrite) (memory $memory) (realloc $realloc)))
  (core func $c-sdrop (canon resource.drop $output-stream))
  (core func $c-cfg-get (canon lower (func $f-cfg-get) (memory $memory) (realloc $realloc)))
  (core func $c-kv-open (canon lower (func $f-kv-open) (memory $memory) (realloc $realloc)))
  (core func $c-kv-set (canon lower (func $f-kv-set) (memory $memory) (realloc $realloc)))
  (core func $c-bdrop (canon resource.drop $bucket-ty))
  (core func $c-log (canon lower (func $f-log) (memory $memory) (realloc $realloc)))

  (core module $impl
    (import "env" "memory" (memory 2))
    (import "env" "fields" (func $fields (result i32)))
    (import "env" "resp" (func $resp (param i32) (result i32)))
    (import "env" "status" (func $status (param i32 i32) (result i32)))
    (import "env" "body" (func $body (param i32 i32)))
    (import "env" "write" (func $write (param i32 i32)))
    (import "env" "finish" (func $finish (param i32 i32 i32 i32)))
    (import "env" "outparam" (func $outparam (param i32 i32 i32 i32 i64 i32 i32 i32 i32)))
    (import "env" "swrite" (func $swrite (param i32 i32 i32 i32)))
    (import "env" "sdrop" (func $sdrop (param i32)))
    (import "env" "cfg-get" (func $cfg-get (param i32 i32 i32)))
    (import "env" "kv-open" (func $kv-open (param i32 i32 i32)))
    (import "env" "kv-set" (func $kv-set (param i32 i32 i32 i32 i32 i32)))
    (import "env" "bdrop" (func $bdrop (param i32)))
    (import "env" "log" (func $log (param i32 i32 i32 i32 i32)))

    (func (export "handle") (param $req i32) (param $out i32)
      (local $vp i32) (local $vl i32) (local $b i32)
      (local $hdrs i32) (local $r i32) (local $ob i32) (local $os i32)
      ;; Read config "greeting"
      (call $cfg-get (i32.const 1024) (i32.const 8) (i32.const 512))
      (local.set $vp (i32.load (i32.const 520)))
      (local.set $vl (i32.load (i32.const 524)))
      ;; Store greeting in KV bucket "app" under key "last"
      (call $kv-open (i32.const 1040) (i32.const 3) (i32.const 512))
      (local.set $b (i32.load (i32.const 516)))
      (call $kv-set (local.get $b) (i32.const 1056) (i32.const 4) (local.get $vp) (local.get $vl) (i32.const 512))
      (call $bdrop (local.get $b))
      ;; Log the greeting
      (call $log (i32.const 2) (i32.const 1072) (i32.const 4) (local.get $vp) (local.get $vl))
      ;; Respond 200 with greeting body
      (local.set $hdrs (call $fields))
      (local.set $r (call $resp (local.get $hdrs)))
      (drop (call $status (local.get $r) (i32.const 200)))
      (call $body (local.get $r) (i32.const 512))
      (local.set $ob (i32.load (i32.const 516)))
      (call $write (local.get $ob) (i32.const 512))
      (local.set $os (i32.load (i32.const 516)))
      (call $swrite (local.get $os) (local.get $vp) (local.get $vl) (i32.const 512))
      (call $sdrop (local.get $os))
      (call $finish (local.get $ob) (i32.const 0) (i32.const 0) (i32.const 512))
      (call $outparam (local.get $out) (i32.const 0) (local.get $r) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
    )
  )

  (core instance $impl-inst (instantiate $impl (with "env" (instance
    (export "memory" (memory $memory))
    (export "fields" (func $c-fields))
    (export "resp" (func $c-resp))
    (export "status" (func $c-status))
    (export "body" (func $c-body))
    (export "write" (func $c-write))
    (export "finish" (func $c-finish))
    (export "outparam" (func $c-outparam))
    (export "swrite" (func $c-swrite))
    (export "sdrop" (func $c-sdrop))
    (export "cfg-get" (func $c-cfg-get))
    (export "kv-open" (func $c-kv-open))
    (export "kv-set" (func $c-kv-set))
    (export "bdrop" (func $c-bdrop))
    (export "log" (func $c-log))
  ))))

  (alias export $http-types "incoming-request" (type $inc-req-ty))
  (alias export $http-types "response-outparam" (type $resp-out-ty))
  (func $lifted-handle (param "request" (own $inc-req-ty)) (param "response-out" (own $resp-out-ty))
    (canon lift (core func $impl-inst "handle"))
  )
  (instance $handler (export "handle" (func $lifted-handle)))
  (export "wasi:http/incoming-handler@0.2.0" (instance $handler))
)"#
  );
  let wasm = wat::parse_str(&wat).expect("parse portable wasi:http + cloud component WAT");

  let kv = KvStore::new();
  let vars = VariablesStore::new();
  vars.set("greeting", "hello-wasi-cloud");
  let logs: Arc<Mutex<Vec<(WasmLogLevel, String)>>> = Arc::new(Mutex::new(Vec::new()));
  let logs_sink = Arc::clone(&logs);

  let loader = WasmPluginLoader::with_defaults()
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_kv_store(kv.clone())
    .with_variables_store(vars)
    .with_allowed_kv_stores(["app"])
    .with_allowed_variables(["greeting"])
    .with_log_sink(Arc::new(move |_, lvl, msg| logs_sink.lock().unwrap().push((lvl, msg.to_owned()))));

  let (_ctx, _fiber, handle) = load_guest_handle(&loader, "portable-cloud-http", wasm).await.unwrap();
  let resp = handle
    .handle_wasi_http_request(WasiHttpIncomingRequestData {
      method: "GET".to_owned(),
      scheme: Some("http".to_owned()),
      authority: Some("example.com".to_owned()),
      path_with_query: Some("/".to_owned()),
      headers: Vec::new(),
      body: Vec::new(),
    })
    .await
    .unwrap();

  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"hello-wasi-cloud");
  assert_eq!(kv.get("app", "last").as_deref(), Some(&b"hello-wasi-cloud"[..]));
  assert_eq!(*logs.lock().unwrap(), vec![(WasmLogLevel::Info, "[http] hello-wasi-cloud".to_owned())]);
}
