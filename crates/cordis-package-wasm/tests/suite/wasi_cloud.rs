//! Real compiled WASI cloud (`wasi:config/store`, `wasi:keyvalue/{store,atomics,batch}`, `wasi:logging/logging`) component tests.

use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, default_loader, escape_wat_bytes, mem_mod_wat, mount_loaded, permissive_loader};
#[cfg(feature = "wasi-http")]
use crate::common::{WasiHttpWatSpec, compile_wasi_http_component, wasi_get_request};
use cordis_core::{Context, Fiber};
use cordis_package_wasm::{KvStore, VariablesStore, WasmHostError, WasmLogLevel, WasmPluginHandle, WasmPluginLoader, WasmResourceLimits, WasmTrapKind};
use std::sync::{Arc, Mutex};

async fn load_guest_handle(loader: &WasmPluginLoader, name: &str, wasm: Vec<u8>) -> Result<(Context, Fiber, WasmPluginHandle), WasmHostError> {
  let ctx = Context::new();
  let (fiber, handle) = mount_loaded(&ctx, loader, name, wasm).await?;
  Ok((ctx, fiber, handle))
}

/// Builds a `cordis:plugin/guest@1.0.0` component importing `wasi:config/store@<ver>`.
/// `on-call`:
///   - method `"get"` with key in payload -> returns `[0]` if Ok(None), `[1, val..]` if Ok(Some(val)), `[2, err..]` if Err(upstream/io)
///   - method `"get_all"` -> returns `[1, count, (klen, k.., vlen, v..)...]` if Ok, `[2, err..]` if Err
fn build_wasi_config_component(ver: &str) -> Vec<u8> {
  let mem = mem_mod_wat(2, 16384, "");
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

  {mem}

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
      ;; method len == 3 => "get", len == 5 => "get_n" (fill payload[0] 'k' bytes), len == 4 => "get2" (get then get-all), else "get_all"
      (if (i32.or (i32.eq (local.get $ml) (i32.const 3)) (i32.eq (local.get $ml) (i32.const 5)))
        (then
          (if (i32.eq (local.get $ml) (i32.const 5))
            (then
              (local.set $pl (i32.load8_u (local.get $pp)))
              (local.set $pp (i32.const 4096))
              (memory.fill (local.get $pp) (i32.const 107) (local.get $pl))
            )
          )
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
      (if (i32.eq (local.get $ml) (i32.const 4))
        (then
          (call $cfg-get (local.get $pp) (local.get $pl) (i32.const 512))
          (local.set $i (i32.load8_u (i32.const 512)))
          (call $cfg-get-all (i32.const 512))
          (local.set $n (i32.load8_u (i32.const 512)))
          (if (i32.ne (local.get $n) (i32.const 0))
            (then
              (local.set $p (i32.load (i32.const 520)))
              (local.set $l (i32.load (i32.const 524)))
              (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $l) (i32.const 2))))
              (i32.store8 (local.get $out) (local.get $i))
              (i32.store8 (i32.add (local.get $out) (i32.const 1)) (local.get $n))
              (memory.copy (i32.add (local.get $out) (i32.const 2)) (local.get $p) (local.get $l))
              (return (call $ret-bytes (local.get $out) (i32.add (local.get $l) (i32.const 2))))
            )
          )
          (i32.store8 (i32.const 1024) (local.get $i))
          (i32.store8 (i32.const 1025) (local.get $n))
          (return (call $ret-bytes (i32.const 1024) (i32.const 2)))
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

    let loader = default_loader().with_variables_store(vars).with_allowed_variables(["allowed_a", "allowed_b", "missing_ok"]);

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
  let loader_no_store = default_loader().with_allowed_variables(["allowed_a"]);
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
  let loader_small = permissive_loader(limits).with_variables_store(vars).with_allowed_variables(["big"]);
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
  let mem = mem_mod_wat(
    2,
    16384,
    r#"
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
    (data (i32.const 1136) "other")"#,
  );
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

  {mem}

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

    (global $saved_cas (mut i32) (i32.const -1))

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

    ;; Opens store 0="app" or 1="other"; returns bucket handle or -1
    (func $open-store (param $s i32) (result i32)
      (if (i32.eqz (local.get $s))
        (then (call $open (i32.const 1024) (i32.const 3) (i32.const 512)))
        (else (call $open (i32.const 1136) (i32.const 5) (i32.const 512)))
      )
      (if (i32.eqz (i32.load8_u (i32.const 512)))
        (then (return (i32.load (i32.const 516))))
      )
      (i32.const -1)
    )

    ;; Returns 0 on Ok, or err_disc+1 (1=no-such-store, 2=access-denied, 3=other)
    (func $res-tag (param $err_off i32) (result i32)
      (if (i32.eqz (i32.load8_u (i32.const 512)))
        (then (return (i32.const 0)))
      )
      (i32.add (i32.load8_u (local.get $err_off)) (i32.const 1))
    )

    ;; Builds `count` distinct keys (char 97+i repeated `kl` times) at 4096+i*256, descriptors at 3200
    (func $prep-keys (param $count i32) (param $kl i32)
      (local $i i32)
      (local $p i32)
      (block $d
        (loop $l
          (br_if $d (i32.ge_u (local.get $i) (local.get $count)))
          (local.set $p (i32.add (i32.const 4096) (i32.mul (local.get $i) (i32.const 256))))
          (memory.fill (local.get $p) (i32.add (i32.const 97) (local.get $i)) (local.get $kl))
          (i32.store (i32.add (i32.const 3200) (i32.mul (local.get $i) (i32.const 8))) (local.get $p))
          (i32.store (i32.add (i32.const 3204) (i32.mul (local.get $i) (i32.const 8))) (local.get $kl))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br $l)
        )
      )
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

      ;; "x" (m0 == 'x' = 120): compact boundary/quota dispatcher
      ;; payload: [op, store_id, ch_or_count, kl, vl]
      (if (i32.eq (local.get $m0) (i32.const 120))
        (then
          (local.set $e1 (i32.load8_u (local.get $pp))) ;; op
          (local.set $e2 (i32.load8_u (i32.add (local.get $pp) (i32.const 1)))) ;; store_id
          (local.set $n (i32.load8_u (i32.add (local.get $pp) (i32.const 2)))) ;; ch or count
          (local.set $cl (i32.load8_u (i32.add (local.get $pp) (i32.const 3)))) ;; kl
          (local.set $vl (i32.load8_u (i32.add (local.get $pp) (i32.const 4)))) ;; vl

          ;; op 1: open(fill(ch, kl))
          (if (i32.eq (local.get $e1) (i32.const 1))
            (then
              (memory.fill (i32.const 4096) (local.get $n) (local.get $cl))
              (call $open (i32.const 4096) (local.get $cl) (i32.const 512))
              (if (i32.eqz (i32.load8_u (i32.const 512)))
                (then (call $bdrop (i32.load (i32.const 516))))
              )
              (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516)))
              (return (call $ret (i32.const 2048) (i32.const 1)))
            )
          )

          ;; op 11: swap($saved_cas, fill('v', vl)) -> [0] | [1] | [2, err_tag]
          (if (i32.eq (local.get $e1) (i32.const 11))
            (then
              (memory.fill (i32.const 4352) (i32.const 118) (local.get $vl))
              (call $swap (global.get $saved_cas) (i32.const 4352) (local.get $vl) (i32.const 512))
              (global.set $saved_cas (i32.const -1))
              (if (i32.eqz (i32.load8_u (i32.const 512)))
                (then
                  (i32.store8 (i32.const 2048) (i32.const 0))
                  (return (call $ret (i32.const 2048) (i32.const 1)))
                )
              )
              (if (i32.eq (i32.load8_u (i32.const 516)) (i32.const 1))
                (then
                  (call $cdrop (i32.load (i32.const 520)))
                  (i32.store8 (i32.const 2048) (i32.const 1))
                  (return (call $ret (i32.const 2048) (i32.const 1)))
                )
              )
              (i32.store8 (i32.const 2048) (i32.const 2))
              (i32.store8 (i32.const 2049) (i32.add (i32.load8_u (i32.const 520)) (i32.const 1)))
              (return (call $ret (i32.const 2048) (i32.const 2)))
            )
          )

          (local.set $b (call $open-store (local.get $e2)))
          (memory.fill (i32.const 4096) (local.get $n) (local.get $cl))
          (memory.fill (i32.const 4352) (i32.const 118) (local.get $vl))

          ;; op 2: bucket.get
          (if (i32.eq (local.get $e1) (i32.const 2))
            (then
              (call $get (local.get $b) (i32.const 4096) (local.get $cl) (i32.const 512))
              (call $bdrop (local.get $b))
              (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516)))
              (return (call $ret (i32.const 2048) (i32.const 1)))
            )
          )
          ;; op 3: bucket.set
          (if (i32.eq (local.get $e1) (i32.const 3))
            (then
              (call $set (local.get $b) (i32.const 4096) (local.get $cl) (i32.const 4352) (local.get $vl) (i32.const 512))
              (call $bdrop (local.get $b))
              (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516)))
              (return (call $ret (i32.const 2048) (i32.const 1)))
            )
          )
          ;; op 4: bucket.delete
          (if (i32.eq (local.get $e1) (i32.const 4))
            (then
              (call $del (local.get $b) (i32.const 4096) (local.get $cl) (i32.const 512))
              (call $bdrop (local.get $b))
              (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516)))
              (return (call $ret (i32.const 2048) (i32.const 1)))
            )
          )
          ;; op 5: bucket.exists -> [tag, exists_bool]
          (if (i32.eq (local.get $e1) (i32.const 5))
            (then
              (call $exists (local.get $b) (i32.const 4096) (local.get $cl) (i32.const 512))
              (call $bdrop (local.get $b))
              (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516)))
              (i32.store8 (i32.const 2049) (i32.load8_u (i32.const 516)))
              (return (call $ret (i32.const 2048) (i32.const 2)))
            )
          )
          ;; op 6: bucket.list-keys(opt_cursor) -> [tag, count, has_next]
          (if (i32.eq (local.get $e1) (i32.const 6))
            (then
              (call $list (local.get $b) (i32.ne (local.get $cl) (i32.const 0)) (i32.const 4096) (local.get $cl) (i32.const 512))
              (call $bdrop (local.get $b))
              (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516)))
              (i32.store8 (i32.const 2049) (i32.load (i32.const 520)))
              (i32.store8 (i32.const 2050) (i32.load8_u (i32.const 524)))
              (return (call $ret (i32.const 2048) (i32.const 3)))
            )
          )
          ;; op 7: atomics.increment(key, +1) -> [tag] (err_disc at 520 due to i64 align)
          (if (i32.eq (local.get $e1) (i32.const 7))
            (then
              (call $incr (local.get $b) (i32.const 4096) (local.get $cl) (i64.const 1) (i32.const 512))
              (call $bdrop (local.get $b))
              (i32.store8 (i32.const 2048) (call $res-tag (i32.const 520)))
              (return (call $ret (i32.const 2048) (i32.const 1)))
            )
          )
          ;; op 8: cas.new(key) + drop
          (if (i32.eq (local.get $e1) (i32.const 8))
            (then
              (call $cas-new (local.get $b) (i32.const 4096) (local.get $cl) (i32.const 512))
              (if (i32.eqz (i32.load8_u (i32.const 512)))
                (then (call $cdrop (i32.load (i32.const 516))))
              )
              (call $bdrop (local.get $b))
              (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516)))
              (return (call $ret (i32.const 2048) (i32.const 1)))
            )
          )
          ;; op 9: cas.new(key) + swap(cas, val) -> [0] | [1] | [2, err_tag] | [3, err_tag]
          (if (i32.eq (local.get $e1) (i32.const 9))
            (then
              (call $cas-new (local.get $b) (i32.const 4096) (local.get $cl) (i32.const 512))
              (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0))
                (then
                  (call $bdrop (local.get $b))
                  (i32.store8 (i32.const 2048) (i32.const 3))
                  (i32.store8 (i32.const 2049) (call $res-tag (i32.const 516)))
                  (return (call $ret (i32.const 2048) (i32.const 2)))
                )
              )
              (local.set $c1 (i32.load (i32.const 516)))
              (call $swap (local.get $c1) (i32.const 4352) (local.get $vl) (i32.const 512))
              (call $bdrop (local.get $b))
              (if (i32.eqz (i32.load8_u (i32.const 512)))
                (then
                  (i32.store8 (i32.const 2048) (i32.const 0))
                  (return (call $ret (i32.const 2048) (i32.const 1)))
                )
              )
              (if (i32.eq (i32.load8_u (i32.const 516)) (i32.const 1))
                (then
                  (call $cdrop (i32.load (i32.const 520)))
                  (i32.store8 (i32.const 2048) (i32.const 1))
                  (return (call $ret (i32.const 2048) (i32.const 1)))
                )
              )
              (i32.store8 (i32.const 2048) (i32.const 2))
              (i32.store8 (i32.const 2049) (i32.add (i32.load8_u (i32.const 520)) (i32.const 1)))
              (return (call $ret (i32.const 2048) (i32.const 2)))
            )
          )
          ;; op 10: cas_save -> saves cas handle in $saved_cas
          (if (i32.eq (local.get $e1) (i32.const 10))
            (then
              (call $cas-new (local.get $b) (i32.const 4096) (local.get $cl) (i32.const 512))
              (if (i32.eqz (i32.load8_u (i32.const 512)))
                (then (global.set $saved_cas (i32.load (i32.const 516))))
              )
              (call $bdrop (local.get $b))
              (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516)))
              (return (call $ret (i32.const 2048) (i32.const 1)))
            )
          )
          ;; op 12: cas_delete_race -> cas.new, delete, swap -> CasFailed, current() == Ok(None), retry swap Ok
          (if (i32.eq (local.get $e1) (i32.const 12))
            (then
              (call $cas-new (local.get $b) (i32.const 4096) (local.get $cl) (i32.const 512))
              (local.set $c1 (i32.load (i32.const 516)))
              (call $del (local.get $b) (i32.const 4096) (local.get $cl) (i32.const 512))
              (call $swap (local.get $c1) (i32.const 4352) (local.get $vl) (i32.const 512))
              (local.set $pages (i32.load8_u (i32.const 516))) ;; 1 = CasFailed
              (local.set $c2 (i32.load (i32.const 520)))
              (call $cas-cur (local.get $c2) (i32.const 512))
              (local.set $total (i32.load8_u (i32.const 512))) ;; 0 = Ok
              (local.set $has_cur (i32.load8_u (i32.const 516))) ;; 0 = None
              (call $swap (local.get $c2) (i32.const 4352) (local.get $vl) (i32.const 512))
              (local.set $hits (i32.load8_u (i32.const 512))) ;; 0 = Ok
              (call $bdrop (local.get $b))
              (i32.store8 (i32.const 2048) (local.get $pages))
              (i32.store8 (i32.const 2049) (local.get $total))
              (i32.store8 (i32.const 2050) (local.get $has_cur))
              (i32.store8 (i32.const 2051) (local.get $hits))
              (return (call $ret (i32.const 2048) (i32.const 4)))
            )
          )
          ;; op 13: leak_cas(count=n) -> [opened_count, last_err_tag]
          (if (i32.eq (local.get $e1) (i32.const 13))
            (then
              (local.set $i (i32.const 0))
              (local.set $hits (i32.const 0))
              (block $lcd
                (loop $lcl
                  (br_if $lcd (i32.ge_u (local.get $i) (local.get $n)))
                  (call $cas-new (local.get $b) (i32.const 1056) (i32.const 2) (i32.const 512))
                  (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0))
                    (then
                      (local.set $hits (call $res-tag (i32.const 516)))
                      (br $lcd)
                    )
                  )
                  (local.set $i (i32.add (local.get $i) (i32.const 1)))
                  (br $lcl)
                )
              )
              (call $bdrop (local.get $b))
              (i32.store8 (i32.const 2048) (local.get $i))
              (i32.store8 (i32.const 2049) (local.get $hits))
              (return (call $ret (i32.const 2048) (i32.const 2)))
            )
          )
          ;; op 14: batch.get-many(count=n, key_len=cl) -> [tag, hits]
          (if (i32.eq (local.get $e1) (i32.const 14))
            (then
              (call $prep-keys (local.get $n) (local.get $cl))
              (call $get-many (local.get $b) (i32.const 3200) (local.get $n) (i32.const 512))
              (call $bdrop (local.get $b))
              (local.set $pages (call $res-tag (i32.const 516)))
              (local.set $hits (i32.const 0))
              (if (i32.eqz (local.get $pages))
                (then
                  (local.set $vp (i32.load (i32.const 516)))
                  (local.set $total (i32.load (i32.const 520)))
                  (local.set $i (i32.const 0))
                  (block $gmd
                    (loop $gml
                      (br_if $gmd (i32.ge_u (local.get $i) (local.get $total)))
                      (if (i32.ne (i32.load8_u (i32.add (local.get $vp) (i32.add (i32.mul (local.get $i) (i32.const 20)) (i32.const {hit_check_offset})))) (i32.const 0))
                        (then (local.set $hits (i32.add (local.get $hits) (i32.const 1))))
                      )
                      (local.set $i (i32.add (local.get $i) (i32.const 1)))
                      (br $gml)
                    )
                  )
                )
              )
              (i32.store8 (i32.const 2048) (local.get $pages))
              (i32.store8 (i32.const 2049) (local.get $hits))
              (return (call $ret (i32.const 2048) (i32.const 2)))
            )
          )
          ;; op 15: batch.set-many(count=n, key_len=cl, val_len=vl) -> [tag]
          (if (i32.eq (local.get $e1) (i32.const 15))
            (then
              (local.set $i (i32.const 0))
              (block $smd
                (loop $sml
                  (br_if $smd (i32.ge_u (local.get $i) (local.get $n)))
                  (local.set $cp (i32.add (i32.const 4096) (i32.mul (local.get $i) (i32.const 256))))
                  (local.set $vp (i32.add (i32.const 6144) (i32.mul (local.get $i) (i32.const 256))))
                  (memory.fill (local.get $cp) (i32.add (i32.const 97) (local.get $i)) (local.get $cl))
                  (memory.fill (local.get $vp) (i32.add (i32.const 48) (local.get $i)) (local.get $vl))
                  (i32.store (i32.add (i32.const 3072) (i32.mul (local.get $i) (i32.const 16))) (local.get $cp))
                  (i32.store (i32.add (i32.const 3076) (i32.mul (local.get $i) (i32.const 16))) (local.get $cl))
                  (i32.store (i32.add (i32.const 3080) (i32.mul (local.get $i) (i32.const 16))) (local.get $vp))
                  (i32.store (i32.add (i32.const 3084) (i32.mul (local.get $i) (i32.const 16))) (local.get $vl))
                  (local.set $i (i32.add (local.get $i) (i32.const 1)))
                  (br $sml)
                )
              )
              (call $set-many (local.get $b) (i32.const 3072) (local.get $n) (i32.const 512))
              (call $bdrop (local.get $b))
              (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516)))
              (return (call $ret (i32.const 2048) (i32.const 1)))
            )
          )
          ;; op 16: batch.delete-many(count=n, key_len=cl) -> [tag]
          (if (i32.eq (local.get $e1) (i32.const 16))
            (then
              (call $prep-keys (local.get $n) (local.get $cl))
              (call $del-many (local.get $b) (i32.const 3200) (local.get $n) (i32.const 512))
              (call $bdrop (local.get $b))
              (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516)))
              (return (call $ret (i32.const 2048) (i32.const 1)))
            )
          )
          ;; op 17: meter_kv -> open (done), set("k1","v1"), get("k1") -> [set_tag, get_tag]
          (if (i32.eq (local.get $e1) (i32.const 17))
            (then
              (call $set (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 1040) (i32.const 2) (i32.const 512))
              (local.set $pages (call $res-tag (i32.const 516)))
              (call $get (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 512))
              (local.set $total (call $res-tag (i32.const 516)))
              (call $bdrop (local.get $b))
              (i32.store8 (i32.const 2048) (local.get $pages))
              (i32.store8 (i32.const 2049) (local.get $total))
              (return (call $ret (i32.const 2048) (i32.const 2)))
            )
          )
          ;; op 18: swap_meter -> open (call 1), cas.new (call 2), swap (call 3) -> [cas_tag, swap_res, ce_disc, store_err_tag]
          (call $cas-new (local.get $b) (i32.const 1056) (i32.const 2) (i32.const 512))
          (local.set $pages (call $res-tag (i32.const 516)))
          (local.set $c1 (i32.load (i32.const 516)))
          (call $swap (local.get $c1) (i32.const 1064) (i32.const 2) (i32.const 512))
          (call $bdrop (local.get $b))
          (i32.store8 (i32.const 2048) (local.get $pages))
          (i32.store8 (i32.const 2049) (i32.load8_u (i32.const 512)))
          (i32.store8 (i32.const 2050) (i32.load8_u (i32.const 516)))
          (i32.store8 (i32.const 2051) (i32.add (i32.load8_u (i32.const 520)) (i32.const 1)))
          (return (call $ret (i32.const 2048) (i32.const 4)))
        )
      )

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
    let loader = default_loader().with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);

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
  let loader = permissive_loader(limits).with_kv_store(kv).with_allowed_kv_stores(["app"]);

  let (_ctx, _fiber, handle) = load_guest_handle(&loader, "kv-list", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();
  let res = handle.call_service("s", "list", Vec::new()).await.unwrap();
  assert!(res[0] >= 2, "expected multiple pages, got {} pages", res[0]);
  assert_eq!(res[1], 8, "expected all 8 keys across pages");
}

#[tokio::test]
async fn wasi_keyvalue_capability_denial_missing_store_payload_and_resource_limits() {
  // 1. Denied store -> access-denied (tag 2)
  let kv = KvStore::new();
  let loader = default_loader().with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);
  let (_ctx, _fiber, handle) = load_guest_handle(&loader, "kv-neg", build_wasi_kv_component("0.2.0-draft", false)).await.unwrap();
  assert_eq!(handle.call_service("s", "open", b"forbidden".to_vec()).await.unwrap(), vec![2]);
  assert_eq!(kv.total_keys(), 0);

  // 2. Missing KvStore -> no-such-store (tag 1)
  let loader_no_kv = default_loader().with_allowed_kv_stores(["app"]);
  let (_ctx_no, _fiber_no, handle_no) = load_guest_handle(&loader_no_kv, "kv-none", build_wasi_kv_component("0.2.0-draft", false)).await.unwrap();
  assert_eq!(handle_no.call_service("s", "open", b"app".to_vec()).await.unwrap(), vec![1]);

  // 3. Payload limit on value -> other (tag 3) on both write and read; host store untouched on rejected write
  let limits_small = WasmResourceLimits { max_payload_bytes: 16, ..WasmResourceLimits::default() };
  let kv_small = KvStore::new();
  let loader_small = permissive_loader(limits_small).with_kv_store(kv_small.clone()).with_allowed_kv_stores(["app"]);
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
  let loader_res = permissive_loader(limits_res).with_kv_store(KvStore::new()).with_allowed_kv_stores(["app"]);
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
  let emojis = escape_wat_bytes("🚀🎉🔥".as_bytes());
  let accents = escape_wat_bytes("éé".as_bytes());
  let mem = mem_mod_wat(
    2,
    16384,
    &format!(r#"(data (i32.const 1024) "ctx") (data (i32.const 1032) "hello") (data (i32.const 1040) "{long_msg}") (data (i32.const 1248) "{emojis}") (data (i32.const 1264) "{accents}")"#),
  );
  let wat = format!(
    r#"(component
  (import "wasi:logging/logging@0.1.0-draft" (instance $wlog
    (type $lvl-def (enum "trace" "debug" "info" "warn" "error" "critical"))
    (export "level" (type $lvl (eq $lvl-def)))
    (export "log" (func (param "level" $lvl) (param "context" string) (param "message" string)))
  ))
  (alias export $wlog "log" (func $f-log))

  {mem}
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
      ;; "utf8" ('u' = 117): pl==0 => empty ctx + "🚀🎉🔥" (12B); else => "🚀🎉🔥" ctx + "éé" (4B)
      (if (i32.eq (local.get $m0) (i32.const 117))
        (then
          (if (i32.eqz (local.get $pl))
            (then (call $log (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 1248) (i32.const 12)))
            (else (call $log (i32.const 2) (i32.const 1248) (i32.const 12) (i32.const 1264) (i32.const 4)))
          )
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
  let loader = permissive_loader(limits).with_log_sink(sink);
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
  let loader_calls = permissive_loader(limits_calls).with_log_sink(Arc::new(move |_, _, m| cap_clone.lock().unwrap().push(m.to_owned())));
  let (_ctx1, _fiber1, handle1) = load_guest_handle(&loader_calls, "log-cap", build_wasi_logging_component()).await.unwrap();
  handle1.call_service("s", "spin", vec![5]).await.unwrap();
  assert_eq!(captured.lock().unwrap().len(), 2, "only 2 log calls should be accepted under max_host_calls=2");

  // 2. host_call_fuel_cost + initial_fuel causes OutOfFuel trap on WASI cloud calls
  let limits_fuel = WasmResourceLimits { initial_fuel: Some(5_000), init_fuel: Some(50_000), host_call_fuel_cost: Some(3_000), ..WasmResourceLimits::default() };
  let loader_fuel = permissive_loader(limits_fuel);
  let (_ctx2, _fiber2, handle2) = load_guest_handle(&loader_fuel, "log-fuel", build_wasi_logging_component()).await.unwrap();
  let err = handle2.call_service("s", "spin", vec![4]).await.expect_err("expected OutOfFuel trap");
  let trap = err.context().and_then(|c| c.trap.as_ref());
  assert!(matches!(trap, Some(WasmTrapKind::OutOfFuel { .. })), "expected OutOfFuel trap, got: {err:?}");
}

#[cfg(feature = "wasi-http")]
#[tokio::test]
async fn portable_wasi_http_component_with_config_kv_and_logging() {
  let data = format!(
    r#"(data (i32.const 1024) "{}") (data (i32.const 1040) "{}") (data (i32.const 1056) "{}") (data (i32.const 1072) "http")"#,
    escape_wat_bytes(b"greeting"),
    escape_wat_bytes(b"app"),
    escape_wat_bytes(b"last"),
  );
  let wasm = compile_wasi_http_component(
    "portable wasi:http + cloud",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 16384,
      data: &data,
      imports: &["fields-new", "resp-new", "resp-set-status", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write", "stream-drop"],
      extra_imports: r#"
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
  ))"#,
      extra_aliases: r#"
  (alias export $cfg "get" (func $f-cfg-get))
  (alias export $kv "open" (func $f-kv-open))
  (alias export $kv "[method]bucket.set" (func $f-kv-set))
  (alias export $kv "bucket" (type $bucket-ty))
  (alias export $wlog "log" (func $f-log))"#,
      extra_lowers: r#"
  (core func $c-cfg-get (canon lower (func $f-cfg-get) (memory $memory) (realloc $realloc)))
  (core func $c-kv-open (canon lower (func $f-kv-open) (memory $memory) (realloc $realloc)))
  (core func $c-kv-set (canon lower (func $f-kv-set) (memory $memory) (realloc $realloc)))
  (core func $c-bdrop (canon resource.drop $bucket-ty))
  (core func $c-log (canon lower (func $f-log) (memory $memory) (realloc $realloc)))"#,
      extra_core_imports: r#"
    (import "env" "cfg-get" (func $cfg-get (param i32 i32 i32)))
    (import "env" "kv-open" (func $kv-open (param i32 i32 i32)))
    (import "env" "kv-set" (func $kv-set (param i32 i32 i32 i32 i32 i32)))
    (import "env" "bdrop" (func $bdrop (param i32)))
    (import "env" "log" (func $log (param i32 i32 i32 i32 i32)))"#,
      extra_env_exports: r#"
      (export "cfg-get" (func $c-cfg-get))
      (export "kv-open" (func $c-kv-open))
      (export "kv-set" (func $c-kv-set))
      (export "bdrop" (func $c-bdrop))
      (export "log" (func $c-log))"#,
      body: r#"
      (local $vp i32) (local $vl i32) (local $b i32)
      (local $hdrs i32) (local $r i32) (local $ob i32) (local $os i32)
      ;; Read config "greeting", store in KV "app"/"last", log it, and respond 200 with greeting body
      (call $cfg-get (i32.const 1024) (i32.const 8) (i32.const 512))
      (local.set $vp (i32.load (i32.const 520)))
      (local.set $vl (i32.load (i32.const 524)))
      (call $kv-open (i32.const 1040) (i32.const 3) (i32.const 512))
      (local.set $b (i32.load (i32.const 516)))
      (call $kv-set (local.get $b) (i32.const 1056) (i32.const 4) (local.get $vp) (local.get $vl) (i32.const 512))
      (call $bdrop (local.get $b))
      (call $log (i32.const 2) (i32.const 1072) (i32.const 4) (local.get $vp) (local.get $vl))
      (local.set $hdrs (call $fields-new))
      (local.set $r (call $resp-new (local.get $hdrs)))
      (drop (call $resp-set-status (local.get $r) (i32.const 200)))
      (call $resp-body (local.get $r) (i32.const 512))
      (local.set $ob (i32.load (i32.const 516)))
      (call $body-write (local.get $ob) (i32.const 512))
      (local.set $os (i32.load (i32.const 516)))
      (call $stream-write (local.get $os) (local.get $vp) (local.get $vl) (i32.const 512))
      (call $stream-drop (local.get $os))
      (call $body-finish (local.get $ob) (i32.const 0) (i32.const 0) (i32.const 512))
      (call $outparam-set (local.get $out) (i32.const 0) (local.get $r) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  );

  let kv = KvStore::new();
  let vars = VariablesStore::new();
  vars.set("greeting", "hello-wasi-cloud");
  let logs: Arc<Mutex<Vec<(WasmLogLevel, String)>>> = Arc::new(Mutex::new(Vec::new()));
  let logs_sink = Arc::clone(&logs);

  let loader = default_loader()
    .with_kv_store(kv.clone())
    .with_variables_store(vars)
    .with_allowed_kv_stores(["app"])
    .with_allowed_variables(["greeting"])
    .with_log_sink(Arc::new(move |_, lvl, msg| logs_sink.lock().unwrap().push((lvl, msg.to_owned()))));

  let (_ctx, _fiber, handle) = load_guest_handle(&loader, "portable-cloud-http", wasm).await.unwrap();
  let resp = handle.handle_wasi_http_request(wasi_get_request("example.com", "/")).await.unwrap();

  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"hello-wasi-cloud");
  assert_eq!(kv.get("app", "last").as_deref(), Some(&b"hello-wasi-cloud"[..]));
  assert_eq!(*logs.lock().unwrap(), vec![(WasmLogLevel::Info, "[http] hello-wasi-cloud".to_owned())]);
}

async fn kv_x(handle: &WasmPluginHandle, op: u8, store: u8, a: u8, b: u8, c: u8) -> Vec<u8> {
  handle.call_service("s", "x", vec![op, store, a, b, c]).await.unwrap()
}

#[tokio::test]
async fn wasi_keyvalue_quotas_enforced_and_rolled_back() {
  // 1. Per-store key limit (max_keys_per_store = 1)
  let kv = KvStore::new().with_max_keys_per_store(1);
  let loader = default_loader().with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);
  let (_c, _f, h) = load_guest_handle(&loader, "kv-q-kps", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();
  assert_eq!(kv_x(&h, 3, 0, b'a', 2, 2).await, vec![0]); // "aa" -> "vv" (at-limit: 1 key, 4 bytes)
  assert_eq!((kv.total_keys(), kv.total_bytes()), (1, 4));
  assert_eq!(kv_x(&h, 3, 0, b'b', 2, 2).await, vec![3]); // bucket.set rejected -> KvErr::Other
  assert_eq!(kv_x(&h, 7, 0, b'c', 2, 0).await, vec![3]); // atomics.increment rejected -> KvErr::Other
  assert_eq!(kv_x(&h, 9, 0, b'd', 2, 2).await, vec![2, 3]); // atomics.swap rejected -> CasError::StoreError(Other)
  assert_eq!(kv_x(&h, 15, 0, 2, 1, 1).await, vec![3]); // batch.set-many rejected -> KvErr::Other
  assert_eq!((kv.total_keys(), kv.total_bytes()), (1, 4));

  // 2. Global key limit (max_total_keys = 2) across two stores
  let kv = KvStore::new().with_max_total_keys(2);
  let loader = default_loader().with_kv_store(kv.clone()).with_allowed_kv_stores(["app", "other"]);
  let (_c, _f, h) = load_guest_handle(&loader, "kv-q-tk", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();
  assert_eq!(kv_x(&h, 3, 0, b'a', 2, 2).await, vec![0]);
  assert_eq!(kv_x(&h, 3, 1, b'a', 2, 2).await, vec![0]); // at-limit: 2 keys, 8 bytes
  assert_eq!((kv.total_keys(), kv.total_bytes()), (2, 8));
  assert_eq!(kv_x(&h, 3, 0, b'b', 2, 2).await, vec![3]);
  assert_eq!(kv_x(&h, 7, 0, b'c', 2, 0).await, vec![3]);
  assert_eq!(kv_x(&h, 9, 0, b'd', 2, 2).await, vec![2, 3]);
  assert_eq!(kv_x(&h, 15, 0, 2, 1, 1).await, vec![3]);
  assert_eq!((kv.total_keys(), kv.total_bytes()), (2, 8));

  // 3. Per-store byte limit (max_bytes_per_store = 6)
  let kv = KvStore::new().with_max_bytes_per_store(6);
  let loader = default_loader().with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);
  let (_c, _f, h) = load_guest_handle(&loader, "kv-q-bps", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();
  assert_eq!(kv_x(&h, 3, 0, b'a', 2, 4).await, vec![0]); // "aa" -> 4B (at-limit: 6 bytes)
  assert_eq!((kv.total_keys(), kv.total_bytes()), (1, 6));
  assert_eq!(kv_x(&h, 3, 0, b'a', 2, 5).await, vec![3]); // 7B > 6B
  assert_eq!(kv_x(&h, 9, 0, b'a', 2, 5).await, vec![2, 3]); // CAS 7B > 6B
  assert_eq!(kv_x(&h, 15, 0, 1, 2, 5).await, vec![3]); // batch.set-many 7B > 6B
  kv.set("app".to_owned(), "aa".to_owned(), b"9999".to_vec(), None).unwrap();
  assert_eq!(kv_x(&h, 7, 0, b'a', 2, 0).await, vec![3]); // increment 9999 -> 10000 (7B > 6B)
  assert_eq!((kv.total_keys(), kv.total_bytes()), (1, 6));
  assert_eq!(kv.get("app", "aa").as_deref(), Some(&b"9999"[..]));

  // 4. Global byte limit (max_total_bytes = 10) across two stores
  let kv = KvStore::new().with_max_total_bytes(10);
  kv.set("other".to_owned(), "o1".to_owned(), b"1234".to_vec(), None).unwrap(); // 6 bytes
  let loader = default_loader().with_kv_store(kv.clone()).with_allowed_kv_stores(["app", "other"]);
  let (_c, _f, h) = load_guest_handle(&loader, "kv-q-tb", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();
  assert_eq!(kv_x(&h, 3, 0, b'a', 2, 2).await, vec![0]); // +4B = 10B (at-limit)
  assert_eq!((kv.total_keys(), kv.total_bytes()), (2, 10));
  assert_eq!(kv_x(&h, 3, 0, b'a', 2, 3).await, vec![3]); // 11B > 10B
  assert_eq!(kv_x(&h, 9, 0, b'a', 2, 3).await, vec![2, 3]);
  assert_eq!(kv_x(&h, 15, 0, 1, 2, 3).await, vec![3]);
  kv.set("app".to_owned(), "aa".to_owned(), b"99".to_vec(), None).unwrap();
  assert_eq!(kv_x(&h, 7, 0, b'a', 2, 0).await, vec![3]); // 99 -> 100 (11B > 10B)
  assert_eq!((kv.total_keys(), kv.total_bytes()), (2, 10));
  assert_eq!(kv.get("app", "aa").as_deref(), Some(&b"99"[..]));

  // 5. Batch item limit (max_batch_items = 2)
  let kv = KvStore::new().with_max_batch_items(2);
  let loader = default_loader().with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);
  let (_c, _f, h) = load_guest_handle(&loader, "kv-q-bi", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();
  assert_eq!(kv_x(&h, 15, 0, 2, 1, 1).await, vec![0]); // at-limit: 2 items
  assert_eq!((kv.total_keys(), kv.total_bytes()), (2, 4));
  assert_eq!(kv_x(&h, 15, 0, 3, 1, 1).await, vec![3]); // 3 > 2 rejected, store unchanged
  assert_eq!((kv.total_keys(), kv.total_bytes()), (2, 4));
  assert_eq!(kv_x(&h, 14, 0, 2, 1, 0).await, vec![0, 2]); // get-many 2 items Ok
  assert_eq!(kv_x(&h, 14, 0, 3, 1, 0).await[0], 3); // get-many 3 items Err
  assert_eq!(kv_x(&h, 16, 0, 3, 1, 0).await, vec![3]); // delete-many 3 items Err, store unchanged
  assert_eq!((kv.total_keys(), kv.total_bytes()), (2, 4));
  assert_eq!(kv_x(&h, 16, 0, 2, 1, 0).await, vec![0]); // delete-many 2 items Ok
  assert_eq!(kv.total_keys(), 0);
}

#[tokio::test]
async fn wasi_keyvalue_batch_and_cursor_boundaries_draft_and_draft2() {
  for (ver, is_draft2) in [("0.2.0-draft", false), ("0.2.0-draft2", true)] {
    // 1. Payload caps with max_payload_bytes = 12
    let kv = KvStore::new().with_max_batch_items(2);
    let limits = WasmResourceLimits { max_payload_bytes: 12, ..WasmResourceLimits::default() };
    let loader = permissive_loader(limits).with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);
    let (_c, _f, h) = load_guest_handle(&loader, "kv-batch-cap", build_wasi_kv_component(ver, is_draft2)).await.unwrap();

    // list-keys cursor: at-limit (12B) succeeds, oversized (13B) -> KvErr::Other
    assert_eq!(kv_x(&h, 6, 0, b'k', 12, 0).await[0], 0, "{ver} at-limit cursor");
    assert_eq!(kv_x(&h, 6, 0, b'k', 13, 0).await[0], 3, "{ver} oversized cursor");

    // list_keys_page single-key: 9B key => 1 + (1+9) + 1 = 12B (at-limit Ok); 10B key => 13B > 12B (Err)
    kv.set("app".to_owned(), "a".repeat(9), b"x".to_vec(), None).unwrap();
    assert_eq!(kv_x(&h, 6, 0, 0, 0, 0).await, vec![0, 1, 0], "{ver} single key at-limit");
    kv.delete("app", &"a".repeat(9));
    kv.set("app".to_owned(), "a".repeat(10), b"x".to_vec(), None).unwrap();
    assert_eq!(kv_x(&h, 6, 0, 0, 0, 0).await[0], 3, "{ver} single key overflow");
    kv.delete("app", &"a".repeat(10));

    // list_keys_page key+cursor overflow: "aaaaaaaa" (8B) fits alone (11B<=12B), but with second key "b" cursor fails (20B>12B)
    kv.set("app".to_owned(), "a".repeat(8), b"x".to_vec(), None).unwrap();
    kv.set("app".to_owned(), "b".to_owned(), b"x".to_vec(), None).unwrap();
    assert_eq!(kv_x(&h, 6, 0, 0, 0, 0).await[0], 3, "{ver} key+cursor overflow");
    kv.delete("app", &"a".repeat(8));
    kv.delete("app", "b");

    // check_keys_payload on get-many & delete-many: single key > 12B, cumulative 2*7=14B > 12B, at-limit 2*6=12B Ok
    assert_eq!(kv_x(&h, 14, 0, 1, 13, 0).await[0], 3, "{ver} get-many single key");
    assert_eq!(kv_x(&h, 14, 0, 2, 7, 0).await[0], 3, "{ver} get-many cumulative keys");
    assert_eq!(kv_x(&h, 14, 0, 2, 6, 0).await, vec![0, 0], "{ver} get-many cumulative at-limit");
    assert_eq!(kv_x(&h, 16, 0, 1, 13, 0).await, vec![3], "{ver} delete-many single key");
    assert_eq!(kv_x(&h, 16, 0, 2, 7, 0).await, vec![3], "{ver} delete-many cumulative keys");
    assert_eq!(kv_x(&h, 16, 0, 2, 6, 0).await, vec![0], "{ver} delete-many cumulative at-limit");

    // get_many_bounded output cap: ["a","b"] -> 1 + (2+4) + (2+3) = 12B (Ok); 1 + (2+5) + (2+5) = 15B > 12B (Err)
    kv.set("app".to_owned(), "a".to_owned(), b"1234".to_vec(), None).unwrap();
    kv.set("app".to_owned(), "b".to_owned(), b"567".to_vec(), None).unwrap();
    assert_eq!(kv_x(&h, 14, 0, 2, 1, 0).await, vec![0, 2], "{ver} get-many output at-limit");
    kv.set("app".to_owned(), "a".to_owned(), b"12345".to_vec(), None).unwrap();
    kv.set("app".to_owned(), "b".to_owned(), b"67890".to_vec(), None).unwrap();
    assert_eq!(kv_x(&h, 14, 0, 2, 1, 0).await[0], 3, "{ver} get-many output overflow");
    kv.delete("app", "a");
    kv.delete("app", "b");

    // set-many: single key > 12, single val > 12, cumulative 2*(3+4)=14 > 12 (store unchanged), at-limit 2*(3+3)=12 Ok
    assert_eq!(kv_x(&h, 15, 0, 1, 13, 1).await, vec![3], "{ver} set-many single key");
    assert_eq!(kv_x(&h, 15, 0, 1, 1, 13).await, vec![3], "{ver} set-many single val");
    assert_eq!(kv_x(&h, 15, 0, 2, 3, 4).await, vec![3], "{ver} set-many cumulative overflow");
    assert_eq!(kv.total_keys(), 0);
    assert_eq!(kv_x(&h, 15, 0, 2, 3, 3).await, vec![0], "{ver} set-many cumulative at-limit");
    assert_eq!(kv.total_keys(), 2);

    // max_batch_items = 2 cap on both draft and draft2
    assert_eq!(kv_x(&h, 14, 0, 3, 1, 0).await[0], 3, "{ver} get-many item cap");
    assert_eq!(kv_x(&h, 15, 0, 3, 1, 1).await, vec![3], "{ver} set-many item cap");
    assert_eq!(kv_x(&h, 16, 0, 3, 1, 0).await, vec![3], "{ver} delete-many item cap");
    assert_eq!(kv.total_keys(), 2);
  }
}

#[tokio::test]
async fn wasi_keyvalue_atomics_cas_boundaries_and_handle_cleanup() {
  // 1. Payload limits on cas.new (key & existing value), swap (replacement value), and concurrent oversized overwrite
  let kv = KvStore::new();
  let limits = WasmResourceLimits { max_payload_bytes: 16, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);
  let (_c, _f, h) = load_guest_handle(&loader, "kv-cas-cap", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();

  // cas.new oversized key (17 > 16) vs at-limit (16)
  assert_eq!(kv_x(&h, 8, 0, b'k', 17, 0).await, vec![3]);
  assert_eq!(kv_x(&h, 8, 0, b'k', 16, 0).await, vec![0]);

  // cas.new oversized existing value (64 > 16)
  assert_eq!(kv_x(&h, 8, 0, b'b', 1, 0).await, vec![0]); // sanity: "b" missing -> Ok
  kv.set("app".to_owned(), "bb".to_owned(), vec![b'z'; 64], None).unwrap();
  assert_eq!(kv_x(&h, 8, 0, b'b', 2, 0).await, vec![3]);

  // swap oversized replacement value (17 > 16) -> CasError::StoreError(Other), store unchanged
  kv.set("app".to_owned(), "cc".to_owned(), b"v1".to_vec(), None).unwrap();
  assert_eq!(kv_x(&h, 9, 0, b'c', 2, 17).await, vec![2, 3]);
  assert_eq!(kv.get("app", "cc").as_deref(), Some(&b"v1"[..]));

  // Concurrent delete race: cas.new -> delete -> swap => CasFailed, current() == Ok(None), retry swap => Ok
  assert_eq!(kv_x(&h, 12, 0, b'c', 2, 4).await, vec![1, 0, 0, 0]);
  assert_eq!(kv.get("app", "cc").as_deref(), Some(&b"vvvv"[..]));

  // Concurrent oversized overwrite: cas.new -> host overwrites with 64B during same invocation -> swap => CasError::StoreError(Other)
  let kv_hook = kv.clone();
  let overwrite_wat = format!(
    r#"(component
  (import "wasi:keyvalue/store@0.2.0-draft2" (instance $store
    (type $err-def (variant (case "no-such-store") (case "access-denied") (case "other" string)))
    (export "error" (type $err (eq $err-def)))
    (export "bucket" (type $bucket (sub resource)))
    (export "open" (func (param "identifier" string) (result (result (own $bucket) (error $err)))))
  ))
  (alias export $store "error" (type $store-err))
  (alias export $store "bucket" (type $bucket-t))
  (import "wasi:keyvalue/atomics@0.2.0-draft2" (instance $atomics
    (export "error" (type $a-err (eq $store-err)))
    (export "bucket" (type $a-bucket (eq $bucket-t)))
    (export "cas" (type $cas (sub resource)))
    (type $cas-err-def (variant (case "store-error" $a-err) (case "cas-failed" (own $cas))))
    (export "cas-error" (type $cas-err (eq $cas-err-def)))
    (export "[static]cas.new" (func (param "bucket" (borrow $a-bucket)) (param "key" string) (result (result (own $cas) (error $a-err)))))
    (export "swap" (func (param "cas" (own $cas)) (param "value" (list u8)) (result (result (error $cas-err)))))
  ))
  (import "wasi:logging/logging@0.1.0-draft" (instance $log
    (type $lvl (enum "trace" "debug" "info" "warn" "error" "critical"))
    (export "level" (type $lvl-t (eq $lvl)))
    (export "log" (func (param "level" $lvl-t) (param "context" string) (param "message" string)))
  ))
  (alias export $store "open" (func $open))
  (alias export $atomics "[static]cas.new" (func $cas-new))
  (alias export $atomics "swap" (func $swap))
  (alias export $log "log" (func $wasi-log))
  {}
  (core func $c-open (canon lower (func $open) (memory $memory) (realloc $realloc)))
  (core func $c-cas-new (canon lower (func $cas-new) (memory $memory) (realloc $realloc)))
  (core func $c-swap (canon lower (func $swap) (memory $memory) (realloc $realloc)))
  (core func $c-bdrop (canon resource.drop $bucket-t))
  (core func $c-log (canon lower (func $wasi-log) (memory $memory)))
  (core module $impl
    (import "env" "memory" (memory 2))
    (import "env" "open" (func $open (param i32 i32 i32)))
    (import "env" "cas-new" (func $cas-new (param i32 i32 i32 i32)))
    (import "env" "swap" (func $swap (param i32 i32 i32 i32)))
    (import "env" "bdrop" (func $bdrop (param i32)))
    (import "env" "wasi-log" (func $wasi-log (param i32 i32 i32 i32 i32)))
    (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
    (func (export "dispose"))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (local $b i32)
      (local $c i32)
      (call $open (i32.const 4096) (i32.const 3) (i32.const 512))
      (local.set $b (i32.load (i32.const 516)))
      (call $cas-new (local.get $b) (i32.const 4128) (i32.const 2) (i32.const 512))
      (local.set $c (i32.load (i32.const 516)))
      ;; Trigger host overwrite with 64B value during this invocation
      (call $wasi-log (i32.const 2) (i32.const 4096) (i32.const 3) (i32.const 4128) (i32.const 2))
      (call $swap (local.get $c) (i32.const 4160) (i32.const 4) (i32.const 512))
      (call $bdrop (local.get $b))
      (i32.store8 (i32.const 2048) (i32.add (i32.load8_u (i32.const 512)) (i32.const 1)))
      (i32.store8 (i32.const 2049) (i32.add (i32.load8_u (i32.const 520)) (i32.const 1)))
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 2048))
      (i32.store (i32.const 264) (i32.const 2))
      (i32.const 256)
    )
  )
  (core instance $impl_inst (instantiate $impl (with "env" (instance
    (export "memory" (memory $memory))
    (export "open" (func $c-open))
    (export "cas-new" (func $c-cas-new))
    (export "swap" (func $c-swap))
    (export "bdrop" (func $c-bdrop))
    (export "wasi-log" (func $c-log))
  ))))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)"#,
    mem_mod_wat(2, 16384, r#"(data (i32.const 4096) "app") (data (i32.const 4128) "cc") (data (i32.const 4160) "vvvv")"#),
  );
  let loader_overwrite = permissive_loader(WasmResourceLimits { max_payload_bytes: 16, ..WasmResourceLimits::default() }).with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]).with_log_sink(
    Arc::new(move |_, _, _| {
      kv_hook.set("app".to_owned(), "cc".to_owned(), vec![b'x'; 64], None).unwrap();
    }),
  );
  let (_co, _fo, ho) = load_guest_handle(&loader_overwrite, "kv-cas-overwrite", wat::parse_str(&overwrite_wat).unwrap()).await.unwrap();
  assert_eq!(ho.call_service("s", "run", Vec::new()).await.unwrap(), vec![2, 3]);

  // 2. cas.new max_wasi_resources exhaustion (1 bucket + 2 cas = 3, 3rd cas fails with Error::Other)
  let limits_res = WasmResourceLimits { max_wasi_resources: 3, ..WasmResourceLimits::default() };
  let loader_res = permissive_loader(limits_res).with_kv_store(KvStore::new()).with_allowed_kv_stores(["app"]);
  let (_c2, _f2, h2) = load_guest_handle(&loader_res, "kv-cas-res", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();
  assert_eq!(kv_x(&h2, 13, 0, 5, 0, 0).await, vec![2, 3]);

  // 3. atomics.swap handle cleanup under max_host_calls (max_wasi_resources = 2, max_host_calls = Some(2))
  let limits_meter = WasmResourceLimits { max_wasi_resources: 2, max_host_calls: Some(2), ..WasmResourceLimits::default() };
  let loader_meter = permissive_loader(limits_meter).with_kv_store(KvStore::new()).with_allowed_kv_stores(["app"]);
  let (_c3, _f3, h3) = load_guest_handle(&loader_meter, "kv-cas-meter", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();
  // open (call 1) + cas.new (call 2) Ok; swap (call 3) fails with StoreError(Other) and deletes cas from wasi_table
  assert_eq!(kv_x(&h3, 18, 0, 0, 0, 0).await, vec![0, 1, 0, 3]);
  // Subsequent invocation can still open (res 1/2) + cas.new (res 2/2), proving the failed swap did not leak the cas handle
  assert_eq!(kv_x(&h3, 8, 0, b'c', 2, 0).await, vec![0]);
}

#[tokio::test]
async fn wasi_config_and_keyvalue_input_limits_increment_errors_and_metering() {
  // 1. wasi:config oversized get key, multi-entry cumulative get-all overflow, and max_host_calls
  let key_ok = "k".repeat(96);
  let vars = VariablesStore::new();
  vars.set(key_ok.clone(), "ok");
  let limits_cfg = WasmResourceLimits { max_payload_bytes: 96, ..WasmResourceLimits::default() };
  let loader_cfg = permissive_loader(limits_cfg).with_variables_store(vars).with_allowed_variables([key_ok.clone()]);
  let (_c, _f, h_cfg) = load_guest_handle(&loader_cfg, "cfg-key-lim", build_wasi_config_component("0.2.0-rc.1")).await.unwrap();
  assert_eq!(h_cfg.call_service("s", "get_n", vec![96]).await.unwrap(), b"\x01ok");
  let over_key = h_cfg.call_service("s", "get_n", vec![97]).await.unwrap();
  assert_eq!(over_key[0], 2);
  assert!(String::from_utf8_lossy(&over_key[1..]).contains("config key (97 bytes) exceeds maximum allowed"));

  // Multi-entry cumulative get-all: "a1" (52B) + "a2" (52B) = 104B; fails at 96B (each get succeeds), passes at 104B (at-limit)
  let vars_sum = VariablesStore::new();
  vars_sum.set("a1", "a".repeat(50)); // 52B <= 96B
  vars_sum.set("a2", "b".repeat(50)); // 52B <= 96B; sum = 104B > 96B
  let loader_sum_err = permissive_loader(WasmResourceLimits { max_payload_bytes: 96, ..WasmResourceLimits::default() }).with_variables_store(vars_sum.clone()).with_allowed_variables(["a1", "a2"]);
  let (_c2, _f2, h_sum_err) = load_guest_handle(&loader_sum_err, "cfg-sum-err", build_wasi_config_component("0.2.0-rc.1")).await.unwrap();
  assert_eq!(h_sum_err.call_service("s", "get", b"a1".to_vec()).await.unwrap()[0], 1);
  assert_eq!(h_sum_err.call_service("s", "get", b"a2".to_vec()).await.unwrap()[0], 1);
  let sum_err = h_sum_err.call_service("s", "get_all", Vec::new()).await.unwrap();
  assert_eq!(sum_err[0], 2);
  assert!(String::from_utf8_lossy(&sum_err[1..]).contains("config get-all payload (104 bytes) exceeds maximum allowed (96 bytes)"));

  let loader_sum_ok = permissive_loader(WasmResourceLimits { max_payload_bytes: 128, ..WasmResourceLimits::default() }).with_variables_store(vars_sum.clone()).with_allowed_variables(["a1", "a2"]);
  let (_c3, _f3, h_sum_ok) = load_guest_handle(&loader_sum_ok, "cfg-sum-ok", build_wasi_config_component("0.2.0-rc.1")).await.unwrap();
  let sum_ok = h_sum_ok.call_service("s", "get_all", Vec::new()).await.unwrap();
  assert_eq!((sum_ok[0], sum_ok[1]), (1, 2));

  // wasi:config max_host_calls: get succeeds on 1st call, get-all fails on 2nd call; max_host_calls=0 rejects get
  let loader_cfg_cap = permissive_loader(WasmResourceLimits { max_host_calls: Some(1), ..WasmResourceLimits::default() }).with_variables_store(vars_sum.clone()).with_allowed_variables(["a1", "a2"]);
  let (_c4, _f4, h_cfg_cap) = load_guest_handle(&loader_cfg_cap, "cfg-calls", build_wasi_config_component("0.2.0-rc.1")).await.unwrap();
  let metered = h_cfg_cap.call_service("s", "get2", b"a1".to_vec()).await.unwrap();
  assert_eq!((metered[0], metered[1]), (0, 1));
  assert!(String::from_utf8_lossy(&metered[2..]).contains("host call limit exceeded"));

  let loader_cfg_zero = permissive_loader(WasmResourceLimits { max_host_calls: Some(0), ..WasmResourceLimits::default() }).with_variables_store(vars_sum).with_allowed_variables(["a1"]);
  let (_c4b, _f4b, h_cfg_zero) = load_guest_handle(&loader_cfg_zero, "cfg-calls0", build_wasi_config_component("0.2.0-rc.1")).await.unwrap();
  let metered0 = h_cfg_zero.call_service("s", "get", b"a1".to_vec()).await.unwrap();
  assert_eq!(metered0[0], 2);
  assert!(String::from_utf8_lossy(&metered0[1..]).contains("host call limit exceeded"));

  // 2. wasi:keyvalue oversized open identifier and oversized keys across bucket.{get,set,delete,exists} & atomics.increment
  let kv = KvStore::new();
  let id_ok = "s".repeat(16);
  let loader_kv = permissive_loader(WasmResourceLimits { max_payload_bytes: 16, ..WasmResourceLimits::default() }).with_kv_store(kv.clone()).with_allowed_kv_stores(["app", id_ok.as_str()]);
  let (_c5, _f5, h_kv) = load_guest_handle(&loader_kv, "kv-in-lim", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();
  assert_eq!(kv_x(&h_kv, 1, 0, b's', 16, 0).await, vec![0]); // open at-limit
  assert_eq!(kv_x(&h_kv, 1, 0, b's', 17, 0).await, vec![3]); // open oversized
  for op in [2u8, 3, 4, 5, 7] {
    assert_eq!(kv_x(&h_kv, op, 0, b'k', 16, 1).await[0], 0, "op {op} at-limit key should succeed");
    assert_eq!(kv_x(&h_kv, op, 0, b'k', 17, 1).await[0], 3, "op {op} oversized key should fail");
  }

  // 3. atomics.increment i64 overflow & non-integer (invalid UTF-8 and non-numeric) errors
  let kv_inc = KvStore::new();
  kv_inc.set("app".to_owned(), "mm".to_owned(), i64::MAX.to_string().into_bytes(), None).unwrap();
  kv_inc.set("app".to_owned(), "uu".to_owned(), vec![0xff, 0xfe], None).unwrap();
  kv_inc.set("app".to_owned(), "nn".to_owned(), b"not-an-int".to_vec(), None).unwrap();
  let loader_inc = default_loader().with_kv_store(kv_inc.clone()).with_allowed_kv_stores(["app"]);
  let (_c6, _f6, h_inc) = load_guest_handle(&loader_inc, "kv-inc-err", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();
  assert_eq!(kv_x(&h_inc, 7, 0, b'm', 2, 0).await, vec![3]); // i64::MAX + 1 overflow
  assert_eq!(kv_x(&h_inc, 7, 0, b'u', 2, 0).await, vec![3]); // invalid UTF-8
  assert_eq!(kv_x(&h_inc, 7, 0, b'n', 2, 0).await, vec![3]); // non-numeric UTF-8
  assert_eq!(kv_inc.get("app", "mm").as_deref(), Some(i64::MAX.to_string().as_bytes()));

  // 4. wasi:keyvalue max_host_calls = Some(2): open (1) + set (2) succeed, get (3) fails with Error::Other
  let loader_kv_cap = permissive_loader(WasmResourceLimits { max_host_calls: Some(2), ..WasmResourceLimits::default() }).with_kv_store(KvStore::new()).with_allowed_kv_stores(["app"]);
  let (_c7, _f7, h_kv_cap) = load_guest_handle(&loader_kv_cap, "kv-calls", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();
  assert_eq!(kv_x(&h_kv_cap, 17, 0, 0, 0, 0).await, vec![0, 3]);
}

#[tokio::test]
async fn wasi_logging_missing_sink_zero_bounds_tighter_bound_and_utf8_truncation() {
  let wasm = build_wasi_logging_component();

  // 1. Missing log_sink completes as a clean no-op
  let (_c0, _f0, h_none) = load_guest_handle(&default_loader(), "log-none", wasm.clone()).await.unwrap();
  h_none.call_service("s", "all", Vec::new()).await.unwrap();
  h_none.call_service("s", "long", Vec::new()).await.unwrap();

  // 2. max_bytes == 0 via zero max_stdio_line_bytes or zero max_payload_bytes
  for limits in [
    WasmResourceLimits { max_stdio_line_bytes: 0, max_payload_bytes: 64, ..WasmResourceLimits::default() },
    WasmResourceLimits { max_stdio_line_bytes: 64, max_payload_bytes: 0, ..WasmResourceLimits::default() },
  ] {
    let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cap = Arc::clone(&logs);
    let loader = permissive_loader(limits).with_log_sink(Arc::new(move |_, _, m| cap.lock().unwrap().push(m.to_owned())));
    let (_c, _f, h) = load_guest_handle(&loader, "log-zero", wasm.clone()).await.unwrap();
    h.call_service("s", "all", Vec::new()).await.unwrap();
    assert!(logs.lock().unwrap().is_empty(), "zero max_bytes must drop all log entries");
  }

  // 3. Tighter-bound selection: min(max_stdio_line_bytes, max_payload_bytes) in both directions
  for (stdio, payload) in [(10usize, 32usize), (32usize, 10usize)] {
    let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cap = Arc::clone(&logs);
    let limits = WasmResourceLimits { max_stdio_line_bytes: stdio, max_payload_bytes: payload, ..WasmResourceLimits::default() };
    let loader = permissive_loader(limits).with_log_sink(Arc::new(move |_, _, m| cap.lock().unwrap().push(m.to_owned())));
    let (_c, _f, h) = load_guest_handle(&loader, "log-min", wasm.clone()).await.unwrap();
    h.call_service("s", "long", Vec::new()).await.unwrap();
    let captured = logs.lock().unwrap();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].len(), 10, "expected min({stdio}, {payload}) == 10");
  }

  // 4. Multi-byte UTF-8 floor_char_boundary truncation for empty-context and oversized-context logs
  for (max_bytes, with_ctx, expected) in [
    (5usize, false, "🚀"),        // "🚀🎉🔥" (12B) sliced at 5 -> 4B
    (8usize, false, "🚀🎉"),      // at-limit 8B
    (4usize, true, "["),          // "[🚀] éé" sliced at 4 -> 1B (mid-emoji)
    (6usize, true, "[🚀]"),       // "[🚀] éé" sliced at 6 -> 6B
    (8usize, true, "[🚀"),        // "[🚀🎉] éé" sliced at 8 -> 5B (mid-emoji)
    (16usize, true, "[🚀🎉🔥] "), // "[🚀🎉🔥] éé" sliced at 16 -> 15B (mid-accent)
  ] {
    let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cap = Arc::clone(&logs);
    let limits = WasmResourceLimits { max_stdio_line_bytes: max_bytes, max_payload_bytes: 64, ..WasmResourceLimits::default() };
    let loader = permissive_loader(limits).with_log_sink(Arc::new(move |_, _, m| cap.lock().unwrap().push(m.to_owned())));
    let (_c, _f, h) = load_guest_handle(&loader, "log-utf8", wasm.clone()).await.unwrap();
    let payload = if with_ctx { vec![1] } else { Vec::new() };
    h.call_service("s", "utf8", payload).await.unwrap();
    assert_eq!(*logs.lock().unwrap(), vec![expected.to_owned()], "max_bytes={max_bytes} with_ctx={with_ctx}");
  }
}

fn compile_wasi_kv_component(label: &str, data: &str, with_atomics: bool, with_get: bool, with_drop_bucket: bool, impl_body: &str) -> Vec<u8> {
  let mem = mem_mod_wat(2, 16384, data);
  let get_export =
    if with_get { "\n    (export \"[method]bucket.get\" (func (param \"self\" (borrow $bucket)) (param \"key\" string) (result (result (option (list u8)) (error $err)))))" } else { "" };
  let atomics_decl = if with_atomics {
    r#"
  (alias export $kv-store "error" (type $store-err))
  (alias export $kv-store "bucket" (type $bucket-t))
  (import "wasi:keyvalue/atomics@0.2.0-draft2" (instance $atomics
    (export "error" (type $a-err (eq $store-err)))
    (export "bucket" (type $a-bucket (eq $bucket-t)))
    (export "cas" (type $cas (sub resource)))
    (type $cas-err-def (variant (case "store-error" $a-err) (case "cas-failed" (own $cas))))
    (export "cas-error" (type $cas-err (eq $cas-err-def)))
    (export "[static]cas.new" (func (param "bucket" (borrow $a-bucket)) (param "key" string) (result (result (own $cas) (error $a-err)))))
    (export "[method]cas.current" (func (param "self" (borrow $cas)) (result (result (option (list u8)) (error $a-err)))))
    (export "swap" (func (param "cas" (own $cas)) (param "value" (list u8)) (result (result (error $cas-err)))))
  ))
  (alias export $atomics "[static]cas.new" (func $cas-new))
  (alias export $atomics "[method]cas.current" (func $cas-current))
  (alias export $atomics "swap" (func $cas-swap))"#
  } else {
    ""
  };
  let (mut aliases, mut lowers, mut core_imports, mut env_exports) = (String::new(), String::new(), String::new(), String::new());
  if with_get {
    aliases.push_str("\n  (alias export $kv-store \"[method]bucket.get\" (func $f-get))");
    lowers.push_str("\n  (core func $c-get (canon lower (func $f-get) (memory $memory) (realloc $realloc)))");
    core_imports.push_str("\n    (import \"env\" \"get\" (func $get (param i32 i32 i32 i32)))");
    env_exports.push_str("\n    (export \"get\" (func $c-get))");
  }
  if with_drop_bucket {
    aliases.push_str("\n  (alias export $kv-store \"bucket\" (type $bucket-drop))");
    lowers.push_str("\n  (core func $c-drop (canon resource.drop $bucket-drop))");
    core_imports.push_str("\n    (import \"env\" \"drop-bucket\" (func $drop-bucket (param i32)))");
    env_exports.push_str("\n    (export \"drop-bucket\" (func $c-drop))");
  }
  if with_atomics {
    lowers.push_str(
      "\n  (core func $c-cas-new (canon lower (func $cas-new) (memory $memory) (realloc $realloc)))\n  (core func $c-cas-current (canon lower (func $cas-current) (memory $memory) (realloc $realloc)))\n  (core func $c-cas-swap (canon lower (func $cas-swap) (memory $memory) (realloc $realloc)))",
    );
    core_imports.push_str(
      "\n    (import \"env\" \"cas-new\" (func $cas-new (param i32 i32 i32 i32)))\n    (import \"env\" \"cas-current\" (func $cas-current (param i32 i32)))\n    (import \"env\" \"cas-swap\" (func $cas-swap (param i32 i32 i32 i32)))",
    );
    env_exports.push_str("\n    (export \"cas-new\" (func $c-cas-new))\n    (export \"cas-current\" (func $c-cas-current))\n    (export \"cas-swap\" (func $c-cas-swap))");
  }
  let wat = format!(
    r#"(component
  (import "wasi:keyvalue/store@0.2.0-draft2" (instance $kv-store
    (type $err-def (variant (case "no-such-store") (case "access-denied") (case "other" string)))
    (export "error" (type $err (eq $err-def)))
    (export "bucket" (type $bucket (sub resource)))
    (export "open" (func (param "identifier" string) (result (result (own $bucket) (error $err)))))
    (export "[method]bucket.set" (func (param "self" (borrow $bucket)) (param "key" string) (param "value" (list u8)) (result (result (error $err))))){get_export}
  )){atomics_decl}
  (alias export $kv-store "open" (func $f-open))
  (alias export $kv-store "[method]bucket.set" (func $f-set)){aliases}
  {mem}
  (core func $c-open (canon lower (func $f-open) (memory $memory) (realloc $realloc)))
  (core func $c-set (canon lower (func $f-set) (memory $memory) (realloc $realloc))){lowers}
  (core module $impl
    (import "env" "memory" (memory 2))
    (import "env" "open" (func $open (param i32 i32 i32)))
    (import "env" "set" (func $set (param i32 i32 i32 i32 i32 i32))){core_imports}
    {impl_body}
  )
  (core instance $impl_inst (instantiate $impl (with "env" (instance
    (export "memory" (memory $memory))
    (export "open" (func $c-open))
    (export "set" (func $c-set)){env_exports}
  ))))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)"#
  );
  wat::parse_str(&wat).unwrap_or_else(|e| panic!("parse {label} WAT: {e}\n{wat}"))
}

#[tokio::test]
async fn wasi_cloud_pooled_checkin_reclaims_leaked_bucket_and_cas_handles_without_table_exhaustion() {
  let wasm = compile_wasi_kv_component(
    "leaking WASI KV component",
    r#"(data (i32.const 4096) "app") (data (i32.const 4128) "k") (data (i32.const 4160) "bumped") (data (i32.const 4192) "stale")"#,
    true,
    false,
    false,
    &format!(
      r#"(func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
    (func (export "dispose"))
    (func $ret (param $p i32) (param $l i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (local.get $p)) (i32.store (i32.const 264) (local.get $l)) (i32.const 256))
    (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
      (local $b i32) (local $c i32) (local $vp i32) (local $vl i32)
      (call $open (i32.const 4096) (i32.const 3) (i32.const 512))
      (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (i32.store8 (i32.const 2048) (i32.const 1)) (return (call $ret (i32.const 2048) (i32.const 1)))))
      (local.set $b (i32.load (i32.const 516)))
      (call $cas-new (local.get $b) (i32.const 4128) (i32.const 1) (i32.const 512))
      (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (i32.store8 (i32.const 2048) (i32.const 2)) (return (call $ret (i32.const 2048) (i32.const 1)))))
      (local.set $c (i32.load (i32.const 516)))
      (if (i32.eq (i32.load8_u (local.get $mp)) (i32.const 99)) (then
        (call $set (local.get $b) (i32.const 4128) (i32.const 1) (i32.const 4160) (i32.const 6) (i32.const 512))
        (call $cas-swap (local.get $c) (i32.const 4192) (i32.const 5) (i32.const 512))
        (if (i32.or (i32.ne (i32.load8_u (i32.const 512)) (i32.const 1)) (i32.ne (i32.load8_u (i32.const 516)) (i32.const 1))) (then (i32.store8 (i32.const 2048) (i32.const 3)) (return (call $ret (i32.const 2048) (i32.const 1)))))
        (local.set $c (i32.load (i32.const 520)))))
      (call $cas-current (local.get $c) (i32.const 512))
      (if (i32.or (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (i32.ne (i32.load8_u (i32.const 516)) (i32.const 1))) (then (i32.store8 (i32.const 2048) (i32.const 4)) (return (call $ret (i32.const 2048) (i32.const 1)))))
      (local.set $vp (i32.load (i32.const 520))) (local.set $vl (i32.load (i32.const 524)))
      (i32.store8 (i32.const 2048) (i32.const 0)) (memory.copy (i32.const 2049) (local.get $vp) (local.get $vl))
      (call $ret (i32.const 2048) (i32.add (local.get $vl) (i32.const 1))))"#
    ),
  );

  let kv = KvStore::new();
  kv.set("app".to_owned(), "k".to_owned(), b"snapshot-v1".to_vec(), None).unwrap();

  let max_wasi_resources = 8usize;
  let limits = WasmResourceLimits { max_wasi_resources, max_concurrent_instances: Some(1), max_invocations_per_instance: Some(100), ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_kv_store(kv).with_allowed_kv_stores(["app"]);
  let (_ctx, _fiber, handle) = load_guest_handle(&loader, "kv-leak-pool", wasm).await.unwrap();

  // Run far more than max_wasi_resources invocations that each leak 1 bucket + 1 CAS handle.
  for i in 0..(max_wasi_resources * 3) {
    let res = handle.call_service("s", "leak", Vec::new()).await.unwrap();
    assert_eq!(res[0], 0, "invocation {i} failed with tag {} (table exhaustion)", res[0]);
    assert_eq!(&res[1..], b"snapshot-v1", "invocation {i} returned wrong CAS snapshot");
  }

  // Also run > max_wasi_resources conflict invocations that leak both bucket and conflict-returned CAS handles.
  for i in 0..(max_wasi_resources * 2) {
    let res = handle.call_service("s", "conflict", Vec::new()).await.unwrap();
    assert_eq!(res[0], 0, "conflict invocation {i} failed with tag {} (table exhaustion)", res[0]);
    assert_eq!(&res[1..], b"bumped", "conflict invocation {i} returned wrong conflict CAS snapshot");
  }
}

#[tokio::test]
async fn wasi_cloud_cleans_up_resources_leaked_in_apply_and_dispose() {
  let wasm = compile_wasi_kv_component(
    "apply/dispose leaking KV component",
    r#"(data (i32.const 1024) "app")"#,
    false,
    false,
    false,
    &format!(
      r#"(func $leak-two (result i32)
      (call $open (i32.const 1024) (i32.const 3) (i32.const 512))
      (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (return (i32.const 1))))
      (call $open (i32.const 1024) (i32.const 3) (i32.const 512))
      (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (return (i32.const 2))))
      (i32.const 0))
    (func (export "apply") (param i32 i32) (result i32) (drop (call $leak-two)) {OK_UNIT_WAT})
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store8 (i32.const 2048) (call $leak-two))
      (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 2048)) (i32.store (i32.const 264) (i32.const 1)) (i32.const 256))
    (func (export "dispose") (drop (call $leak-two)))"#
    ),
  );

  // High-water mark is (max_wasi_resources / 2).max(1).
  // With max_wasi_resources = 3, high-water mark is 1, so leaking 2 handles in `apply()`
  // must fail initialization cleanly instead of silently discarding live handles.
  let tight_limits = WasmResourceLimits { max_wasi_resources: 3, max_concurrent_instances: Some(1), ..WasmResourceLimits::default() };
  let tight_loader = permissive_loader(tight_limits).with_kv_store(KvStore::new()).with_allowed_kv_stores(["app"]);
  let err = load_guest_handle(&tight_loader, "kv-apply-hwm-reject", wasm.clone()).await.err().expect("apply() exceeding high-water mark must fail");
  let msg = err.to_string();
  assert!(msg.contains("retained 2 live WASI Cloud handles") && msg.contains("high-water mark"), "unexpected error: {msg}");

  // With max_wasi_resources = 8, high-water mark is 4: `apply()` retaining 2 handles succeeds,
  // and each `on-call` leaking 2 more reaches 4 >= 4, triggering instance recycling on checkin
  // so repeated invocations never exhaust the resource table.
  let recycle_limits = WasmResourceLimits { max_wasi_resources: 8, max_concurrent_instances: Some(1), max_invocations_per_instance: Some(100), ..WasmResourceLimits::default() };
  let recycle_loader = permissive_loader(recycle_limits).with_kv_store(KvStore::new()).with_allowed_kv_stores(["app"]);
  let (_ctx, fiber, handle) = load_guest_handle(&recycle_loader, "kv-apply-dispose-recycle", wasm).await.unwrap();

  for i in 0..8 {
    let res = handle.call_service("s", "open", Vec::new()).await.unwrap();
    assert_eq!(res, vec![0], "invocation {i} failed because leaked handles were not recycled on checkin");
  }

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_cloud_preserves_cached_handles_across_plugin_lifecycle() {
  // 1. Plugin opens a bucket in `apply()`, caches it in a global, writes in `on-event`,
  //    reads/writes in `on-call`, and writes + drops it in `dispose()`.
  let wasm = compile_wasi_kv_component(
    "cached bucket lifecycle",
    r#"(data (i32.const 1024) "app") (data (i32.const 1040) "ev") (data (i32.const 1048) "call") (data (i32.const 1056) "disp") (data (i32.const 1064) "ok")"#,
    false,
    true,
    true,
    &format!(
      r#"(global $cached (mut i32) (i32.const 0))
    (func (export "apply") (param i32 i32) (result i32)
      (call $open (i32.const 1024) (i32.const 3) (i32.const 512))
      (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
      (global.set $cached (i32.load (i32.const 516))) {OK_UNIT_WAT})
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (call $set (global.get $cached) (i32.const 1040) (i32.const 2) (i32.const 1064) (i32.const 2) (i32.const 512))
      (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable))) {OK_UNIT_WAT})
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (call $set (global.get $cached) (i32.const 1048) (i32.const 4) (i32.const 1064) (i32.const 2) (i32.const 512))
      (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
      (call $get (global.get $cached) (i32.const 1040) (i32.const 2) (i32.const 512))
      (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
      (if (i32.ne (i32.load8_u (i32.const 516)) (i32.const 1)) (then (unreachable)))
      (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.load (i32.const 520))) (i32.store (i32.const 264) (i32.load (i32.const 524))) (i32.const 256))
    (func (export "dispose")
      (call $set (global.get $cached) (i32.const 1056) (i32.const 4) (i32.const 1064) (i32.const 2) (i32.const 512))
      (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
      (call $drop-bucket (global.get $cached)))"#
    ),
  );

  let kv = KvStore::new();
  let limits = WasmResourceLimits { max_wasi_resources: 8, max_concurrent_instances: Some(1), max_invocations_per_instance: Some(100), ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);
  let (_ctx, fiber, handle) = load_guest_handle(&loader, "kv-cached-lifecycle", wasm).await.unwrap();

  handle.call_event("evt", Vec::new()).await.unwrap();
  assert_eq!(kv.get("app", "ev"), Some(b"ok".to_vec()));

  for _ in 0..3 {
    let out = handle.call_service("s", "read", Vec::new()).await.unwrap();
    assert_eq!(out, b"ok");
  }
  assert_eq!(kv.get("app", "call"), Some(b"ok".to_vec()));

  fiber.dispose().await.unwrap();
  assert_eq!(kv.get("app", "disp"), Some(b"ok".to_vec()));

  // 2. Plugin lazily opens a bucket on first `on-call`, caches it in a global, and reuses it on subsequent calls.
  let lazy_wasm = compile_wasi_kv_component(
    "lazy bucket",
    r#"(data (i32.const 1024) "app") (data (i32.const 1040) "lazy") (data (i32.const 1048) "v")"#,
    false,
    false,
    false,
    &format!(
      r#"(global $has_bucket (mut i32) (i32.const 0)) (global $bucket (mut i32) (i32.const 0)) (global $opens (mut i32) (i32.const 0))
    (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
    (func (export "dispose"))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (if (i32.eqz (global.get $has_bucket)) (then
        (call $open (i32.const 1024) (i32.const 3) (i32.const 512))
        (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
        (global.set $bucket (i32.load (i32.const 516)))
        (global.set $has_bucket (i32.const 1))
        (global.set $opens (i32.add (global.get $opens) (i32.const 1)))))
      (call $set (global.get $bucket) (i32.const 1040) (i32.const 4) (i32.const 1048) (i32.const 1) (i32.const 512))
      (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
      (i32.store8 (i32.const 2048) (global.get $opens))
      (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 2048)) (i32.store (i32.const 264) (i32.const 1)) (i32.const 256))"#
    ),
  );
  let lazy_kv = KvStore::new();
  let lazy_loader = permissive_loader(WasmResourceLimits { max_wasi_resources: 8, max_concurrent_instances: Some(1), max_invocations_per_instance: Some(100), ..WasmResourceLimits::default() })
    .with_kv_store(lazy_kv.clone())
    .with_allowed_kv_stores(["app"]);
  let (_ctx2, fiber2, handle2) = load_guest_handle(&lazy_loader, "kv-lazy-cached", lazy_wasm).await.unwrap();

  for _ in 0..4 {
    let out = handle2.call_service("s", "work", Vec::new()).await.unwrap();
    assert_eq!(out, vec![1], "cached bucket must survive across calls so open() runs only once");
  }
  assert_eq!(lazy_kv.get("app", "lazy"), Some(b"v".to_vec()));
  fiber2.dispose().await.unwrap();
}

#[cfg(feature = "wasi-http")]
#[tokio::test]
async fn wasi_cloud_recycles_wasi_http_proxy_with_leaked_kv_handles() {
  // Stateless wasi:http/proxy component that opens a wasi:keyvalue bucket on every request and never drops it.
  // Because WasiHttpProxy recycles on checkin whenever live WASI Cloud handles > 0,
  // repeated requests must never exhaust max_wasi_resources.
  let kv_imports = r#"
  (import "wasi:keyvalue/store@0.2.0-draft2" (instance $kv-store
    (type $kv-err-def (variant (case "no-such-store") (case "access-denied") (case "other" string)))
    (export "error" (type $kv-err (eq $kv-err-def)))
    (export "bucket" (type $kv-bucket (sub resource)))
    (export "open" (func (param "identifier" string) (result (result (own $kv-bucket) (error $kv-err)))))
  ))
  (alias export $kv-store "open" (func $f-kv-open))"#;
  let kv_core_lower = r#"(core func $c-kv-open (canon lower (func $f-kv-open) (memory $memory) (realloc $realloc)))"#;
  let wasm = compile_wasi_http_component(
    "http-proxy-kv-leak",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 16384,
      extra_imports: kv_imports,
      extra_lowers: kv_core_lower,
      extra_core_imports: r#"(import "env" "kv-open" (func $kv-open (param i32 i32 i32)))"#,
      extra_env_exports: r#"(export "kv-open" (func $c-kv-open))"#,
      data: r#"(data (i32.const 1024) "app") (data (i32.const 1040) "ok")"#,
      imports: &["fields-new", "resp-new", "resp-body", "body-write", "stream-write", "stream-drop", "body-finish", "outparam-set"],
      body: r#"(local $resp i32) (local $body i32) (local $stream i32)
        (call $kv-open (i32.const 1024) (i32.const 3) (i32.const 512))
        (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
        (local.set $resp (call $resp-new (call $fields-new)))
        (call $resp-body (local.get $resp) (i32.const 2048))
        (local.set $body (i32.load (i32.const 2052)))
        (call $body-write (local.get $body) (i32.const 2048))
        (local.set $stream (i32.load (i32.const 2052)))
        (call $stream-write (local.get $stream) (i32.const 1040) (i32.const 2) (i32.const 2048))
        (call $stream-drop (local.get $stream))
        (call $body-finish (local.get $body) (i32.const 0) (i32.const 0) (i32.const 2048))
        (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  );

  let limits = WasmResourceLimits { max_wasi_resources: 12, max_concurrent_instances: Some(1), max_invocations_per_instance: Some(100), ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_kv_store(KvStore::new()).with_allowed_kv_stores(["app"]);
  let (_ctx, fiber, handle) = load_guest_handle(&loader, "http-proxy-kv-leak", wasm).await.unwrap();

  for i in 0..16 {
    let resp = handle.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap_or_else(|e| panic!("request {i} failed: {e}"));
    assert_eq!((resp.status, resp.body.as_slice()), (200, b"ok".as_slice()));
  }
  fiber.dispose().await.unwrap();
}

#[test]
fn kv_store_postcard_snapshot_export_import_ttl_and_quotas() {
  use std::time::Duration;

  let store = KvStore::new();
  assert!(store.is_empty());

  store.set("app".to_owned(), "persist".to_owned(), b"hello".to_vec(), None).unwrap();
  store.set("app".to_owned(), "short".to_owned(), b"gone".to_vec(), Some(5_000)).unwrap();
  store.set("cache".to_owned(), "ttl".to_owned(), b"alive".to_vec(), Some(20_000)).unwrap();
  assert!(!store.is_empty());

  // Advance 10s: "short" expires, "ttl" has ~10s remaining, "persist" has no TTL.
  store.advance_clock(Duration::from_secs(10));
  let bytes = store.export_snapshot().unwrap();

  // Import into a fresh store and verify pruned + surviving keys and remaining TTL.
  let restored = KvStore::new();
  assert!(restored.is_empty());
  let imported = restored.import_snapshot(&bytes).unwrap();
  assert_eq!(imported, 2);
  assert!(!restored.is_empty());
  assert_eq!(restored.get("app", "persist"), Some(b"hello".to_vec()));
  assert_eq!(restored.get("app", "short"), None);
  assert_eq!(restored.get("cache", "ttl"), Some(b"alive".to_vec()));

  // Remaining TTL (~10s) must expire after advancing 11s on the restored store.
  restored.advance_clock(Duration::from_secs(11));
  assert_eq!(restored.get("cache", "ttl"), None);
  assert_eq!(restored.get("app", "persist"), Some(b"hello".to_vec()));

  // Deleting the last remaining key makes is_empty() return true.
  assert!(restored.delete("app", "persist"));
  assert!(restored.is_empty());

  // Quota enforcement on import_snapshot.
  let tight_total = KvStore::new().with_max_total_keys(1);
  assert!(tight_total.import_snapshot(&bytes).unwrap_err().contains("limit"));

  let tight_bytes = KvStore::new().with_max_total_bytes(4);
  assert!(tight_bytes.import_snapshot(&bytes).unwrap_err().contains("limit"));

  let multi_in_one = KvStore::new();
  multi_in_one.set("app".to_owned(), "k1".to_owned(), b"1".to_vec(), None).unwrap();
  multi_in_one.set("app".to_owned(), "k2".to_owned(), b"2".to_vec(), None).unwrap();
  let multi_bytes = multi_in_one.export_snapshot().unwrap();
  let tight_per_store = KvStore::new().with_max_keys_per_store(1);
  assert!(tight_per_store.import_snapshot(&multi_bytes).unwrap_err().contains("limit"));

  // Malformed snapshots must be rejected cleanly.
  assert!(KvStore::new().import_snapshot(&[]).unwrap_err().contains("decode"));
  assert!(KvStore::new().import_snapshot(&[0xff, 0x00, 0x01]).unwrap_err().contains("version"));
  let mut bad_ver = bytes.clone();
  bad_ver[0] = 99;
  assert!(KvStore::new().import_snapshot(&bad_ver).unwrap_err().contains("version"));
  let mut trailing = bytes;
  trailing.push(0x42);
  assert!(KvStore::new().import_snapshot(&trailing).unwrap_err().contains("trailing"));

  // Crafted huge varint length prefixes must be rejected without OOM.
  let crafted_huge_stores = [1u8, 0xff, 0xff, 0xff, 0xff, 0x0f];
  assert!(KvStore::new().import_snapshot(&crafted_huge_stores).unwrap_err().contains("limit"));
  let crafted_huge_entries = [1u8, 1u8, 1u8, b'a', 0xff, 0xff, 0xff, 0xff, 0x0f];
  assert!(KvStore::new().import_snapshot(&crafted_huge_entries).unwrap_err().contains("limit"));

  // Atomicity: when an import exceeds quota on a later entry, live KV state must remain completely unmutated.
  let live = KvStore::new().with_max_total_keys(2);
  live.set("app".to_owned(), "existing".to_owned(), b"keep".to_vec(), None).unwrap();
  let err = live.import_snapshot(&multi_bytes).unwrap_err();
  assert!(err.contains("limit"), "unexpected error: {err}");
  assert_eq!(live.total_keys(), 1);
  assert_eq!(live.get("app", "existing"), Some(b"keep".to_vec()));
  assert_eq!(live.get("app", "k1"), None);
  assert_eq!(live.get("app", "k2"), None);
}

#[test]
fn kv_snapshot_repeated_store_blocks_deduplication_long_names_and_concurrent_read() {
  use cordis_package_wasm::KvStore;
  use serde::Serialize;

  #[derive(Serialize)]
  struct RawSnapEntry<'a> {
    key: &'a str,
    value: &'a [u8],
    ttl_ms: Option<u64>,
  }
  #[derive(Serialize)]
  struct RawSnapStore<'a> {
    store: &'a str,
    entries: Vec<RawSnapEntry<'a>>,
  }
  #[derive(Serialize)]
  struct RawSnap<'a> {
    version: u8,
    stores: Vec<RawSnapStore<'a>>,
  }

  // 1. Repeated store blocks for the same store must NOT reset per-store key/byte quotas.
  let split_blocks = RawSnap {
    version: 1,
    stores: vec![
      RawSnapStore { store: "app", entries: vec![RawSnapEntry { key: "k1", value: b"1234", ttl_ms: None }] },
      RawSnapStore { store: "app", entries: vec![RawSnapEntry { key: "k2", value: b"5678", ttl_ms: None }] },
    ],
  };
  let split_bytes = postcard::to_allocvec(&split_blocks).unwrap();
  let limited_keys = KvStore::new().with_max_keys_per_store(1);
  assert!(limited_keys.import_snapshot(&split_bytes).unwrap_err().contains("limit"));
  assert_eq!(limited_keys.total_keys(), 0, "failed repeated-block import must leave store untouched");

  let limited_bytes = KvStore::new().with_max_bytes_per_store(8); // k1(2)+4 + k2(2)+4 = 12 > 8
  assert!(limited_bytes.import_snapshot(&split_bytes).unwrap_err().contains("limit"));

  // 2. Duplicate keys across blocks deduplicate cleanly (last write wins) and count once against quotas.
  let dup_key = RawSnap {
    version: 1,
    stores: vec![
      RawSnapStore { store: "app", entries: vec![RawSnapEntry { key: "k1", value: b"old", ttl_ms: None }] },
      RawSnapStore { store: "app", entries: vec![RawSnapEntry { key: "k1", value: b"new", ttl_ms: None }] },
    ],
  };
  let dup_bytes = postcard::to_allocvec(&dup_key).unwrap();
  let exact_one = KvStore::new().with_max_keys_per_store(1).with_max_bytes_per_store(5);
  assert_eq!(exact_one.import_snapshot(&dup_bytes).expect("deduplicated key fits limit"), 1);
  assert_eq!(exact_one.get("app", "k1"), Some(b"new".to_vec()));

  // 3. Long store names and multiple stores export & import cleanly.
  let long_src = KvStore::new();
  for i in 0..8 {
    let store_name = format!("tenant-{i:02}-{}", "x".repeat(64));
    long_src.set(store_name, "k".to_owned(), b"val".to_vec(), None).unwrap();
  }
  let long_bytes = long_src.export_snapshot().expect("export long store names");
  let long_dst = KvStore::new();
  assert_eq!(long_dst.import_snapshot(&long_bytes).expect("import long store names"), 8);
  assert_eq!(long_dst.total_keys(), 8);

  // 4. Concurrent reads succeed alongside export_snapshot (read locks, no write-lock blocking).
  let shared = Arc::new(long_dst);
  let reader = Arc::clone(&shared);
  let handle = std::thread::spawn(move || {
    for _ in 0..64 {
      let _ = reader.list_keys_bounded(&format!("tenant-00-{}", "x".repeat(64)), None, 4096).unwrap();
    }
  });
  for _ in 0..16 {
    let snap = shared.export_snapshot().unwrap();
    assert!(!snap.is_empty());
  }
  handle.join().expect("reader thread");
}
