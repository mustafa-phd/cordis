//! Real compiled WASI cloud (`wasi:config/store`, `wasi:keyvalue/{store,atomics,batch}`, `wasi:logging/logging`) component tests.
use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, WasiKvWatSpec, compile_wasi_kv_component, default_loader, escape_wat_bytes, mem_mod_wat, mount_loaded, permissive_loader};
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
    r#"(component (import "wasi:config/store@{ver}" (instance $cfg (type $err-def (variant (case "upstream" string) (case "io" string))) (export "error" (type $err (eq $err-def))) (export "get" (func (param "key" string) (result (result (option string) (error $err))))) (export "get-all" (func (result (result (list (tuple string string)) (error $err))))) )) (alias export $cfg "get" (func $cfg-get)) (alias export $cfg "get-all" (func $cfg-get-all)) {mem} (core func $c-get (canon lower (func $cfg-get) (memory $memory) (realloc $realloc))) (core func $c-get-all (canon lower (func $cfg-get-all) (memory $memory) (realloc $realloc))) (core module $impl (import "env" "memory" (memory 2)) (import "env" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32))) (import "env" "cfg-get" (func $cfg-get (param i32 i32 i32))) (import "env" "cfg-get-all" (func $cfg-get-all (param i32))) (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "dispose")) (func $ret-bytes (param $ptr i32) (param $len i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (local.get $ptr)) (i32.store (i32.const 264) (local.get $len)) (i32.const 256) ) (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32) (local $out i32) (local $p i32) (local $l i32) (local $i i32) (local $n i32) (local $pos i32) (local $kp i32) (local $kl i32) (local $vp i32) (local $vl i32) (if (i32.or (i32.eq (local.get $ml) (i32.const 3)) (i32.eq (local.get $ml) (i32.const 5))) (then (if (i32.eq (local.get $ml) (i32.const 5)) (then (local.set $pl (i32.load8_u (local.get $pp))) (local.set $pp (i32.const 4096)) (memory.fill (local.get $pp) (i32.const 107) (local.get $pl)) ) ) (call $cfg-get (local.get $pp) (local.get $pl) (i32.const 512)) (if (i32.eqz (i32.load8_u (i32.const 512))) (then (if (i32.eqz (i32.load8_u (i32.const 516))) (then (i32.store8 (i32.const 1024) (i32.const 0)) (return (call $ret-bytes (i32.const 1024) (i32.const 1))) ) (else (local.set $p (i32.load (i32.const 520))) (local.set $l (i32.load (i32.const 524))) (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $l) (i32.const 1)))) (i32.store8 (local.get $out) (i32.const 1)) (memory.copy (i32.add (local.get $out) (i32.const 1)) (local.get $p) (local.get $l)) (return (call $ret-bytes (local.get $out) (i32.add (local.get $l) (i32.const 1)))) ) ) ) (else (local.set $p (i32.load (i32.const 520))) (local.set $l (i32.load (i32.const 524))) (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $l) (i32.const 1)))) (i32.store8 (local.get $out) (i32.const 2)) (memory.copy (i32.add (local.get $out) (i32.const 1)) (local.get $p) (local.get $l)) (return (call $ret-bytes (local.get $out) (i32.add (local.get $l) (i32.const 1)))) ) ) ) ) (if (i32.eq (local.get $ml) (i32.const 4)) (then (call $cfg-get (local.get $pp) (local.get $pl) (i32.const 512)) (local.set $i (i32.load8_u (i32.const 512))) (call $cfg-get-all (i32.const 512)) (local.set $n (i32.load8_u (i32.const 512))) (if (i32.ne (local.get $n) (i32.const 0)) (then (local.set $p (i32.load (i32.const 520))) (local.set $l (i32.load (i32.const 524))) (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $l) (i32.const 2)))) (i32.store8 (local.get $out) (local.get $i)) (i32.store8 (i32.add (local.get $out) (i32.const 1)) (local.get $n)) (memory.copy (i32.add (local.get $out) (i32.const 2)) (local.get $p) (local.get $l)) (return (call $ret-bytes (local.get $out) (i32.add (local.get $l) (i32.const 2)))) ) ) (i32.store8 (i32.const 1024) (local.get $i)) (i32.store8 (i32.const 1025) (local.get $n)) (return (call $ret-bytes (i32.const 1024) (i32.const 2))) ) ) (call $cfg-get-all (i32.const 512)) (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (local.set $p (i32.load (i32.const 520))) (local.set $l (i32.load (i32.const 524))) (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $l) (i32.const 1)))) (i32.store8 (local.get $out) (i32.const 2)) (memory.copy (i32.add (local.get $out) (i32.const 1)) (local.get $p) (local.get $l)) (return (call $ret-bytes (local.get $out) (i32.add (local.get $l) (i32.const 1)))) ) ) (local.set $p (i32.load (i32.const 516))) (local.set $n (i32.load (i32.const 520))) (local.set $out (i32.const 2048)) (i32.store8 (local.get $out) (i32.const 1)) (i32.store8 (i32.add (local.get $out) (i32.const 1)) (local.get $n)) (local.set $pos (i32.add (local.get $out) (i32.const 2))) (local.set $i (i32.const 0)) (block $done (loop $lp (br_if $done (i32.ge_u (local.get $i) (local.get $n))) (local.set $kp (i32.load (i32.add (local.get $p) (i32.mul (local.get $i) (i32.const 16))))) (local.set $kl (i32.load (i32.add (local.get $p) (i32.add (i32.mul (local.get $i) (i32.const 16)) (i32.const 4))))) (local.set $vp (i32.load (i32.add (local.get $p) (i32.add (i32.mul (local.get $i) (i32.const 16)) (i32.const 8))))) (local.set $vl (i32.load (i32.add (local.get $p) (i32.add (i32.mul (local.get $i) (i32.const 16)) (i32.const 12))))) (i32.store8 (local.get $pos) (local.get $kl)) (local.set $pos (i32.add (local.get $pos) (i32.const 1))) (memory.copy (local.get $pos) (local.get $kp) (local.get $kl)) (local.set $pos (i32.add (local.get $pos) (local.get $kl))) (i32.store8 (local.get $pos) (local.get $vl)) (local.set $pos (i32.add (local.get $pos) (i32.const 1))) (memory.copy (local.get $pos) (local.get $vp) (local.get $vl)) (local.set $pos (i32.add (local.get $pos) (local.get $vl))) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $lp) ) ) (call $ret-bytes (local.get $out) (i32.sub (local.get $pos) (local.get $out))) ) ) (core instance $impl_inst (instantiate $impl (with "env" (instance (export "memory" (memory $memory)) (export "realloc" (func $realloc)) (export "cfg-get" (func $c-get)) (export "cfg-get-all" (func $c-get-all)) )))) {GUEST_LIFTS_AND_EXPORT_WAT} )"#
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
    let res = handle.call_service("s", "get", b"allowed_a".to_vec()).await.unwrap();
    assert_eq!(res[0], 1, "version {ver} expected Ok(Some)");
    assert_eq!(&res[1..], b"alpha");
    let res = handle.call_service("s", "get", b"missing_ok".to_vec()).await.unwrap();
    assert_eq!(res, vec![0], "version {ver} expected Ok(None)");
    let res = handle.call_service("s", "get", b"secret_key".to_vec()).await.unwrap();
    assert_eq!(res[0], 2, "version {ver} expected Err(upstream)");
    let msg = String::from_utf8_lossy(&res[1..]);
    assert!(msg.contains("capability denied"), "unexpected error: {msg}");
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
  let loader_no_store = default_loader().with_allowed_variables(["allowed_a"]);
  let (_ctx1, _fiber1, handle1) = load_guest_handle(&loader_no_store, "cfg-no-store", build_wasi_config_component("0.2.0-rc.1")).await.unwrap();
  let res_get = handle1.call_service("s", "get", b"allowed_a".to_vec()).await.unwrap();
  assert_eq!(res_get[0], 2);
  assert!(String::from_utf8_lossy(&res_get[1..]).contains("not attached"));
  let res_all = handle1.call_service("s", "get_all", Vec::new()).await.unwrap();
  assert_eq!(res_all[0], 2);
  assert!(String::from_utf8_lossy(&res_all[1..]).contains("not attached"));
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
  let (get_many_ret, hit_check_offset) = (if is_draft2 { "(list (tuple string (option (list u8))))" } else { "(list (option (tuple string (list u8))))" }, if is_draft2 { 8 } else { 0 });
  let mem = mem_mod_wat(
    2,
    16384,
    r#"(data (i32.const 1024) "app") (data (i32.const 1032) "k1") (data (i32.const 1040) "v1") (data (i32.const 1048) "ctr") (data (i32.const 1056) "ck") (data (i32.const 1064) "v2") (data (i32.const 1072) "host-race") (data (i32.const 1088) "a") (data (i32.const 1096) "1") (data (i32.const 1104) "b") (data (i32.const 1112) "2") (data (i32.const 1120) "missing") (data (i32.const 1136) "other")"#,
  );
  let wat = format!(
    r#"(component (import "wasi:keyvalue/store@{ver}" (instance $kv-store (type $err-def (variant (case "no-such-store") (case "access-denied") (case "other" string))) (export "error" (type $err (eq $err-def))) (type $kr-def (record (field "keys" (list string)) (field "cursor" (option string)))) (export "key-response" (type $kr (eq $kr-def))) (export "bucket" (type $bucket (sub resource))) (export "open" (func (param "identifier" string) (result (result (own $bucket) (error $err))))) (export "[method]bucket.get" (func (param "self" (borrow $bucket)) (param "key" string) (result (result (option (list u8)) (error $err))))) (export "[method]bucket.set" (func (param "self" (borrow $bucket)) (param "key" string) (param "value" (list u8)) (result (result (error $err))))) (export "[method]bucket.delete" (func (param "self" (borrow $bucket)) (param "key" string) (result (result (error $err))))) (export "[method]bucket.exists" (func (param "self" (borrow $bucket)) (param "key" string) (result (result bool (error $err))))) (export "[method]bucket.list-keys" (func (param "self" (borrow $bucket)) (param "cursor" (option string)) (result (result $kr (error $err))))) )) (alias export $kv-store "bucket" (type $bucket-ty)) (alias export $kv-store "error" (type $err-ty)) (import "wasi:keyvalue/atomics@{ver}" (instance $kv-atomics (alias outer 1 $bucket-ty (type $b-outer)) (export "bucket" (type $b (eq $b-outer))) (alias outer 1 $err-ty (type $e-outer)) (export "error" (type $e (eq $e-outer))) (export "cas" (type $cas (sub resource))) (type $ce-def (variant (case "store-error" $e) (case "cas-failed" (own $cas)))) (export "cas-error" (type $ce (eq $ce-def))) (export "increment" (func (param "bucket" (borrow $b)) (param "key" string) (param "delta" s64) (result (result s64 (error $e))))) (export "swap" (func (param "cas" (own $cas)) (param "value" (list u8)) (result (result (error $ce))))) (export "[static]cas.new" (func (param "bucket" (borrow $b)) (param "key" string) (result (result (own $cas) (error $e))))) (export "[method]cas.current" (func (param "self" (borrow $cas)) (result (result (option (list u8)) (error $e))))) )) (alias export $kv-atomics "cas" (type $cas-ty)) (import "wasi:keyvalue/batch@{ver}" (instance $kv-batch (alias outer 1 $bucket-ty (type $b-outer)) (export "bucket" (type $b (eq $b-outer))) (alias outer 1 $err-ty (type $e-outer)) (export "error" (type $e (eq $e-outer))) (export "get-many" (func (param "bucket" (borrow $b)) (param "keys" (list string)) (result (result {get_many_ret} (error $e))))) (export "set-many" (func (param "bucket" (borrow $b)) (param "key-values" (list (tuple string (list u8)))) (result (result (error $e))))) (export "delete-many" (func (param "bucket" (borrow $b)) (param "keys" (list string)) (result (result (error $e))))) )) (alias export $kv-store "open" (func $f-open)) (alias export $kv-store "[method]bucket.get" (func $f-get)) (alias export $kv-store "[method]bucket.set" (func $f-set)) (alias export $kv-store "[method]bucket.delete" (func $f-del)) (alias export $kv-store "[method]bucket.exists" (func $f-exists)) (alias export $kv-store "[method]bucket.list-keys" (func $f-list)) (alias export $kv-atomics "increment" (func $f-incr)) (alias export $kv-atomics "swap" (func $f-swap)) (alias export $kv-atomics "[static]cas.new" (func $f-cas-new)) (alias export $kv-atomics "[method]cas.current" (func $f-cas-cur)) (alias export $kv-batch "get-many" (func $f-get-many)) (alias export $kv-batch "set-many" (func $f-set-many)) (alias export $kv-batch "delete-many" (func $f-del-many)) {mem} (core func $c-open (canon lower (func $f-open) (memory $memory) (realloc $realloc))) (core func $c-get (canon lower (func $f-get) (memory $memory) (realloc $realloc))) (core func $c-set (canon lower (func $f-set) (memory $memory) (realloc $realloc))) (core func $c-del (canon lower (func $f-del) (memory $memory) (realloc $realloc))) (core func $c-exists (canon lower (func $f-exists) (memory $memory) (realloc $realloc))) (core func $c-list (canon lower (func $f-list) (memory $memory) (realloc $realloc))) (core func $c-bdrop (canon resource.drop $bucket-ty)) (core func $c-incr (canon lower (func $f-incr) (memory $memory) (realloc $realloc))) (core func $c-swap (canon lower (func $f-swap) (memory $memory) (realloc $realloc))) (core func $c-cas-new (canon lower (func $f-cas-new) (memory $memory) (realloc $realloc))) (core func $c-cas-cur (canon lower (func $f-cas-cur) (memory $memory) (realloc $realloc))) (core func $c-cdrop (canon resource.drop $cas-ty)) (core func $c-get-many (canon lower (func $f-get-many) (memory $memory) (realloc $realloc))) (core func $c-set-many (canon lower (func $f-set-many) (memory $memory) (realloc $realloc))) (core func $c-del-many (canon lower (func $f-del-many) (memory $memory) (realloc $realloc))) (core module $impl (import "env" "memory" (memory 2)) (import "env" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32))) (import "env" "open" (func $open (param i32 i32 i32))) (import "env" "get" (func $get (param i32 i32 i32 i32))) (import "env" "set" (func $set (param i32 i32 i32 i32 i32 i32))) (import "env" "del" (func $del (param i32 i32 i32 i32))) (import "env" "exists" (func $exists (param i32 i32 i32 i32))) (import "env" "list" (func $list (param i32 i32 i32 i32 i32))) (import "env" "bdrop" (func $bdrop (param i32))) (import "env" "incr" (func $incr (param i32 i32 i32 i64 i32))) (import "env" "swap" (func $swap (param i32 i32 i32 i32))) (import "env" "cas-new" (func $cas-new (param i32 i32 i32 i32))) (import "env" "cas-cur" (func $cas-cur (param i32 i32))) (import "env" "cdrop" (func $cdrop (param i32))) (import "env" "get-many" (func $get-many (param i32 i32 i32 i32))) (import "env" "set-many" (func $set-many (param i32 i32 i32 i32))) (import "env" "del-many" (func $del-many (param i32 i32 i32 i32))) (global $saved_cas (mut i32) (i32.const -1)) (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "dispose")) (func $ret (param $p i32) (param $l i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (local.get $p)) (i32.store (i32.const 264) (local.get $l)) (i32.const 256) ) (func $open-app (result i32) (call $open (i32.const 1024) (i32.const 3) (i32.const 512)) (if (i32.eqz (i32.load8_u (i32.const 512))) (then (return (i32.load (i32.const 516)))) ) (i32.store8 (i32.const 2048) (i32.add (i32.load8_u (i32.const 516)) (i32.const 1))) (i32.const -1) ) (func $open-store (param $s i32) (result i32) (if (i32.eqz (local.get $s)) (then (call $open (i32.const 1024) (i32.const 3) (i32.const 512))) (else (call $open (i32.const 1136) (i32.const 5) (i32.const 512))) ) (if (i32.eqz (i32.load8_u (i32.const 512))) (then (return (i32.load (i32.const 516)))) ) (i32.const -1) ) (func $res-tag (param $err_off i32) (result i32) (if (i32.eqz (i32.load8_u (i32.const 512))) (then (return (i32.const 0))) ) (i32.add (i32.load8_u (local.get $err_off)) (i32.const 1)) ) (func $prep-keys (param $count i32) (param $kl i32) (local $i i32) (local $p i32) (block $d (loop $l (br_if $d (i32.ge_u (local.get $i) (local.get $count))) (local.set $p (i32.add (i32.const 4096) (i32.mul (local.get $i) (i32.const 256)))) (memory.fill (local.get $p) (i32.add (i32.const 97) (local.get $i)) (local.get $kl)) (i32.store (i32.add (i32.const 3200) (i32.mul (local.get $i) (i32.const 8))) (local.get $p)) (i32.store (i32.add (i32.const 3204) (i32.mul (local.get $i) (i32.const 8))) (local.get $kl)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $l) ) ) ) (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32) (local $b i32) (local $c1 i32) (local $c2 i32) (local $e1 i32) (local $e2 i32) (local $vp i32) (local $vl i32) (local $pages i32) (local $total i32) (local $has_cur i32) (local $cp i32) (local $cl i32) (local $i i32) (local $n i32) (local $hits i32) (local $m0 i32) (local.set $m0 (i32.load8_u (local.get $mp))) (if (i32.eq (local.get $m0) (i32.const 120)) (then (local.set $e1 (i32.load8_u (local.get $pp))) (local.set $e2 (i32.load8_u (i32.add (local.get $pp) (i32.const 1)))) (local.set $n (i32.load8_u (i32.add (local.get $pp) (i32.const 2)))) (local.set $cl (i32.load8_u (i32.add (local.get $pp) (i32.const 3)))) (local.set $vl (i32.load8_u (i32.add (local.get $pp) (i32.const 4)))) (if (i32.eq (local.get $e1) (i32.const 1)) (then (memory.fill (i32.const 4096) (local.get $n) (local.get $cl)) (call $open (i32.const 4096) (local.get $cl) (i32.const 512)) (if (i32.eqz (i32.load8_u (i32.const 512))) (then (call $bdrop (i32.load (i32.const 516)))) ) (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516))) (return (call $ret (i32.const 2048) (i32.const 1))) ) ) (if (i32.eq (local.get $e1) (i32.const 11)) (then (memory.fill (i32.const 4352) (i32.const 118) (local.get $vl)) (call $swap (global.get $saved_cas) (i32.const 4352) (local.get $vl) (i32.const 512)) (global.set $saved_cas (i32.const -1)) (if (i32.eqz (i32.load8_u (i32.const 512))) (then (i32.store8 (i32.const 2048) (i32.const 0)) (return (call $ret (i32.const 2048) (i32.const 1))) ) ) (if (i32.eq (i32.load8_u (i32.const 516)) (i32.const 1)) (then (call $cdrop (i32.load (i32.const 520))) (i32.store8 (i32.const 2048) (i32.const 1)) (return (call $ret (i32.const 2048) (i32.const 1))) ) ) (i32.store8 (i32.const 2048) (i32.const 2)) (i32.store8 (i32.const 2049) (i32.add (i32.load8_u (i32.const 520)) (i32.const 1))) (return (call $ret (i32.const 2048) (i32.const 2))) ) ) (local.set $b (call $open-store (local.get $e2))) (memory.fill (i32.const 4096) (local.get $n) (local.get $cl)) (memory.fill (i32.const 4352) (i32.const 118) (local.get $vl)) (if (i32.eq (local.get $e1) (i32.const 2)) (then (call $get (local.get $b) (i32.const 4096) (local.get $cl) (i32.const 512)) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516))) (return (call $ret (i32.const 2048) (i32.const 1))) ) ) (if (i32.eq (local.get $e1) (i32.const 3)) (then (call $set (local.get $b) (i32.const 4096) (local.get $cl) (i32.const 4352) (local.get $vl) (i32.const 512)) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516))) (return (call $ret (i32.const 2048) (i32.const 1))) ) ) (if (i32.eq (local.get $e1) (i32.const 4)) (then (call $del (local.get $b) (i32.const 4096) (local.get $cl) (i32.const 512)) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516))) (return (call $ret (i32.const 2048) (i32.const 1))) ) ) (if (i32.eq (local.get $e1) (i32.const 5)) (then (call $exists (local.get $b) (i32.const 4096) (local.get $cl) (i32.const 512)) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516))) (i32.store8 (i32.const 2049) (i32.load8_u (i32.const 516))) (return (call $ret (i32.const 2048) (i32.const 2))) ) ) (if (i32.eq (local.get $e1) (i32.const 6)) (then (call $list (local.get $b) (i32.ne (local.get $cl) (i32.const 0)) (i32.const 4096) (local.get $cl) (i32.const 512)) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516))) (i32.store8 (i32.const 2049) (i32.load (i32.const 520))) (i32.store8 (i32.const 2050) (i32.load8_u (i32.const 524))) (return (call $ret (i32.const 2048) (i32.const 3))) ) ) (if (i32.eq (local.get $e1) (i32.const 7)) (then (call $incr (local.get $b) (i32.const 4096) (local.get $cl) (i64.const 1) (i32.const 512)) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (call $res-tag (i32.const 520))) (return (call $ret (i32.const 2048) (i32.const 1))) ) ) (if (i32.eq (local.get $e1) (i32.const 8)) (then (call $cas-new (local.get $b) (i32.const 4096) (local.get $cl) (i32.const 512)) (if (i32.eqz (i32.load8_u (i32.const 512))) (then (call $cdrop (i32.load (i32.const 516)))) ) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516))) (return (call $ret (i32.const 2048) (i32.const 1))) ) ) (if (i32.eq (local.get $e1) (i32.const 9)) (then (call $cas-new (local.get $b) (i32.const 4096) (local.get $cl) (i32.const 512)) (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (i32.const 3)) (i32.store8 (i32.const 2049) (call $res-tag (i32.const 516))) (return (call $ret (i32.const 2048) (i32.const 2))) ) ) (local.set $c1 (i32.load (i32.const 516))) (call $swap (local.get $c1) (i32.const 4352) (local.get $vl) (i32.const 512)) (call $bdrop (local.get $b)) (if (i32.eqz (i32.load8_u (i32.const 512))) (then (i32.store8 (i32.const 2048) (i32.const 0)) (return (call $ret (i32.const 2048) (i32.const 1))) ) ) (if (i32.eq (i32.load8_u (i32.const 516)) (i32.const 1)) (then (call $cdrop (i32.load (i32.const 520))) (i32.store8 (i32.const 2048) (i32.const 1)) (return (call $ret (i32.const 2048) (i32.const 1))) ) ) (i32.store8 (i32.const 2048) (i32.const 2)) (i32.store8 (i32.const 2049) (i32.add (i32.load8_u (i32.const 520)) (i32.const 1))) (return (call $ret (i32.const 2048) (i32.const 2))) ) ) (if (i32.eq (local.get $e1) (i32.const 10)) (then (call $cas-new (local.get $b) (i32.const 4096) (local.get $cl) (i32.const 512)) (if (i32.eqz (i32.load8_u (i32.const 512))) (then (global.set $saved_cas (i32.load (i32.const 516)))) ) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516))) (return (call $ret (i32.const 2048) (i32.const 1))) ) ) (if (i32.eq (local.get $e1) (i32.const 12)) (then (call $cas-new (local.get $b) (i32.const 4096) (local.get $cl) (i32.const 512)) (local.set $c1 (i32.load (i32.const 516))) (call $del (local.get $b) (i32.const 4096) (local.get $cl) (i32.const 512)) (call $swap (local.get $c1) (i32.const 4352) (local.get $vl) (i32.const 512)) (local.set $pages (i32.load8_u (i32.const 516))) (local.set $c2 (i32.load (i32.const 520))) (call $cas-cur (local.get $c2) (i32.const 512)) (local.set $total (i32.load8_u (i32.const 512))) (local.set $has_cur (i32.load8_u (i32.const 516))) (call $swap (local.get $c2) (i32.const 4352) (local.get $vl) (i32.const 512)) (local.set $hits (i32.load8_u (i32.const 512))) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (local.get $pages)) (i32.store8 (i32.const 2049) (local.get $total)) (i32.store8 (i32.const 2050) (local.get $has_cur)) (i32.store8 (i32.const 2051) (local.get $hits)) (return (call $ret (i32.const 2048) (i32.const 4))) ) ) (if (i32.eq (local.get $e1) (i32.const 13)) (then (local.set $i (i32.const 0)) (local.set $hits (i32.const 0)) (block $lcd (loop $lcl (br_if $lcd (i32.ge_u (local.get $i) (local.get $n))) (call $cas-new (local.get $b) (i32.const 1056) (i32.const 2) (i32.const 512)) (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (local.set $hits (call $res-tag (i32.const 516))) (br $lcd) ) ) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $lcl) ) ) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (local.get $i)) (i32.store8 (i32.const 2049) (local.get $hits)) (return (call $ret (i32.const 2048) (i32.const 2))) ) ) (if (i32.eq (local.get $e1) (i32.const 14)) (then (call $prep-keys (local.get $n) (local.get $cl)) (call $get-many (local.get $b) (i32.const 3200) (local.get $n) (i32.const 512)) (call $bdrop (local.get $b)) (local.set $pages (call $res-tag (i32.const 516))) (local.set $hits (i32.const 0)) (if (i32.eqz (local.get $pages)) (then (local.set $vp (i32.load (i32.const 516))) (local.set $total (i32.load (i32.const 520))) (local.set $i (i32.const 0)) (block $gmd (loop $gml (br_if $gmd (i32.ge_u (local.get $i) (local.get $total))) (if (i32.ne (i32.load8_u (i32.add (local.get $vp) (i32.add (i32.mul (local.get $i) (i32.const 20)) (i32.const {hit_check_offset})))) (i32.const 0)) (then (local.set $hits (i32.add (local.get $hits) (i32.const 1)))) ) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $gml) ) ) ) ) (i32.store8 (i32.const 2048) (local.get $pages)) (i32.store8 (i32.const 2049) (local.get $hits)) (return (call $ret (i32.const 2048) (i32.const 2))) ) ) (if (i32.eq (local.get $e1) (i32.const 15)) (then (local.set $i (i32.const 0)) (block $smd (loop $sml (br_if $smd (i32.ge_u (local.get $i) (local.get $n))) (local.set $cp (i32.add (i32.const 4096) (i32.mul (local.get $i) (i32.const 256)))) (local.set $vp (i32.add (i32.const 6144) (i32.mul (local.get $i) (i32.const 256)))) (memory.fill (local.get $cp) (i32.add (i32.const 97) (local.get $i)) (local.get $cl)) (memory.fill (local.get $vp) (i32.add (i32.const 48) (local.get $i)) (local.get $vl)) (i32.store (i32.add (i32.const 3072) (i32.mul (local.get $i) (i32.const 16))) (local.get $cp)) (i32.store (i32.add (i32.const 3076) (i32.mul (local.get $i) (i32.const 16))) (local.get $cl)) (i32.store (i32.add (i32.const 3080) (i32.mul (local.get $i) (i32.const 16))) (local.get $vp)) (i32.store (i32.add (i32.const 3084) (i32.mul (local.get $i) (i32.const 16))) (local.get $vl)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $sml) ) ) (call $set-many (local.get $b) (i32.const 3072) (local.get $n) (i32.const 512)) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516))) (return (call $ret (i32.const 2048) (i32.const 1))) ) ) (if (i32.eq (local.get $e1) (i32.const 16)) (then (call $prep-keys (local.get $n) (local.get $cl)) (call $del-many (local.get $b) (i32.const 3200) (local.get $n) (i32.const 512)) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (call $res-tag (i32.const 516))) (return (call $ret (i32.const 2048) (i32.const 1))) ) ) (if (i32.eq (local.get $e1) (i32.const 17)) (then (call $set (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 1040) (i32.const 2) (i32.const 512)) (local.set $pages (call $res-tag (i32.const 516))) (call $get (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 512)) (local.set $total (call $res-tag (i32.const 516))) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (local.get $pages)) (i32.store8 (i32.const 2049) (local.get $total)) (return (call $ret (i32.const 2048) (i32.const 2))) ) ) (call $cas-new (local.get $b) (i32.const 1056) (i32.const 2) (i32.const 512)) (local.set $pages (call $res-tag (i32.const 516))) (local.set $c1 (i32.load (i32.const 516))) (call $swap (local.get $c1) (i32.const 1064) (i32.const 2) (i32.const 512)) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (local.get $pages)) (i32.store8 (i32.const 2049) (i32.load8_u (i32.const 512))) (i32.store8 (i32.const 2050) (i32.load8_u (i32.const 516))) (i32.store8 (i32.const 2051) (i32.add (i32.load8_u (i32.const 520)) (i32.const 1))) (return (call $ret (i32.const 2048) (i32.const 4))) ) ) (if (i32.eq (local.get $m0) (i32.const 111)) (then (call $open (local.get $pp) (local.get $pl) (i32.const 512)) (if (i32.eqz (i32.load8_u (i32.const 512))) (then (call $bdrop (i32.load (i32.const 516))) (i32.store8 (i32.const 2048) (i32.const 0)) ) (else (i32.store8 (i32.const 2048) (i32.add (i32.load8_u (i32.const 516)) (i32.const 1))) ) ) (return (call $ret (i32.const 2048) (i32.const 1))) ) ) (if (i32.and (i32.eq (local.get $m0) (i32.const 99)) (i32.eq (local.get $ml) (i32.const 4))) (then (local.set $b (call $open-app)) (call $set (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 1040) (i32.const 2) (i32.const 512)) (call $exists (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 512)) (local.set $e1 (i32.load8_u (i32.const 516))) (call $get (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 512)) (local.set $vp (i32.load (i32.const 520))) (local.set $vl (i32.load (i32.const 524))) (call $del (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 512)) (call $exists (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 512)) (local.set $e2 (i32.load8_u (i32.const 516))) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (local.get $e1)) (i32.store8 (i32.const 2049) (local.get $e2)) (memory.copy (i32.const 2050) (local.get $vp) (local.get $vl)) (return (call $ret (i32.const 2048) (i32.add (i32.const 2) (local.get $vl)))) ) ) (if (i32.and (i32.eq (local.get $m0) (i32.const 108)) (i32.eq (local.get $ml) (i32.const 4))) (then (local.set $b (call $open-app)) (local.set $has_cur (i32.const 0)) (local.set $cp (i32.const 0)) (local.set $cl (i32.const 0)) (local.set $pages (i32.const 0)) (local.set $total (i32.const 0)) (block $ldone (loop $llp (call $list (local.get $b) (local.get $has_cur) (local.get $cp) (local.get $cl) (i32.const 512)) (br_if $ldone (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0))) (local.set $pages (i32.add (local.get $pages) (i32.const 1))) (local.set $total (i32.add (local.get $total) (i32.load (i32.const 520)))) (local.set $has_cur (i32.load8_u (i32.const 524))) (br_if $ldone (i32.eqz (local.get $has_cur))) (local.set $cp (i32.load (i32.const 528))) (local.set $cl (i32.load (i32.const 532))) (br $llp) ) ) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (local.get $pages)) (i32.store8 (i32.const 2049) (local.get $total)) (return (call $ret (i32.const 2048) (i32.const 2))) ) ) (if (i32.eq (local.get $m0) (i32.const 105)) (then (local.set $b (call $open-app)) (call $incr (local.get $b) (i32.const 1048) (i32.const 3) (i64.const 5) (i32.const 512)) (call $incr (local.get $b) (i32.const 1048) (i32.const 3) (i64.const -2) (i32.const 512)) (call $bdrop (local.get $b)) (i64.store (i32.const 2048) (i64.load (i32.const 520))) (return (call $ret (i32.const 2048) (i32.const 8))) ) ) (if (i32.and (i32.eq (local.get $m0) (i32.const 99)) (i32.eq (local.get $ml) (i32.const 6))) (then (local.set $b (call $open-app)) (call $cas-new (local.get $b) (i32.const 1056) (i32.const 2) (i32.const 512)) (local.set $c1 (i32.load (i32.const 516))) (call $swap (local.get $c1) (i32.const 1064) (i32.const 2) (i32.const 512)) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (i32.load8_u (i32.const 512))) (return (call $ret (i32.const 2048) (i32.const 1))) ) ) (if (i32.and (i32.eq (local.get $m0) (i32.const 99)) (i32.eq (local.get $ml) (i32.const 12))) (then (local.set $b (call $open-app)) (call $cas-new (local.get $b) (i32.const 1056) (i32.const 2) (i32.const 512)) (local.set $c1 (i32.load (i32.const 516))) (call $set (local.get $b) (i32.const 1056) (i32.const 2) (i32.const 1072) (i32.const 9) (i32.const 512)) (call $swap (local.get $c1) (i32.const 1064) (i32.const 2) (i32.const 512)) (local.set $e1 (i32.load8_u (i32.const 516))) (local.set $c2 (i32.load (i32.const 520))) (call $cas-cur (local.get $c2) (i32.const 512)) (local.set $vp (i32.load (i32.const 520))) (local.set $vl (i32.load (i32.const 524))) (call $swap (local.get $c2) (i32.const 1064) (i32.const 2) (i32.const 512)) (local.set $e2 (i32.load8_u (i32.const 512))) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (local.get $e1)) (i32.store8 (i32.const 2049) (local.get $vl)) (memory.copy (i32.const 2050) (local.get $vp) (local.get $vl)) (i32.store8 (i32.add (i32.const 2050) (local.get $vl)) (local.get $e2)) (return (call $ret (i32.const 2048) (i32.add (i32.const 3) (local.get $vl)))) ) ) (if (i32.eq (local.get $m0) (i32.const 98)) (then (local.set $b (call $open-app)) (i32.store (i32.const 3072) (i32.const 1088)) (i32.store (i32.const 3076) (i32.const 1)) (i32.store (i32.const 3080) (i32.const 1096)) (i32.store (i32.const 3084) (i32.const 1)) (i32.store (i32.const 3088) (i32.const 1104)) (i32.store (i32.const 3092) (i32.const 1)) (i32.store (i32.const 3096) (i32.const 1112)) (i32.store (i32.const 3100) (i32.const 1)) (call $set-many (local.get $b) (i32.const 3072) (i32.const 2) (i32.const 512)) (i32.store (i32.const 3200) (i32.const 1088)) (i32.store (i32.const 3204) (i32.const 1)) (i32.store (i32.const 3208) (i32.const 1120)) (i32.store (i32.const 3212) (i32.const 7)) (i32.store (i32.const 3216) (i32.const 1104)) (i32.store (i32.const 3220) (i32.const 1)) (call $get-many (local.get $b) (i32.const 3200) (i32.const 3) (i32.const 512)) (local.set $vp (i32.load (i32.const 516))) (local.set $n (i32.load (i32.const 520))) (local.set $hits (i32.const 0)) (local.set $i (i32.const 0)) (block $bdone (loop $blp (br_if $bdone (i32.ge_u (local.get $i) (local.get $n))) (if (i32.ne (i32.load8_u (i32.add (local.get $vp) (i32.add (i32.mul (local.get $i) (i32.const 20)) (i32.const {hit_check_offset})))) (i32.const 0)) (then (local.set $hits (i32.add (local.get $hits) (i32.const 1)))) ) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $blp) ) ) (i32.store (i32.const 3264) (i32.const 1088)) (i32.store (i32.const 3268) (i32.const 1)) (i32.store (i32.const 3272) (i32.const 1104)) (i32.store (i32.const 3276) (i32.const 1)) (call $del-many (local.get $b) (i32.const 3264) (i32.const 2) (i32.const 512)) (call $exists (local.get $b) (i32.const 1088) (i32.const 1) (i32.const 512)) (local.set $e1 (i32.load8_u (i32.const 516))) (call $bdrop (local.get $b)) (i32.store8 (i32.const 2048) (local.get $hits)) (i32.store8 (i32.const 2049) (local.get $e1)) (return (call $ret (i32.const 2048) (i32.const 2))) ) ) (if (i32.eq (local.get $m0) (i32.const 115)) (then (local.set $b (call $open-app)) (if (i32.eqz (local.get $pl)) (then (call $set (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 4096) (i32.const 64) (i32.const 512)) ) (else (if (i32.eq (local.get $pl) (i32.const 1)) (then (call $get (local.get $b) (i32.const 1032) (i32.const 2) (i32.const 512))) (else (call $set (local.get $b) (i32.const 1032) (i32.const 2) (local.get $pp) (local.get $pl) (i32.const 512))) ) ) ) (if (i32.eqz (i32.load8_u (i32.const 512))) (then (i32.store8 (i32.const 2048) (i32.const 0))) (else (i32.store8 (i32.const 2048) (i32.add (i32.load8_u (i32.const 516)) (i32.const 1)))) ) (call $bdrop (local.get $b)) (return (call $ret (i32.const 2048) (i32.const 1))) ) ) (local.set $n (i32.load8_u (local.get $pp))) (local.set $i (i32.const 0)) (local.set $e1 (i32.const 0)) (block $kdone (loop $klp (br_if $kdone (i32.ge_u (local.get $i) (local.get $n))) (call $open (i32.const 1024) (i32.const 3) (i32.const 512)) (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (local.set $e1 (i32.add (i32.load8_u (i32.const 516)) (i32.const 1))) (br $kdone) ) ) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $klp) ) ) (i32.store8 (i32.const 2048) (local.get $i)) (i32.store8 (i32.const 2049) (local.get $e1)) (call $ret (i32.const 2048) (i32.const 2)) ) ) (core instance $impl_inst (instantiate $impl (with "env" (instance (export "memory" (memory $memory)) (export "realloc" (func $realloc)) (export "open" (func $c-open)) (export "get" (func $c-get)) (export "set" (func $c-set)) (export "del" (func $c-del)) (export "exists" (func $c-exists)) (export "list" (func $c-list)) (export "bdrop" (func $c-bdrop)) (export "incr" (func $c-incr)) (export "swap" (func $c-swap)) (export "cas-new" (func $c-cas-new)) (export "cas-cur" (func $c-cas-cur)) (export "cdrop" (func $c-cdrop)) (export "get-many" (func $c-get-many)) (export "set-many" (func $c-set-many)) (export "del-many" (func $c-del-many)) )))) {GUEST_LIFTS_AND_EXPORT_WAT} )"#
  );
  wat::parse_str(&wat).expect("parse wasi:keyvalue component WAT")
}
#[tokio::test]
async fn wasi_keyvalue_store_atomics_and_batch_draft_and_draft2() {
  for (ver, is_draft2) in [("0.2.0-draft", false), ("0.2.0-draft2", true)] {
    let kv = KvStore::new();
    let loader = default_loader().with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);
    let (_ctx, _fiber, handle) = load_guest_handle(&loader, "kv-plugin", build_wasi_kv_component(ver, is_draft2)).await.unwrap();
    let crud = handle.call_service("s", "crud", Vec::new()).await.unwrap();
    assert_eq!(crud, b"\x01\x00v1", "CRUD mismatch on {ver}");
    let incr = handle.call_service("s", "incr", Vec::new()).await.unwrap();
    assert_eq!(i64::from_le_bytes(incr.try_into().unwrap()), 3, "increment mismatch on {ver}");
    let cas_ok = handle.call_service("s", "cas_ok", Vec::new()).await.unwrap();
    assert_eq!(cas_ok, vec![0], "cas_ok mismatch on {ver}");
    assert_eq!(kv.get("app", "ck").as_deref(), Some(&b"v2"[..]));
    let cas_conflict = handle.call_service("s", "cas_conflict", Vec::new()).await.unwrap();
    assert_eq!(cas_conflict[0], 1, "expected CasFailed discriminant on {ver}");
    let cur_len = cas_conflict[1] as usize;
    assert_eq!(&cas_conflict[2..2 + cur_len], b"host-race");
    assert_eq!(cas_conflict[2 + cur_len], 0, "expected retry swap Ok on {ver}");
    assert_eq!(kv.get("app", "ck").as_deref(), Some(&b"v2"[..]));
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
  let limits = WasmResourceLimits { max_payload_bytes: 28, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_kv_store(kv).with_allowed_kv_stores(["app"]);
  let (_ctx, _fiber, handle) = load_guest_handle(&loader, "kv-list", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();
  let res = handle.call_service("s", "list", Vec::new()).await.unwrap();
  assert!(res[0] >= 2, "expected multiple pages, got {} pages", res[0]);
  assert_eq!(res[1], 8, "expected all 8 keys across pages");
}
#[tokio::test]
async fn wasi_keyvalue_capability_denial_missing_store_payload_and_resource_limits() {
  let kv = KvStore::new();
  let loader = default_loader().with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);
  let (_ctx, _fiber, handle) = load_guest_handle(&loader, "kv-neg", build_wasi_kv_component("0.2.0-draft", false)).await.unwrap();
  assert_eq!(handle.call_service("s", "open", b"forbidden".to_vec()).await.unwrap(), vec![2]);
  assert_eq!(kv.total_keys(), 0);
  let loader_no_kv = default_loader().with_allowed_kv_stores(["app"]);
  let (_ctx_no, _fiber_no, handle_no) = load_guest_handle(&loader_no_kv, "kv-none", build_wasi_kv_component("0.2.0-draft", false)).await.unwrap();
  assert_eq!(handle_no.call_service("s", "open", b"app".to_vec()).await.unwrap(), vec![1]);
  let (limits_small, kv_small) = (WasmResourceLimits { max_payload_bytes: 16, ..WasmResourceLimits::default() }, KvStore::new());
  let loader_small = permissive_loader(limits_small).with_kv_store(kv_small.clone()).with_allowed_kv_stores(["app"]);
  let (_ctx_sm, _fiber_sm, handle_sm) = load_guest_handle(&loader_small, "kv-small", build_wasi_kv_component("0.2.0-draft", false)).await.unwrap();
  assert_eq!(handle_sm.call_service("s", "set_big", Vec::new()).await.unwrap(), vec![3]);
  assert_eq!(kv_small.total_keys(), 0);
  assert_eq!(handle_sm.call_service("s", "set_big", vec![b'a'; 16]).await.unwrap(), vec![0]);
  kv_small.set("app".to_owned(), "k1".to_owned(), vec![b'z'; 64], None).unwrap();
  assert_eq!(handle_sm.call_service("s", "set_big", vec![1]).await.unwrap(), vec![3]);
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
  let (long_msg, emojis, accents) = ("L".repeat(200), escape_wat_bytes("🚀🎉🔥".as_bytes()), escape_wat_bytes("éé".as_bytes()));
  let mem = mem_mod_wat(
    2,
    16384,
    &format!(r#"(data (i32.const 1024) "ctx") (data (i32.const 1032) "hello") (data (i32.const 1040) "{long_msg}") (data (i32.const 1248) "{emojis}") (data (i32.const 1264) "{accents}")"#),
  );
  let wat = format!(
    r#"(component (import "wasi:logging/logging@0.1.0-draft" (instance $wlog (type $lvl-def (enum "trace" "debug" "info" "warn" "error" "critical")) (export "level" (type $lvl (eq $lvl-def))) (export "log" (func (param "level" $lvl) (param "context" string) (param "message" string))) )) (alias export $wlog "log" (func $f-log)) {mem} (core func $c-log (canon lower (func $f-log) (memory $memory) (realloc $realloc))) (core module $impl (import "env" "memory" (memory 2)) (import "env" "log" (func $log (param i32 i32 i32 i32 i32))) (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "dispose")) (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32) (local $i i32) (local $n i32) (local $m0 i32) (local.set $m0 (i32.load8_u (local.get $mp))) (if (i32.eq (local.get $m0) (i32.const 97)) (then (call $log (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1032) (i32.const 5)) (call $log (i32.const 1) (i32.const 1024) (i32.const 3) (i32.const 1032) (i32.const 5)) (call $log (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 1032) (i32.const 5)) (call $log (i32.const 3) (i32.const 1024) (i32.const 3) (i32.const 1032) (i32.const 5)) (call $log (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 1032) (i32.const 5)) (call $log (i32.const 5) (i32.const 1024) (i32.const 3) (i32.const 1032) (i32.const 5)) ) ) (if (i32.eq (local.get $m0) (i32.const 108)) (then (call $log (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 1040) (i32.const 200)) ) ) (if (i32.eq (local.get $m0) (i32.const 117)) (then (if (i32.eqz (local.get $pl)) (then (call $log (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 1248) (i32.const 12))) (else (call $log (i32.const 2) (i32.const 1248) (i32.const 12) (i32.const 1264) (i32.const 4))) ) ) ) (if (i32.eq (local.get $m0) (i32.const 115)) (then (local.set $n (i32.load8_u (local.get $pp))) (local.set $i (i32.const 0)) (block $done (loop $lp (br_if $done (i32.ge_u (local.get $i) (local.get $n))) (call $log (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 1032) (i32.const 5)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $lp) ) ) ) ) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256) ) ) (core instance $impl_inst (instantiate $impl (with "env" (instance (export "memory" (memory $memory)) (export "log" (func $c-log)) )))) {GUEST_LIFTS_AND_EXPORT_WAT} )"#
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
  let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let (cap_clone, limits_calls) = (Arc::clone(&captured), WasmResourceLimits { max_host_calls: Some(2), ..WasmResourceLimits::default() });
  let loader_calls = permissive_loader(limits_calls).with_log_sink(Arc::new(move |_, _, m| cap_clone.lock().unwrap().push(m.to_owned())));
  let (_ctx1, _fiber1, handle1) = load_guest_handle(&loader_calls, "log-cap", build_wasi_logging_component()).await.unwrap();
  handle1.call_service("s", "spin", vec![5]).await.unwrap();
  assert_eq!(captured.lock().unwrap().len(), 2, "only 2 log calls should be accepted under max_host_calls=2");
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
      extra_imports: r#"(import "wasi:config/store@0.2.0-rc.1" (instance $cfg (type $err-def (variant (case "upstream" string) (case "io" string))) (export "error" (type $err (eq $err-def))) (export "get" (func (param "key" string) (result (result (option string) (error $err))))) )) (import "wasi:keyvalue/store@0.2.0-draft" (instance $kv (type $err-def (variant (case "no-such-store") (case "access-denied") (case "other" string))) (export "error" (type $err (eq $err-def))) (export "bucket" (type $bucket (sub resource))) (export "open" (func (param "identifier" string) (result (result (own $bucket) (error $err))))) (export "[method]bucket.set" (func (param "self" (borrow $bucket)) (param "key" string) (param "value" (list u8)) (result (result (error $err))))) )) (import "wasi:logging/logging@0.1.0-draft" (instance $wlog (type $lvl-def (enum "trace" "debug" "info" "warn" "error" "critical")) (export "level" (type $lvl (eq $lvl-def))) (export "log" (func (param "level" $lvl) (param "context" string) (param "message" string))) ))"#,
      extra_aliases: r#"(alias export $cfg "get" (func $f-cfg-get)) (alias export $kv "open" (func $f-kv-open)) (alias export $kv "[method]bucket.set" (func $f-kv-set)) (alias export $kv "bucket" (type $bucket-ty)) (alias export $wlog "log" (func $f-log))"#,
      extra_lowers: r#"(core func $c-cfg-get (canon lower (func $f-cfg-get) (memory $memory) (realloc $realloc))) (core func $c-kv-open (canon lower (func $f-kv-open) (memory $memory) (realloc $realloc))) (core func $c-kv-set (canon lower (func $f-kv-set) (memory $memory) (realloc $realloc))) (core func $c-bdrop (canon resource.drop $bucket-ty)) (core func $c-log (canon lower (func $f-log) (memory $memory) (realloc $realloc)))"#,
      extra_core_imports: r#"(import "env" "cfg-get" (func $cfg-get (param i32 i32 i32))) (import "env" "kv-open" (func $kv-open (param i32 i32 i32))) (import "env" "kv-set" (func $kv-set (param i32 i32 i32 i32 i32 i32))) (import "env" "bdrop" (func $bdrop (param i32))) (import "env" "log" (func $log (param i32 i32 i32 i32 i32)))"#,
      extra_env_exports: r#"(export "cfg-get" (func $c-cfg-get)) (export "kv-open" (func $c-kv-open)) (export "kv-set" (func $c-kv-set)) (export "bdrop" (func $c-bdrop)) (export "log" (func $c-log))"#,
      body: r#"(local $vp i32) (local $vl i32) (local $b i32) (local $hdrs i32) (local $r i32) (local $ob i32) (local $os i32) (call $cfg-get (i32.const 1024) (i32.const 8) (i32.const 512)) (local.set $vp (i32.load (i32.const 520))) (local.set $vl (i32.load (i32.const 524))) (call $kv-open (i32.const 1040) (i32.const 3) (i32.const 512)) (local.set $b (i32.load (i32.const 516))) (call $kv-set (local.get $b) (i32.const 1056) (i32.const 4) (local.get $vp) (local.get $vl) (i32.const 512)) (call $bdrop (local.get $b)) (call $log (i32.const 2) (i32.const 1072) (i32.const 4) (local.get $vp) (local.get $vl)) (local.set $hdrs (call $fields-new)) (local.set $r (call $resp-new (local.get $hdrs))) (drop (call $resp-set-status (local.get $r) (i32.const 200))) (call $resp-body (local.get $r) (i32.const 512)) (local.set $ob (i32.load (i32.const 516))) (call $body-write (local.get $ob) (i32.const 512)) (local.set $os (i32.load (i32.const 516))) (call $stream-write (local.get $os) (local.get $vp) (local.get $vl) (i32.const 512)) (call $stream-drop (local.get $os)) (call $body-finish (local.get $ob) (i32.const 0) (i32.const 0) (i32.const 512)) (call $outparam-set (local.get $out) (i32.const 0) (local.get $r) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  );
  let (kv, vars) = (KvStore::new(), VariablesStore::new());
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
    let (kv, limits) = (KvStore::new().with_max_batch_items(2), WasmResourceLimits { max_payload_bytes: 12, ..WasmResourceLimits::default() });
    let loader = permissive_loader(limits).with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);
    let (_c, _f, h) = load_guest_handle(&loader, "kv-batch-cap", build_wasi_kv_component(ver, is_draft2)).await.unwrap();
    assert_eq!(kv_x(&h, 6, 0, b'k', 12, 0).await[0], 0, "{ver} at-limit cursor");
    assert_eq!(kv_x(&h, 6, 0, b'k', 13, 0).await[0], 3, "{ver} oversized cursor");
    kv.set("app".to_owned(), "a".repeat(9), b"x".to_vec(), None).unwrap();
    assert_eq!(kv_x(&h, 6, 0, 0, 0, 0).await, vec![0, 1, 0], "{ver} single key at-limit");
    kv.delete("app", &"a".repeat(9));
    kv.set("app".to_owned(), "a".repeat(10), b"x".to_vec(), None).unwrap();
    assert_eq!(kv_x(&h, 6, 0, 0, 0, 0).await[0], 3, "{ver} single key overflow");
    kv.delete("app", &"a".repeat(10));
    kv.set("app".to_owned(), "a".repeat(8), b"x".to_vec(), None).unwrap();
    kv.set("app".to_owned(), "b".to_owned(), b"x".to_vec(), None).unwrap();
    assert_eq!(kv_x(&h, 6, 0, 0, 0, 0).await[0], 3, "{ver} key+cursor overflow");
    kv.delete("app", &"a".repeat(8));
    kv.delete("app", "b");
    assert_eq!(kv_x(&h, 14, 0, 1, 13, 0).await[0], 3, "{ver} get-many single key");
    assert_eq!(kv_x(&h, 14, 0, 2, 7, 0).await[0], 3, "{ver} get-many cumulative keys");
    assert_eq!(kv_x(&h, 14, 0, 2, 6, 0).await, vec![0, 0], "{ver} get-many cumulative at-limit");
    assert_eq!(kv_x(&h, 16, 0, 1, 13, 0).await, vec![3], "{ver} delete-many single key");
    assert_eq!(kv_x(&h, 16, 0, 2, 7, 0).await, vec![3], "{ver} delete-many cumulative keys");
    assert_eq!(kv_x(&h, 16, 0, 2, 6, 0).await, vec![0], "{ver} delete-many cumulative at-limit");
    kv.set("app".to_owned(), "a".to_owned(), b"1234".to_vec(), None).unwrap();
    kv.set("app".to_owned(), "b".to_owned(), b"567".to_vec(), None).unwrap();
    assert_eq!(kv_x(&h, 14, 0, 2, 1, 0).await, vec![0, 2], "{ver} get-many output at-limit");
    kv.set("app".to_owned(), "a".to_owned(), b"12345".to_vec(), None).unwrap();
    kv.set("app".to_owned(), "b".to_owned(), b"67890".to_vec(), None).unwrap();
    assert_eq!(kv_x(&h, 14, 0, 2, 1, 0).await[0], 3, "{ver} get-many output overflow");
    kv.delete("app", "a");
    kv.delete("app", "b");
    assert_eq!(kv_x(&h, 15, 0, 1, 13, 1).await, vec![3], "{ver} set-many single key");
    assert_eq!(kv_x(&h, 15, 0, 1, 1, 13).await, vec![3], "{ver} set-many single val");
    assert_eq!(kv_x(&h, 15, 0, 2, 3, 4).await, vec![3], "{ver} set-many cumulative overflow");
    assert_eq!(kv.total_keys(), 0);
    assert_eq!(kv_x(&h, 15, 0, 2, 3, 3).await, vec![0], "{ver} set-many cumulative at-limit");
    assert_eq!(kv.total_keys(), 2);
    assert_eq!(kv_x(&h, 14, 0, 3, 1, 0).await[0], 3, "{ver} get-many item cap");
    assert_eq!(kv_x(&h, 15, 0, 3, 1, 1).await, vec![3], "{ver} set-many item cap");
    assert_eq!(kv_x(&h, 16, 0, 3, 1, 0).await, vec![3], "{ver} delete-many item cap");
    assert_eq!(kv.total_keys(), 2);
  }
}
#[tokio::test]
async fn wasi_keyvalue_atomics_cas_boundaries_and_handle_cleanup() {
  let (kv, limits) = (KvStore::new(), WasmResourceLimits { max_payload_bytes: 16, ..WasmResourceLimits::default() });
  let loader = permissive_loader(limits).with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);
  let (_c, _f, h) = load_guest_handle(&loader, "kv-cas-cap", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();
  assert_eq!(kv_x(&h, 8, 0, b'k', 17, 0).await, vec![3]);
  assert_eq!(kv_x(&h, 8, 0, b'k', 16, 0).await, vec![0]);
  assert_eq!(kv_x(&h, 8, 0, b'b', 1, 0).await, vec![0]); // sanity: "b" missing -> Ok
  kv.set("app".to_owned(), "bb".to_owned(), vec![b'z'; 64], None).unwrap();
  assert_eq!(kv_x(&h, 8, 0, b'b', 2, 0).await, vec![3]);
  kv.set("app".to_owned(), "cc".to_owned(), b"v1".to_vec(), None).unwrap();
  assert_eq!(kv_x(&h, 9, 0, b'c', 2, 17).await, vec![2, 3]);
  assert_eq!(kv.get("app", "cc").as_deref(), Some(&b"v1"[..]));
  assert_eq!(kv_x(&h, 12, 0, b'c', 2, 4).await, vec![1, 0, 0, 0]);
  assert_eq!(kv.get("app", "cc").as_deref(), Some(&b"vvvv"[..]));
  let kv_hook = kv.clone();
  let overwrite_wasm = compile_wasi_kv_component(
    "kv-cas-overwrite",
    WasiKvWatSpec {
      data: r#"(data (i32.const 4096) "app") (data (i32.const 4128) "cc") (data (i32.const 4160) "vvvv")"#,
      with_atomics: true,
      with_drop_bucket: true,
      with_logging: true,
      impl_body: &format!(
        r#"(func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "dispose")) (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (local $b i32) (local $c i32) (call $open (i32.const 4096) (i32.const 3) (i32.const 512)) (local.set $b (i32.load (i32.const 516))) (call $cas-new (local.get $b) (i32.const 4128) (i32.const 2) (i32.const 512)) (local.set $c (i32.load (i32.const 516))) (call $wasi-log (i32.const 2) (i32.const 4096) (i32.const 3) (i32.const 4128) (i32.const 2)) (call $cas-swap (local.get $c) (i32.const 4160) (i32.const 4) (i32.const 512)) (call $drop-bucket (local.get $b)) (i32.store8 (i32.const 2048) (i32.add (i32.load8_u (i32.const 512)) (i32.const 1))) (i32.store8 (i32.const 2049) (i32.add (i32.load8_u (i32.const 520)) (i32.const 1))) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 2048)) (i32.store (i32.const 264) (i32.const 2)) (i32.const 256) )"#
      ),
      ..Default::default()
    },
  );
  let loader_overwrite = permissive_loader(WasmResourceLimits { max_payload_bytes: 16, ..WasmResourceLimits::default() }).with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]).with_log_sink(
    Arc::new(move |_, _, _| {
      kv_hook.set("app".to_owned(), "cc".to_owned(), vec![b'x'; 64], None).unwrap();
    }),
  );
  let (_co, _fo, ho) = load_guest_handle(&loader_overwrite, "kv-cas-overwrite", overwrite_wasm).await.unwrap();
  assert_eq!(ho.call_service("s", "run", Vec::new()).await.unwrap(), vec![2, 3]);
  let limits_res = WasmResourceLimits { max_wasi_resources: 3, ..WasmResourceLimits::default() };
  let loader_res = permissive_loader(limits_res).with_kv_store(KvStore::new()).with_allowed_kv_stores(["app"]);
  let (_c2, _f2, h2) = load_guest_handle(&loader_res, "kv-cas-res", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();
  assert_eq!(kv_x(&h2, 13, 0, 5, 0, 0).await, vec![2, 3]);
  let limits_meter = WasmResourceLimits { max_wasi_resources: 2, max_host_calls: Some(2), ..WasmResourceLimits::default() };
  let loader_meter = permissive_loader(limits_meter).with_kv_store(KvStore::new()).with_allowed_kv_stores(["app"]);
  let (_c3, _f3, h3) = load_guest_handle(&loader_meter, "kv-cas-meter", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();
  assert_eq!(kv_x(&h3, 18, 0, 0, 0, 0).await, vec![0, 1, 0, 3]);
  assert_eq!(kv_x(&h3, 8, 0, b'c', 2, 0).await, vec![0]);
}
#[tokio::test]
async fn wasi_config_and_keyvalue_input_limits_increment_errors_and_metering() {
  let (key_ok, vars) = ("k".repeat(96), VariablesStore::new());
  vars.set(key_ok.clone(), "ok");
  let limits_cfg = WasmResourceLimits { max_payload_bytes: 96, ..WasmResourceLimits::default() };
  let loader_cfg = permissive_loader(limits_cfg).with_variables_store(vars).with_allowed_variables([key_ok.clone()]);
  let (_c, _f, h_cfg) = load_guest_handle(&loader_cfg, "cfg-key-lim", build_wasi_config_component("0.2.0-rc.1")).await.unwrap();
  assert_eq!(h_cfg.call_service("s", "get_n", vec![96]).await.unwrap(), b"\x01ok");
  let over_key = h_cfg.call_service("s", "get_n", vec![97]).await.unwrap();
  assert_eq!(over_key[0], 2);
  assert!(String::from_utf8_lossy(&over_key[1..]).contains("config key (97 bytes) exceeds maximum allowed"));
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
  let (kv, id_ok) = (KvStore::new(), "s".repeat(16));
  let loader_kv = permissive_loader(WasmResourceLimits { max_payload_bytes: 16, ..WasmResourceLimits::default() }).with_kv_store(kv.clone()).with_allowed_kv_stores(["app", id_ok.as_str()]);
  let (_c5, _f5, h_kv) = load_guest_handle(&loader_kv, "kv-in-lim", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();
  assert_eq!(kv_x(&h_kv, 1, 0, b's', 16, 0).await, vec![0]); // open at-limit
  assert_eq!(kv_x(&h_kv, 1, 0, b's', 17, 0).await, vec![3]); // open oversized
  for op in [2u8, 3, 4, 5, 7] {
    assert_eq!(kv_x(&h_kv, op, 0, b'k', 16, 1).await[0], 0, "op {op} at-limit key should succeed");
    assert_eq!(kv_x(&h_kv, op, 0, b'k', 17, 1).await[0], 3, "op {op} oversized key should fail");
  }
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
  let loader_kv_cap = permissive_loader(WasmResourceLimits { max_host_calls: Some(2), ..WasmResourceLimits::default() }).with_kv_store(KvStore::new()).with_allowed_kv_stores(["app"]);
  let (_c7, _f7, h_kv_cap) = load_guest_handle(&loader_kv_cap, "kv-calls", build_wasi_kv_component("0.2.0-draft2", true)).await.unwrap();
  assert_eq!(kv_x(&h_kv_cap, 17, 0, 0, 0, 0).await, vec![0, 3]);
}
#[tokio::test]
async fn wasi_logging_missing_sink_zero_bounds_tighter_bound_and_utf8_truncation() {
  let wasm = build_wasi_logging_component();
  let (_c0, _f0, h_none) = load_guest_handle(&default_loader(), "log-none", wasm.clone()).await.unwrap();
  h_none.call_service("s", "all", Vec::new()).await.unwrap();
  h_none.call_service("s", "long", Vec::new()).await.unwrap();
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
  for (stdio, payload) in [(10usize, 32usize), (32usize, 10usize)] {
    let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let (cap, limits) = (Arc::clone(&logs), WasmResourceLimits { max_stdio_line_bytes: stdio, max_payload_bytes: payload, ..WasmResourceLimits::default() });
    let loader = permissive_loader(limits).with_log_sink(Arc::new(move |_, _, m| cap.lock().unwrap().push(m.to_owned())));
    let (_c, _f, h) = load_guest_handle(&loader, "log-min", wasm.clone()).await.unwrap();
    h.call_service("s", "long", Vec::new()).await.unwrap();
    let captured = logs.lock().unwrap();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].len(), 10, "expected min({stdio}, {payload}) == 10");
  }
  for (max_bytes, with_ctx, expected) in [
    (5usize, false, "🚀"),        // "🚀🎉🔥" (12B) sliced at 5 -> 4B
    (8usize, false, "🚀🎉"),      // at-limit 8B
    (4usize, true, "["),          // "[🚀] éé" sliced at 4 -> 1B (mid-emoji)
    (6usize, true, "[🚀]"),       // "[🚀] éé" sliced at 6 -> 6B
    (8usize, true, "[🚀"),        // "[🚀🎉] éé" sliced at 8 -> 5B (mid-emoji)
    (16usize, true, "[🚀🎉🔥] "), // "[🚀🎉🔥] éé" sliced at 16 -> 15B (mid-accent)
  ] {
    let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let (cap, limits) = (Arc::clone(&logs), WasmResourceLimits { max_stdio_line_bytes: max_bytes, max_payload_bytes: 64, ..WasmResourceLimits::default() });
    let loader = permissive_loader(limits).with_log_sink(Arc::new(move |_, _, m| cap.lock().unwrap().push(m.to_owned())));
    let (_c, _f, h) = load_guest_handle(&loader, "log-utf8", wasm.clone()).await.unwrap();
    let payload = if with_ctx { vec![1] } else { Vec::new() };
    h.call_service("s", "utf8", payload).await.unwrap();
    assert_eq!(*logs.lock().unwrap(), vec![expected.to_owned()], "max_bytes={max_bytes} with_ctx={with_ctx}");
  }
}
#[tokio::test]
async fn wasi_cloud_pooled_checkin_reclaims_leaked_bucket_and_cas_handles_without_table_exhaustion() {
  let wasm = compile_wasi_kv_component(
    "leaking WASI KV component",
    WasiKvWatSpec {
      data: r#"(data (i32.const 4096) "app") (data (i32.const 4128) "k") (data (i32.const 4160) "bumped") (data (i32.const 4192) "stale")"#,
      with_atomics: true,
      impl_body: &format!(
        r#"(func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "dispose")) (func $ret (param $p i32) (param $l i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (local.get $p)) (i32.store (i32.const 264) (local.get $l)) (i32.const 256)) (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32) (local $b i32) (local $c i32) (local $vp i32) (local $vl i32) (call $open (i32.const 4096) (i32.const 3) (i32.const 512)) (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (i32.store8 (i32.const 2048) (i32.const 1)) (return (call $ret (i32.const 2048) (i32.const 1))))) (local.set $b (i32.load (i32.const 516))) (call $cas-new (local.get $b) (i32.const 4128) (i32.const 1) (i32.const 512)) (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (i32.store8 (i32.const 2048) (i32.const 2)) (return (call $ret (i32.const 2048) (i32.const 1))))) (local.set $c (i32.load (i32.const 516))) (if (i32.eq (i32.load8_u (local.get $mp)) (i32.const 99)) (then (call $set (local.get $b) (i32.const 4128) (i32.const 1) (i32.const 4160) (i32.const 6) (i32.const 512)) (call $cas-swap (local.get $c) (i32.const 4192) (i32.const 5) (i32.const 512)) (if (i32.or (i32.ne (i32.load8_u (i32.const 512)) (i32.const 1)) (i32.ne (i32.load8_u (i32.const 516)) (i32.const 1))) (then (i32.store8 (i32.const 2048) (i32.const 3)) (return (call $ret (i32.const 2048) (i32.const 1))))) (local.set $c (i32.load (i32.const 520))))) (call $cas-current (local.get $c) (i32.const 512)) (if (i32.or (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (i32.ne (i32.load8_u (i32.const 516)) (i32.const 1))) (then (i32.store8 (i32.const 2048) (i32.const 4)) (return (call $ret (i32.const 2048) (i32.const 1))))) (local.set $vp (i32.load (i32.const 520))) (local.set $vl (i32.load (i32.const 524))) (i32.store8 (i32.const 2048) (i32.const 0)) (memory.copy (i32.const 2049) (local.get $vp) (local.get $vl)) (call $ret (i32.const 2048) (i32.add (local.get $vl) (i32.const 1))))"#
      ),
      ..Default::default()
    },
  );
  let kv = KvStore::new();
  kv.set("app".to_owned(), "k".to_owned(), b"snapshot-v1".to_vec(), None).unwrap();
  let max_wasi_resources = 8usize;
  let limits = WasmResourceLimits { max_wasi_resources, max_concurrent_instances: Some(1), max_invocations_per_instance: Some(100), ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_kv_store(kv).with_allowed_kv_stores(["app"]);
  let (_ctx, _fiber, handle) = load_guest_handle(&loader, "kv-leak-pool", wasm).await.unwrap();
  for i in 0..(max_wasi_resources * 3) {
    let res = handle.call_service("s", "leak", Vec::new()).await.unwrap();
    assert_eq!(res[0], 0, "invocation {i} failed with tag {} (table exhaustion)", res[0]);
    assert_eq!(&res[1..], b"snapshot-v1", "invocation {i} returned wrong CAS snapshot");
  }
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
    WasiKvWatSpec {
      data: r#"(data (i32.const 1024) "app")"#,
      impl_body: &format!(
        r#"(func $leak-two (result i32) (call $open (i32.const 1024) (i32.const 3) (i32.const 512)) (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (return (i32.const 1)))) (call $open (i32.const 1024) (i32.const 3) (i32.const 512)) (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (return (i32.const 2)))) (i32.const 0)) (func (export "apply") (param i32 i32) (result i32) (drop (call $leak-two)) {OK_UNIT_WAT}) (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.store8 (i32.const 2048) (call $leak-two)) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 2048)) (i32.store (i32.const 264) (i32.const 1)) (i32.const 256)) (func (export "dispose") (drop (call $leak-two)))"#
      ),
      ..Default::default()
    },
  );
  let tight_limits = WasmResourceLimits { max_wasi_resources: 3, max_concurrent_instances: Some(1), ..WasmResourceLimits::default() };
  let tight_loader = permissive_loader(tight_limits).with_kv_store(KvStore::new()).with_allowed_kv_stores(["app"]);
  let err = load_guest_handle(&tight_loader, "kv-apply-hwm-reject", wasm.clone()).await.err().expect("apply() exceeding high-water mark must fail");
  let msg = err.to_string();
  assert!(msg.contains("retained 2 live WASI Cloud handles") && msg.contains("high-water mark"), "unexpected error: {msg}");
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
  let wasm = compile_wasi_kv_component(
    "cached bucket lifecycle",
    WasiKvWatSpec {
      data: r#"(data (i32.const 1024) "app") (data (i32.const 1040) "ev") (data (i32.const 1048) "call") (data (i32.const 1056) "disp") (data (i32.const 1064) "ok")"#,
      with_get: true,
      with_drop_bucket: true,
      impl_body: &format!(
        r#"(global $cached (mut i32) (i32.const 0)) (func (export "apply") (param i32 i32) (result i32) (call $open (i32.const 1024) (i32.const 3) (i32.const 512)) (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable))) (global.set $cached (i32.load (i32.const 516))) {OK_UNIT_WAT}) (func (export "on-event") (param i32 i32 i32 i32) (result i32) (call $set (global.get $cached) (i32.const 1040) (i32.const 2) (i32.const 1064) (i32.const 2) (i32.const 512)) (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable))) {OK_UNIT_WAT}) (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (call $set (global.get $cached) (i32.const 1048) (i32.const 4) (i32.const 1064) (i32.const 2) (i32.const 512)) (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable))) (call $get (global.get $cached) (i32.const 1040) (i32.const 2) (i32.const 512)) (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable))) (if (i32.ne (i32.load8_u (i32.const 516)) (i32.const 1)) (then (unreachable))) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.load (i32.const 520))) (i32.store (i32.const 264) (i32.load (i32.const 524))) (i32.const 256)) (func (export "dispose") (call $set (global.get $cached) (i32.const 1056) (i32.const 4) (i32.const 1064) (i32.const 2) (i32.const 512)) (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable))) (call $drop-bucket (global.get $cached)))"#
      ),
      ..Default::default()
    },
  );
  let (kv, limits) = (KvStore::new(), WasmResourceLimits { max_wasi_resources: 8, max_concurrent_instances: Some(1), max_invocations_per_instance: Some(100), ..WasmResourceLimits::default() });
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
  let lazy_wasm = compile_wasi_kv_component(
    "lazy bucket",
    WasiKvWatSpec {
      data: r#"(data (i32.const 1024) "app") (data (i32.const 1040) "lazy") (data (i32.const 1048) "v")"#,
      impl_body: &format!(
        r#"(global $has_bucket (mut i32) (i32.const 0)) (global $bucket (mut i32) (i32.const 0)) (global $opens (mut i32) (i32.const 0)) (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "dispose")) (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (if (i32.eqz (global.get $has_bucket)) (then (call $open (i32.const 1024) (i32.const 3) (i32.const 512)) (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable))) (global.set $bucket (i32.load (i32.const 516))) (global.set $has_bucket (i32.const 1)) (global.set $opens (i32.add (global.get $opens) (i32.const 1))))) (call $set (global.get $bucket) (i32.const 1040) (i32.const 4) (i32.const 1048) (i32.const 1) (i32.const 512)) (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable))) (i32.store8 (i32.const 2048) (global.get $opens)) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 2048)) (i32.store (i32.const 264) (i32.const 1)) (i32.const 256))"#
      ),
      ..Default::default()
    },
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
  let kv_imports = r#"(import "wasi:keyvalue/store@0.2.0-draft2" (instance $kv-store (type $kv-err-def (variant (case "no-such-store") (case "access-denied") (case "other" string))) (export "error" (type $kv-err (eq $kv-err-def))) (export "bucket" (type $kv-bucket (sub resource))) (export "open" (func (param "identifier" string) (result (result (own $kv-bucket) (error $kv-err))))) )) (alias export $kv-store "open" (func $f-kv-open))"#;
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
      body: r#"(local $resp i32) (local $body i32) (local $stream i32) (call $kv-open (i32.const 1024) (i32.const 3) (i32.const 512)) (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable))) (local.set $resp (call $resp-new (call $fields-new))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $body (i32.load (i32.const 2052))) (call $body-write (local.get $body) (i32.const 2048)) (local.set $stream (i32.load (i32.const 2052))) (call $stream-write (local.get $stream) (i32.const 1040) (i32.const 2) (i32.const 2048)) (call $stream-drop (local.get $stream)) (call $body-finish (local.get $body) (i32.const 0) (i32.const 0) (i32.const 2048)) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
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
  store.advance_clock(Duration::from_secs(10));
  let (bytes, restored) = (store.export_snapshot().unwrap(), KvStore::new());
  assert!(restored.is_empty());
  let imported = restored.import_snapshot(&bytes).unwrap();
  assert_eq!(imported, 2);
  assert!(!restored.is_empty());
  assert_eq!(restored.get("app", "persist"), Some(b"hello".to_vec()));
  assert_eq!(restored.get("app", "short"), None);
  assert_eq!(restored.get("cache", "ttl"), Some(b"alive".to_vec()));
  restored.advance_clock(Duration::from_secs(11));
  assert_eq!(restored.get("cache", "ttl"), None);
  assert_eq!(restored.get("app", "persist"), Some(b"hello".to_vec()));
  assert!(restored.delete("app", "persist"));
  assert!(restored.is_empty());
  let tight_total = KvStore::new().with_max_total_keys(1);
  assert!(tight_total.import_snapshot(&bytes).unwrap_err().contains("limit"));
  let tight_bytes = KvStore::new().with_max_total_bytes(4);
  assert!(tight_bytes.import_snapshot(&bytes).unwrap_err().contains("limit"));
  let multi_in_one = KvStore::new();
  multi_in_one.set("app".to_owned(), "k1".to_owned(), b"1".to_vec(), None).unwrap();
  multi_in_one.set("app".to_owned(), "k2".to_owned(), b"2".to_vec(), None).unwrap();
  let (multi_bytes, tight_per_store) = (multi_in_one.export_snapshot().unwrap(), KvStore::new().with_max_keys_per_store(1));
  assert!(tight_per_store.import_snapshot(&multi_bytes).unwrap_err().contains("limit"));
  assert!(KvStore::new().import_snapshot(&[]).unwrap_err().contains("decode"));
  assert!(KvStore::new().import_snapshot(&[0xff, 0x00, 0x01]).unwrap_err().contains("version"));
  let mut bad_ver = bytes.clone();
  bad_ver[0] = 99;
  assert!(KvStore::new().import_snapshot(&bad_ver).unwrap_err().contains("version"));
  let mut trailing = bytes;
  trailing.push(0x42);
  assert!(KvStore::new().import_snapshot(&trailing).unwrap_err().contains("trailing"));
  let crafted_huge_stores = [1u8, 0xff, 0xff, 0xff, 0xff, 0x0f];
  assert!(KvStore::new().import_snapshot(&crafted_huge_stores).unwrap_err().contains("limit"));
  let crafted_huge_entries = [1u8, 1u8, 1u8, b'a', 0xff, 0xff, 0xff, 0xff, 0x0f];
  assert!(KvStore::new().import_snapshot(&crafted_huge_entries).unwrap_err().contains("limit"));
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
  let split_blocks = RawSnap {
    version: 1,
    stores: vec![
      RawSnapStore { store: "app", entries: vec![RawSnapEntry { key: "k1", value: b"1234", ttl_ms: None }] },
      RawSnapStore { store: "app", entries: vec![RawSnapEntry { key: "k2", value: b"5678", ttl_ms: None }] },
    ],
  };
  let (split_bytes, limited_keys) = (postcard::to_allocvec(&split_blocks).unwrap(), KvStore::new().with_max_keys_per_store(1));
  assert!(limited_keys.import_snapshot(&split_bytes).unwrap_err().contains("limit"));
  assert_eq!(limited_keys.total_keys(), 0, "failed repeated-block import must leave store untouched");
  let limited_bytes = KvStore::new().with_max_bytes_per_store(8); // k1(2)+4 + k2(2)+4 = 12 > 8
  assert!(limited_bytes.import_snapshot(&split_bytes).unwrap_err().contains("limit"));
  let dup_key = RawSnap {
    version: 1,
    stores: vec![
      RawSnapStore { store: "app", entries: vec![RawSnapEntry { key: "k1", value: b"old", ttl_ms: None }] },
      RawSnapStore { store: "app", entries: vec![RawSnapEntry { key: "k1", value: b"new", ttl_ms: None }] },
    ],
  };
  let (dup_bytes, exact_one) = (postcard::to_allocvec(&dup_key).unwrap(), KvStore::new().with_max_keys_per_store(1).with_max_bytes_per_store(5));
  assert_eq!(exact_one.import_snapshot(&dup_bytes).expect("deduplicated key fits limit"), 1);
  assert_eq!(exact_one.get("app", "k1"), Some(b"new".to_vec()));

  // Zero-TTL entries must cancel earlier live entries for the same key (same-block & cross-block) and release quota.
  let same_block_zero_ttl = RawSnap {
    version: 1,
    stores: vec![RawSnapStore { store: "app", entries: vec![RawSnapEntry { key: "k1", value: b"live", ttl_ms: None }, RawSnapEntry { key: "k1", value: b"gone", ttl_ms: Some(0) }] }],
  };
  let dst_same_zero = KvStore::new();
  assert_eq!(dst_same_zero.import_snapshot(&postcard::to_allocvec(&same_block_zero_ttl).unwrap()).unwrap(), 0);
  assert_eq!(dst_same_zero.get("app", "k1"), None);
  assert_eq!(dst_same_zero.total_keys(), 0);

  let cross_block_zero_ttl = RawSnap {
    version: 1,
    stores: vec![
      RawSnapStore { store: "app", entries: vec![RawSnapEntry { key: "k1", value: b"live", ttl_ms: None }] },
      RawSnapStore { store: "app", entries: vec![RawSnapEntry { key: "k1", value: b"gone", ttl_ms: Some(0) }, RawSnapEntry { key: "k2", value: b"ok", ttl_ms: None }] },
    ],
  };
  let dst_cross_zero = KvStore::new().with_max_keys_per_store(1).with_max_bytes_per_store(4); // k2(2) + ok(2) = 4
  assert_eq!(dst_cross_zero.import_snapshot(&postcard::to_allocvec(&cross_block_zero_ttl).unwrap()).unwrap(), 1);
  assert_eq!(dst_cross_zero.get("app", "k1"), None);
  assert_eq!(dst_cross_zero.get("app", "k2"), Some(b"ok".to_vec()));

  let zero_then_live = RawSnap {
    version: 1,
    stores: vec![
      RawSnapStore { store: "app", entries: vec![RawSnapEntry { key: "k1", value: b"gone", ttl_ms: Some(0) }] },
      RawSnapStore { store: "app", entries: vec![RawSnapEntry { key: "k1", value: b"alive", ttl_ms: None }] },
    ],
  };
  let dst_zero_live = KvStore::new();
  assert_eq!(dst_zero_live.import_snapshot(&postcard::to_allocvec(&zero_then_live).unwrap()).unwrap(), 1);
  assert_eq!(dst_zero_live.get("app", "k1"), Some(b"alive".to_vec()));
  let long_src = KvStore::new();
  for i in 0..8 {
    let store_name = format!("tenant-{i:02}-{}", "x".repeat(64));
    long_src.set(store_name, "k".to_owned(), b"val".to_vec(), None).unwrap();
  }
  let (long_bytes, long_dst) = (long_src.export_snapshot().expect("export long store names"), KvStore::new());
  assert_eq!(long_dst.import_snapshot(&long_bytes).expect("import long store names"), 8);
  assert_eq!(long_dst.total_keys(), 8);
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
#[tokio::test]
async fn wasi_cloud_aliased_batch_set_many_and_get_many_reject_without_oom() {
  // 2-page (128 KiB) guest constructs aliased batch lists pointing to a single 4 KiB value buffer:
  // - method "over-count": set-many with 1500 aliased entries (> DEFAULT_MAX_BATCH_ITEMS=1000)
  // - method "over-bytes": set-many with 32 aliased 4 KiB entries (~128 KiB > max_payload_bytes=16 KiB)
  // - method "get-over-count": get-many with 1500 aliased keys
  let wat = format!(
    r#"(component
      (import "wasi:keyvalue/store@0.2.0-draft2" (instance $kv-store
        (type $kv-err-def (variant (case "no-such-store") (case "access-denied") (case "other" string)))
        (export "error" (type $kv-err (eq $kv-err-def)))
        (export "bucket" (type $bucket (sub resource)))
        (export "open" (func (param "identifier" string) (result (result (own $bucket) (error $kv-err)))))
      ))
      (alias export $kv-store "error" (type $kv-err-top))
      (alias export $kv-store "bucket" (type $bucket-top))
      (import "wasi:keyvalue/batch@0.2.0-draft2" (instance $kv-batch
        (alias outer 1 $kv-err-top (type $b-err-outer))
        (export "error" (type $b-err (eq $b-err-outer)))
        (alias outer 1 $bucket-top (type $b-bucket-outer))
        (export "bucket" (type $b-bucket (eq $b-bucket-outer)))
        (export "get-many" (func (param "bucket" (borrow $b-bucket)) (param "keys" (list string)) (result (result (list (tuple string (option (list u8)))) (error $b-err)))))
        (export "set-many" (func (param "bucket" (borrow $b-bucket)) (param "key-values" (list (tuple string (list u8)))) (result (result (error $b-err)))))
      ))
      {mem}
      (alias export $kv-store "open" (func $open))
      (alias export $kv-store "bucket" (type $bucket-t))
      (alias export $kv-batch "get-many" (func $get-many))
      (alias export $kv-batch "set-many" (func $set-many))
      (core func $c-open (canon lower (func $open) (memory $memory) (realloc $realloc)))
      (core func $c-bdrop (canon resource.drop $bucket-t))
      (core func $c-get-many (canon lower (func $get-many) (memory $memory) (realloc $realloc)))
      (core func $c-set-many (canon lower (func $set-many) (memory $memory) (realloc $realloc)))
      (core module $impl
        (import "env" "memory" (memory 2))
        (import "env" "open" (func $open (param i32 i32 i32)))
        (import "env" "bdrop" (func $bdrop (param i32)))
        (import "env" "get-many" (func $get-many (param i32 i32 i32 i32)))
        (import "env" "set-many" (func $set-many (param i32 i32 i32 i32)))
        (func $ret (param $p i32) (param $l i32) (result i32)
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (local.get $p))
          (i32.store (i32.const 264) (local.get $l))
          (i32.const 256))
        (func (export "apply") (param i32 i32) (result i32) {ok_unit})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {ok_unit})
        (func (export "dispose"))
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $b i32) (local $i i32) (local $off i32) (local $m0 i32)
          (local.set $m0 (i32.load8_u (local.get $mp)))
          (call $open (i32.const 1024) (i32.const 3) (i32.const 512))
          (local.set $b (i32.load (i32.const 516)))
          (memory.fill (i32.const 4096) (i32.const 120) (i32.const 4096))
          (if (i32.eq (local.get $m0) (i32.const 99)) (then
            ;; "count": set-many with 1500 aliased (key, 4KiB value) entries
            (loop $f1
              (local.set $off (i32.add (i32.const 16384) (i32.mul (local.get $i) (i32.const 16))))
              (i32.store (local.get $off) (i32.const 1032))
              (i32.store (i32.add (local.get $off) (i32.const 4)) (i32.const 3))
              (i32.store (i32.add (local.get $off) (i32.const 8)) (i32.const 4096))
              (i32.store (i32.add (local.get $off) (i32.const 12)) (i32.const 4096))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br_if $f1 (i32.lt_u (local.get $i) (i32.const 1500)))
            )
            (call $set-many (local.get $b) (i32.const 16384) (i32.const 1500) (i32.const 512))
          ) (else (if (i32.eq (local.get $m0) (i32.const 98)) (then
            ;; "bytes": set-many with 80 aliased (key, 4KiB value) entries (~320 KiB > 256 KiB)
            (loop $f2
              (local.set $off (i32.add (i32.const 16384) (i32.mul (local.get $i) (i32.const 16))))
              (i32.store (local.get $off) (i32.const 1032))
              (i32.store (i32.add (local.get $off) (i32.const 4)) (i32.const 3))
              (i32.store (i32.add (local.get $off) (i32.const 8)) (i32.const 4096))
              (i32.store (i32.add (local.get $off) (i32.const 12)) (i32.const 4096))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br_if $f2 (i32.lt_u (local.get $i) (i32.const 80)))
            )
            (call $set-many (local.get $b) (i32.const 16384) (i32.const 80) (i32.const 512))
          ) (else
            ;; "get": get-many with 1500 aliased keys
            (loop $f3
              (local.set $off (i32.add (i32.const 16384) (i32.mul (local.get $i) (i32.const 8))))
              (i32.store (local.get $off) (i32.const 1032))
              (i32.store (i32.add (local.get $off) (i32.const 4)) (i32.const 3))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br_if $f3 (i32.lt_u (local.get $i) (i32.const 1500)))
            )
            (call $get-many (local.get $b) (i32.const 16384) (i32.const 1500) (i32.const 512))
          ))))
          (call $bdrop (local.get $b))
          ;; Return 1 byte: 1 if Err(Other(..)), 0 if Ok
          (i32.store8 (i32.const 2048) (i32.load8_u (i32.const 512)))
          (call $ret (i32.const 2048) (i32.const 1))
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "open" (func $c-open))
        (export "bdrop" (func $c-bdrop))
        (export "get-many" (func $c-get-many))
        (export "set-many" (func $c-set-many))
      ))))
      {lifts}
    )"#,
    mem = mem_mod_wat(2, 65536, r#"(data (i32.const 1024) "app") (data (i32.const 1032) "key")"#),
    ok_unit = OK_UNIT_WAT,
    lifts = GUEST_LIFTS_AND_EXPORT_WAT,
  );
  let wasm = wat::parse_str(&wat).expect("parse aliased kv batch WAT");
  let ctx = Context::new();
  let kv = KvStore::new();
  let limits = WasmResourceLimits { max_payload_bytes: 256 * 1024, ..Default::default() };
  let loader = permissive_loader(limits).with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);
  let (fiber, handle) = mount_loaded(&ctx, &loader, "aliased-kv-batch", wasm).await.expect("mount");
  for method in ["count", "bytes", "get"] {
    let out = handle.call_service("kv", method, Vec::new()).await.expect("call_service must return clean Err without trap/OOM");
    assert_eq!(out, vec![1], "method {method} must return Err(Other) from bounded lazy lifting");
  }
  assert_eq!(kv.total_keys(), 0, "rejected aliased batches must not mutate KV store");
  fiber.dispose().await.expect("dispose");
}
#[tokio::test]
async fn wasi_kv_cas_set_cas_delete_exhausts_shared_host_heap_budget_on_minimal() {
  // Guest opens bucket "app", then loops up to 16 times:
  //   set("k", 512 KiB) -> cas.new("k") (kept alive) -> delete("k")
  // Under Minimal profile (4 MiB host heap budget), cas.new must fail closed with KvErr::Other
  // once accumulated WasiKvCas current_value reservations reach 4 MiB, and succeed again after drop.
  let wat = format!(
    r#"(component
      (import "wasi:keyvalue/store@0.2.0-draft2" (instance $kv
        (type $err-def (variant (case "no-such-store") (case "access-denied") (case "other" string)))
        (export "error" (type $err (eq $err-def)))
        (export "bucket" (type $bucket (sub resource)))
        (export "open" (func (param "identifier" string) (result (result (own $bucket) (error $err)))))
        (export "[method]bucket.set" (func (param "self" (borrow $bucket)) (param "key" string) (param "value" (list u8)) (result (result (error $err)))))
        (export "[method]bucket.delete" (func (param "self" (borrow $bucket)) (param "key" string) (result (result (error $err)))))
      ))
      (alias export $kv "error" (type $err-ty))
      (alias export $kv "bucket" (type $bucket-ty))
      (import "wasi:keyvalue/atomics@0.2.0-draft2" (instance $atom
        (export "error" (type $aerr (eq $err-ty)))
        (export "bucket" (type $abucket (eq $bucket-ty)))
        (export "cas" (type $cas (sub resource)))
        (export "[static]cas.new" (func (param "bucket" (borrow $abucket)) (param "key" string) (result (result (own $cas) (error $aerr)))))
      ))
      (alias export $kv "open" (func $f-open))
      (alias export $kv "[method]bucket.set" (func $f-set))
      (alias export $kv "[method]bucket.delete" (func $f-del))
      (alias export $atom "[static]cas.new" (func $f-cas-new))
      (alias export $atom "cas" (type $cas-ty))
      {mem}
      (core func $c-open (canon lower (func $f-open) (memory $memory) (realloc $realloc)))
      (core func $c-set (canon lower (func $f-set) (memory $memory) (realloc $realloc)))
      (core func $c-del (canon lower (func $f-del) (memory $memory) (realloc $realloc)))
      (core func $c-bdrop (canon resource.drop $bucket-ty))
      (core func $c-cas-new (canon lower (func $f-cas-new) (memory $memory) (realloc $realloc)))
      (core func $c-cdrop (canon resource.drop $cas-ty))
      (core module $impl
        (import "env" "memory" (memory 12))
        (import "env" "open" (func $open (param i32 i32 i32)))
        (import "env" "set" (func $set (param i32 i32 i32 i32 i32 i32)))
        (import "env" "del" (func $del (param i32 i32 i32 i32)))
        (import "env" "bdrop" (func $bdrop (param i32)))
        (import "env" "cas-new" (func $cas-new (param i32 i32 i32 i32)))
        (import "env" "cdrop" (func $cdrop (param i32)))
        (func $ret (param $p i32) (param $l i32) (result i32)
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (local.get $p))
          (i32.store (i32.const 264) (local.get $l))
          (i32.const 256)
        )
        (func (export "apply") (param i32 i32) (result i32) {ok_unit})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {ok_unit})
        (func (export "dispose"))
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $b i32) (local $i i32) (local $kept i32) (local $err_tag i32) (local $after_drop i32)
          ;; Fill 512 KiB value at offset 65536
          (memory.fill (i32.const 65536) (i32.const 65) (i32.const 524288))
          (call $open (i32.const 1024) (i32.const 3) (i32.const 512))
          (local.set $b (i32.load (i32.const 516)))
          (local.set $i (i32.const 0))
          (local.set $kept (i32.const 0))
          (local.set $err_tag (i32.const 0))
          (block $done
            (loop $lp
              (br_if $done (i32.ge_u (local.get $i) (i32.const 16)))
              (call $set (local.get $b) (i32.const 1032) (i32.const 1) (i32.const 65536) (i32.const 524288) (i32.const 512))
              (call $cas-new (local.get $b) (i32.const 1032) (i32.const 1) (i32.const 512))
              (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0))
                (then
                  (local.set $err_tag (i32.add (i32.load8_u (i32.const 516)) (i32.const 1)))
                  (call $del (local.get $b) (i32.const 1032) (i32.const 1) (i32.const 512))
                  (br $done)
                )
              )
              ;; Save cas handle at 4096 + kept*4
              (i32.store (i32.add (i32.const 4096) (i32.mul (local.get $kept) (i32.const 4))) (i32.load (i32.const 516)))
              (local.set $kept (i32.add (local.get $kept) (i32.const 1)))
              (call $del (local.get $b) (i32.const 1032) (i32.const 1) (i32.const 512))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $lp)
            )
          )
          ;; Drop all kept cas handles to verify RAII budget reclamation
          (local.set $i (i32.const 0))
          (block $ddone
            (loop $dlp
              (br_if $ddone (i32.ge_u (local.get $i) (local.get $kept)))
              (call $cdrop (i32.load (i32.add (i32.const 4096) (i32.mul (local.get $i) (i32.const 4)))))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $dlp)
            )
          )
          ;; Now set and cas.new once more: must succeed after reclamation
          (call $set (local.get $b) (i32.const 1032) (i32.const 1) (i32.const 65536) (i32.const 524288) (i32.const 512))
          (call $cas-new (local.get $b) (i32.const 1032) (i32.const 1) (i32.const 512))
          (local.set $after_drop (i32.load8_u (i32.const 512)))
          (if (i32.eqz (local.get $after_drop)) (then (call $cdrop (i32.load (i32.const 516)))))
          (call $del (local.get $b) (i32.const 1032) (i32.const 1) (i32.const 512))
          (call $bdrop (local.get $b))
          (i32.store8 (i32.const 2048) (local.get $kept))
          (i32.store8 (i32.const 2049) (local.get $err_tag))
          (i32.store8 (i32.const 2050) (local.get $after_drop))
          (call $ret (i32.const 2048) (i32.const 3))
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "open" (func $c-open))
        (export "set" (func $c-set))
        (export "del" (func $c-del))
        (export "bdrop" (func $c-bdrop))
        (export "cas-new" (func $c-cas-new))
        (export "cdrop" (func $c-cdrop))
      ))))
      {lifts}
    )"#,
    mem = mem_mod_wat(12, 655360, r#"(data (i32.const 1024) "app") (data (i32.const 1032) "k")"#),
    ok_unit = OK_UNIT_WAT,
    lifts = GUEST_LIFTS_AND_EXPORT_WAT,
  );
  let wasm = wat::parse_str(&wat).expect("parse wasi:kv cas heap budget WAT");
  let ctx = Context::new();
  let kv = KvStore::new();
  let limits = WasmResourceLimits::from_profile(cordis_package_wasm::WasmResourceProfile::Minimal);
  let loader = permissive_loader(limits).with_kv_store(kv).with_allowed_kv_stores(["app"]);
  let (fiber, handle) = mount_loaded(&ctx, &loader, "kv-cas-budget", wasm).await.expect("mount");
  let out = handle.call_service("kv", "cas", Vec::new()).await.expect("call_service");
  assert_eq!(out.len(), 3);
  assert!(out[0] > 0 && out[0] <= 8, "Minimal 4 MiB host heap budget must cap 512 KiB WasiKvCas handles at <= 8, got {}", out[0]);
  assert_eq!(out[1], 3, "expected KvErr::Other (tag 2 + 1 = 3) on host heap budget exhaustion, got {}", out[1]);
  assert_eq!(out[2], 0, "fresh cas.new must succeed after dropping previous WasiKvCas handles");
  fiber.dispose().await.expect("dispose");
}

#[tokio::test]
async fn wasi_keyvalue_backed_write_offloads_async_and_respects_max_call_duration() {
  use crate::common::GatedKvBackend;
  use std::time::Duration;

  let wat = format!(
    r#"(component
      (import "wasi:keyvalue/store@0.2.0-draft" (instance $kv-store
        (type $err (variant (case "no-such-store") (case "access-denied") (case "other" string)))
        (export "error" (type $e (eq $err)))
        (export "bucket" (type $bucket (sub resource)))
        (export "open" (func (param "identifier" string) (result (result (own $bucket) (error $e)))))
        (export "[method]bucket.set" (func (param "self" (borrow $bucket)) (param "key" string) (param "value" (list u8)) (result (result (error $e)))))
      ))
      (alias export $kv-store "bucket" (type $bucket))
      {mem}
      (core func $c-open (canon lower (func $kv-store "open") (memory $memory) (realloc $realloc)))
      (core func $c-set (canon lower (func $kv-store "[method]bucket.set") (memory $memory) (realloc $realloc)))
      (core func $c-bdrop (canon resource.drop $bucket))
      (core module $impl
        (import "env" "memory" (memory 2))
        (import "env" "open" (func $open (param i32 i32 i32)))
        (import "env" "set" (func $set (param i32 i32 i32 i32 i32 i32)))
        (import "env" "bdrop" (func $bdrop (param i32)))
        (func $ret (param $p i32) (param $l i32) (result i32)
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (local.get $p))
          (i32.store (i32.const 264) (local.get $l))
          (i32.const 256)
        )
        (func (export "apply") (param i32 i32) (result i32) {ok_unit})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {ok_unit})
        (func (export "dispose"))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (local $b i32)
          (call $open (i32.const 1024) (i32.const 3) (i32.const 512))
          (local.set $b (i32.load (i32.const 516)))
          (call $set (local.get $b) (i32.const 1032) (i32.const 1) (i32.const 1040) (i32.const 2) (i32.const 512))
          (i32.store8 (i32.const 2048) (i32.load8_u (i32.const 512)))
          (call $bdrop (local.get $b))
          (call $ret (i32.const 2048) (i32.const 1))
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "open" (func $c-open))
        (export "set" (func $c-set))
        (export "bdrop" (func $c-bdrop))
      ))))
      {lifts}
    )"#,
    mem = mem_mod_wat(2, 4096, r#"(data (i32.const 1024) "app") (data (i32.const 1032) "k") (data (i32.const 1040) "ok")"#),
    ok_unit = OK_UNIT_WAT,
    lifts = GUEST_LIFTS_AND_EXPORT_WAT,
  );
  let wasm = wat::parse_str(&wat).expect("parse wasi:kv async offload WAT");

  // 1. Slow backend write does not block concurrent Tokio task, then completes when released.
  let backend = Arc::new(GatedKvBackend::new());
  let kv = KvStore::new().with_store_backend("app", backend.clone()).expect("attach slow backend");
  let ctx = Context::new();
  let loader = permissive_loader(WasmResourceLimits::default()).with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);
  let (fiber, handle) = mount_loaded(&ctx, &loader, "kv-async-offload", wasm.clone()).await.expect("mount");
  let call_task = tokio::spawn({
    let handle = handle.clone();
    async move { handle.call_service("kv", "set", Vec::new()).await }
  });
  let backend_wait = Arc::clone(&backend);
  tokio::task::spawn_blocking(move || backend_wait.wait_entered()).await.unwrap();
  // Concurrent Tokio task makes immediate progress while WASI bucket.set is blocked in spawn_blocking.
  tokio::time::timeout(Duration::from_secs(2), async {
    for _ in 0..8 {
      tokio::task::yield_now().await;
    }
  })
  .await
  .expect("Tokio runtime must not stall during backed wasi:keyvalue write");
  backend.release_all();
  let out = call_task.await.unwrap().expect("call_service after release");
  assert_eq!(out, vec![0], "bucket.set must succeed with Ok (tag 0)");
  assert_eq!(kv.get("app", "k").as_deref(), Some(b"ok".as_slice()));
  fiber.dispose().await.expect("dispose");

  // 2. Backed WASI keyvalue write respects max_call_duration timeout.
  let stuck_backend = Arc::new(GatedKvBackend::new());
  let kv2 = KvStore::new().with_store_backend("app", stuck_backend.clone()).expect("attach stuck backend");
  let limits = WasmResourceLimits { max_call_duration: Some(Duration::from_millis(50)), ..Default::default() };
  let loader2 = permissive_loader(limits).with_kv_store(kv2).with_allowed_kv_stores(["app"]);
  let (fiber2, handle2) = mount_loaded(&ctx, &loader2, "kv-async-timeout", wasm).await.expect("mount 2");
  let out2 = handle2.call_service("kv", "set", Vec::new()).await;
  stuck_backend.release_all();
  // Either the host call returns KvErr::Other (tag 1) due to inner timeout or call_service times out at outer call budget.
  match out2 {
    Ok(bytes) => assert_eq!(bytes, vec![1], "timed-out bucket.set must return Err (tag 1), got: {bytes:?}"),
    Err(err) => assert!(err.to_string().to_lowercase().contains("time"), "expected timeout error, got: {err}"),
  }
  fiber2.dispose().await.expect("dispose 2");
}

/// Builds a `cordis:plugin/guest@1.0.0` component importing `wasi:otel/tracing@0.2.0-rc.2`.
/// `on-call` payload: `[emit_count, attr_count, event_count, status_tag, long_strings]`
/// Returns: `[tid_len, tid.., sid_len, sid.., flags, is_remote, ts_count]`.
fn build_wasi_otel_tracing_component() -> Vec<u8> {
  let mem = mem_mod_wat(
    2,
    16384,
    r#"(data (i32.const 2048) "1122334455667788")
       (data (i32.const 2080) "guest.work")
       (data (i32.const 2112) "db.system")
       (data (i32.const 2144) "sqlite")
       (data (i32.const 2176) "cache.miss")
       (data (i32.const 2208) "hit")
       (data (i32.const 2224) "false")
       (data (i32.const 2240) "guest-boom")
       (data (i32.const 2272) "guest-sdk")"#,
  );
  let wat = format!(
    r#"(component
      (import "wasi:otel/tracing@0.2.0-rc.2" (instance $tr
        (type $dt-def (record (field "seconds" u64) (field "nanoseconds" u32)))
        (export "datetime" (type $dt (eq $dt-def)))
        (type $kv-def (record (field "key" string) (field "value" string)))
        (export "key-value" (type $kv (eq $kv-def)))
        (type $scope-def (record
          (field "name" string)
          (field "version" (option string))
          (field "schema-url" (option string))
          (field "attributes" (list $kv))
        ))
        (export "instrumentation-scope" (type $scope (eq $scope-def)))
        (type $flags-def (flags "sampled"))
        (export "trace-flags" (type $flags (eq $flags-def)))
        (type $ctx-def (record
          (field "trace-id" string)
          (field "span-id" string)
          (field "trace-flags" $flags)
          (field "is-remote" bool)
          (field "trace-state" (list (tuple string string)))
        ))
        (export "span-context" (type $ctx (eq $ctx-def)))
        (type $kind-def (enum "client" "server" "producer" "consumer" "internal"))
        (export "span-kind" (type $kind (eq $kind-def)))
        (type $ev-def (record (field "name" string) (field "time" $dt) (field "attributes" (list $kv))))
        (export "event" (type $ev (eq $ev-def)))
        (type $link-def (record (field "span-context" $ctx) (field "attributes" (list $kv))))
        (export "link" (type $link (eq $link-def)))
        (type $status-def (variant (case "unset") (case "ok") (case "error" string)))
        (export "status" (type $status (eq $status-def)))
        (type $sd-def (record
          (field "name" string)
          (field "span-context" $ctx)
          (field "parent-span-id" string)
          (field "span-kind" $kind)
          (field "start-time" $dt)
          (field "end-time" $dt)
          (field "attributes" (list $kv))
          (field "events" (list $ev))
          (field "links" (list $link))
          (field "status" $status)
          (field "instrumentation-scope" $scope)
          (field "dropped-attributes" u32)
          (field "dropped-events" u32)
          (field "dropped-links" u32)
        ))
        (export "span-data" (type $sd (eq $sd-def)))
        (export "outer-span-context" (func (result $ctx)))
        (export "on-start" (func (param "context" $ctx)))
        (export "on-end" (func (param "span-data" $sd)))
      ))
      (alias export $tr "outer-span-context" (func $f-outer))
      (alias export $tr "on-start" (func $f-start))
      (alias export $tr "on-end" (func $f-end))
      {mem}
      (core func $c-outer (canon lower (func $f-outer) (memory $memory) (realloc $realloc)))
      (core func $c-start (canon lower (func $f-start) (memory $memory) (realloc $realloc)))
      (core func $c-end (canon lower (func $f-end) (memory $memory) (realloc $realloc)))
      (core module $impl
        (import "env" "memory" (memory 2))
        (import "env" "outer" (func $outer (param i32)))
        (import "env" "on-start" (func $on-start (param i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "env" "on-end" (func $on-end (param i32)))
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
          (local $emit_n i32) (local $attr_n i32) (local $ev_n i32) (local $st i32) (local $long i32)
          (local $tid_p i32) (local $tid_l i32) (local $sid_p i32) (local $sid_l i32) (local $flags i32) (local $rem i32) (local $ts_l i32)
          (local $i i32) (local $pos i32) (local $name_p i32) (local $name_l i32)
          (local.set $emit_n (i32.load8_u (local.get $pp)))
          (local.set $attr_n (i32.load8_u (i32.add (local.get $pp) (i32.const 1))))
          (local.set $ev_n (i32.load8_u (i32.add (local.get $pp) (i32.const 2))))
          (local.set $st (i32.load8_u (i32.add (local.get $pp) (i32.const 3))))
          (local.set $long (i32.load8_u (i32.add (local.get $pp) (i32.const 4))))
          ;; Read active host span context into 512..540
          (call $outer (i32.const 512))
          (local.set $tid_p (i32.load (i32.const 512)))
          (local.set $tid_l (i32.load (i32.const 516)))
          (local.set $sid_p (i32.load (i32.const 520)))
          (local.set $sid_l (i32.load (i32.const 524)))
          (local.set $flags (i32.load8_u (i32.const 528)))
          (local.set $rem (i32.load8_u (i32.const 529)))
          (local.set $ts_l (i32.load (i32.const 536)))
          ;; Prepare name (normal or 128-byte 'a' string when $long != 0)
          (if (local.get $long)
            (then
              (memory.fill (i32.const 8192) (i32.const 97) (i32.const 128))
              (local.set $name_p (i32.const 8192))
              (local.set $name_l (i32.const 128))
            )
            (else
              (local.set $name_p (i32.const 2080))
              (local.set $name_l (i32.const 10))
            )
          )
          ;; Prepare attribute list at 4096 (each kv = 16 bytes)
          (local.set $i (i32.const 0))
          (block $ad (loop $al
            (br_if $ad (i32.ge_u (local.get $i) (local.get $attr_n)))
            (i32.store (i32.add (i32.const 4096) (i32.mul (local.get $i) (i32.const 16))) (i32.const 2112))
            (i32.store (i32.add (i32.const 4100) (i32.mul (local.get $i) (i32.const 16))) (i32.const 9))
            (i32.store (i32.add (i32.const 4104) (i32.mul (local.get $i) (i32.const 16))) (i32.const 2144))
            (i32.store (i32.add (i32.const 4108) (i32.mul (local.get $i) (i32.const 16))) (i32.const 6))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $al)
          ))
          ;; Prepare 1 event attribute at 5120 ("hit" -> "false")
          (i32.store (i32.const 5120) (i32.const 2208))
          (i32.store (i32.const 5124) (i32.const 3))
          (i32.store (i32.const 5128) (i32.const 2224))
          (i32.store (i32.const 5132) (i32.const 5))
          ;; Prepare event list at 6144 (each event = 32 bytes, align 8)
          (local.set $i (i32.const 0))
          (block $ed (loop $el
            (br_if $ed (i32.ge_u (local.get $i) (local.get $ev_n)))
            (i32.store (i32.add (i32.const 6144) (i32.mul (local.get $i) (i32.const 32))) (i32.const 2176))
            (i32.store (i32.add (i32.const 6148) (i32.mul (local.get $i) (i32.const 32))) (i32.const 10))
            (i64.store (i32.add (i32.const 6152) (i32.mul (local.get $i) (i32.const 32))) (i64.const 1700000000))
            (i32.store (i32.add (i32.const 6160) (i32.mul (local.get $i) (i32.const 32))) (i32.const 500000))
            (i32.store (i32.add (i32.const 6168) (i32.mul (local.get $i) (i32.const 32))) (i32.const 5120))
            (i32.store (i32.add (i32.const 6172) (i32.mul (local.get $i) (i32.const 32))) (i32.const 1))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $el)
          ))
          ;; Populate span-data at 1024 (168 bytes)
          (memory.fill (i32.const 1024) (i32.const 0) (i32.const 168))
          ;; name (0..8)
          (i32.store (i32.const 1024) (local.get $name_p))
          (i32.store (i32.const 1028) (local.get $name_l))
          ;; span-context (8..36): trace-id from outer, span-id = "1122334455667788"
          (i32.store (i32.const 1032) (local.get $tid_p))
          (i32.store (i32.const 1036) (local.get $tid_l))
          (i32.store (i32.const 1040) (i32.const 2048))
          (i32.store (i32.const 1044) (i32.const 16))
          (i32.store8 (i32.const 1048) (local.get $flags))
          (i32.store8 (i32.const 1049) (i32.const 0))
          ;; parent-span-id (36..44) = outer span-id
          (i32.store (i32.const 1060) (local.get $sid_p))
          (i32.store (i32.const 1064) (local.get $sid_l))
          ;; span-kind (44) = 0 (client)
          (i32.store8 (i32.const 1068) (i32.const 0))
          ;; start-time (48..64) = (1700000000, 100000)
          (i64.store (i32.const 1072) (i64.const 1700000000))
          (i32.store (i32.const 1080) (i32.const 100000))
          ;; end-time (64..80) = (1700000000, 2600000) -> 2500 us
          (i64.store (i32.const 1088) (i64.const 1700000000))
          (i32.store (i32.const 1096) (i32.const 2600000))
          ;; attributes (80..88)
          (i32.store (i32.const 1104) (i32.const 4096))
          (i32.store (i32.const 1108) (local.get $attr_n))
          ;; events (88..96)
          (i32.store (i32.const 1112) (i32.const 6144))
          (i32.store (i32.const 1116) (local.get $ev_n))
          ;; status (104..116)
          (i32.store8 (i32.const 1128) (local.get $st))
          (if (i32.eq (local.get $st) (i32.const 2))
            (then
              (i32.store (i32.const 1132) (i32.const 2240))
              (i32.store (i32.const 1136) (i32.const 10))
            )
          )
          ;; instrumentation-scope.name (116..124) = "guest-sdk"
          (i32.store (i32.const 1140) (i32.const 2272))
          (i32.store (i32.const 1144) (i32.const 9))
          ;; Emit $emit_n spans
          (local.set $i (i32.const 0))
          (block $sdone (loop $slp
            (br_if $sdone (i32.ge_u (local.get $i) (local.get $emit_n)))
            (call $on-start (local.get $tid_p) (local.get $tid_l) (i32.const 2048) (i32.const 16) (local.get $flags) (i32.const 0) (i32.const 0) (i32.const 0))
            (call $on-end (i32.const 1024))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $slp)
          ))
          ;; Pack outer-span-context summary at 3072
          (local.set $pos (i32.const 3072))
          (i32.store8 (local.get $pos) (local.get $tid_l))
          (local.set $pos (i32.add (local.get $pos) (i32.const 1)))
          (memory.copy (local.get $pos) (local.get $tid_p) (local.get $tid_l))
          (local.set $pos (i32.add (local.get $pos) (local.get $tid_l)))
          (i32.store8 (local.get $pos) (local.get $sid_l))
          (local.set $pos (i32.add (local.get $pos) (i32.const 1)))
          (memory.copy (local.get $pos) (local.get $sid_p) (local.get $sid_l))
          (local.set $pos (i32.add (local.get $pos) (local.get $sid_l)))
          (i32.store8 (local.get $pos) (local.get $flags))
          (i32.store8 (i32.add (local.get $pos) (i32.const 1)) (local.get $rem))
          (i32.store8 (i32.add (local.get $pos) (i32.const 2)) (local.get $ts_l))
          (call $ret (i32.const 3072) (i32.sub (i32.add (local.get $pos) (i32.const 3)) (i32.const 3072)))
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "outer" (func $c-outer))
        (export "on-start" (func $c-start))
        (export "on-end" (func $c-end))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  wat::parse_str(&wat).expect("parse wasi:otel/tracing component WAT")
}

#[tokio::test]
async fn wasi_otel_tracing_correlates_child_spans_enforces_limits_and_short_circuits_without_hook() {
  use crate::common::{compile_bytes, mount_compiled};
  use cordis_core::Inject;
  use cordis_package_wasm::{CompileOptions, WasmPluginConfig, WasmPluginObserver, WasmSpanKind, WasmSpanRecord, WasmSpanStatus, WasmTraceContext, with_trace_context};

  let wasm = build_wasi_otel_tracing_component();

  // 1. Traced cordis:plugin/guest invocation correlates guest child span with active host trace_id + span_id.
  let ctx = Context::new();
  let spans: Arc<Mutex<Vec<WasmSpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let spans_cb = Arc::clone(&spans);
  let observer = WasmPluginObserver::new().with_on_span(move |span| {
    spans_cb.lock().unwrap().push(span.clone());
  });
  let loader = default_loader();
  let compiled = compile_bytes(&loader, "otel-plugin", wasm.clone(), CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), Some(observer)).await;

  let mut host_ctx = WasmTraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap();
  host_ctx.tracestate = Some("vendor=abc,tier=edge".to_owned());
  let out = with_trace_context(host_ctx.clone(), handle.call_service("svc", "op", vec![1, 2, 1, 2, 0])).await.unwrap();
  let tid_len = out[0] as usize;
  let tid = std::str::from_utf8(&out[1..1 + tid_len]).unwrap();
  let sid_len = out[1 + tid_len] as usize;
  let sid = std::str::from_utf8(&out[2 + tid_len..2 + tid_len + sid_len]).unwrap();
  let (flags, is_remote, ts_count) = (out[2 + tid_len + sid_len], out[3 + tid_len + sid_len], out[4 + tid_len + sid_len]);
  assert_eq!(tid, "4bf92f3577b34da6a3ce929d0e0e4736");
  assert_ne!(sid, "00f067aa0ba902b7", "guest invocation derives child span from active trace context");
  assert_eq!(sid.len(), 16);
  assert_eq!((flags, is_remote, ts_count), (1, 1, 2));

  {
    let recorded = spans.lock().unwrap();
    // Host invocation span is derived as a child of host_ctx and reported via with_on_span.
    let host_span = recorded.iter().find(|s| s.name == "svc.op").expect("expected host invocation span");
    assert_eq!(host_span.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(host_span.span_id, sid);
    assert_eq!(host_span.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
    let guest_span = recorded.iter().find(|s| s.name == "guest.work").expect("expected guest child span");
    assert_eq!(guest_span.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(guest_span.span_id, "1122334455667788");
    assert_eq!(guest_span.parent_span_id.as_deref(), Some(host_span.span_id.as_str()));
    assert_eq!(guest_span.kind, WasmSpanKind::Client);
    assert_eq!(guest_span.duration_us, 2_500);
    assert_eq!(guest_span.start_time_unix_nanos, Some(1_700_000_000_000_100_000));
    assert_eq!(guest_span.end_time_unix_nanos, Some(1_700_000_000_002_600_000));
    assert!(guest_span.is_error);
    assert_eq!(guest_span.status, WasmSpanStatus::Error("guest-boom".to_owned()));
    assert_eq!(guest_span.attributes, vec![("db.system".to_owned(), "sqlite".to_owned()), ("db.system".to_owned(), "sqlite".to_owned())]);
    assert_eq!(guest_span.events.len(), 1);
    assert_eq!(guest_span.events[0].name, "cache.miss");
    assert_eq!(guest_span.events[0].attributes, vec![("hit".to_owned(), "false".to_owned())]);
  }
  fiber.dispose().await.unwrap();

  // 2. Per-invocation span cap, attribute/event/string truncation, host-call limit, and counter reset across invocations.
  let bounded_spans: Arc<Mutex<Vec<WasmSpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let bounded_cb = Arc::clone(&bounded_spans);
  let bounded_obs = WasmPluginObserver::new().with_on_span(move |span| {
    bounded_cb.lock().unwrap().push(span.clone());
  });
  let limits =
    WasmResourceLimits { max_guest_spans_per_invocation: 2, max_span_attributes: 1, max_span_events: 1, max_span_string_bytes: 16, max_host_calls: Some(20), ..WasmResourceLimits::default() };
  let bounded_loader = permissive_loader(limits);
  let compiled_b = compile_bytes(&bounded_loader, "otel-bounded", wasm.clone(), CompileOptions::default()).await.unwrap();
  let (fiber_b, handle_b, _) = mount_compiled(&ctx, &bounded_loader, compiled_b, Inject::default(), None, WasmPluginConfig::default(), Some(bounded_obs)).await;

  // Attempt to emit 15 spans (exceeds both max_guest_spans_per_invocation=2 and max_host_calls=20) with 4 attrs, 3 events, and 128-byte name.
  handle_b.call_service("svc", "flood", vec![15, 4, 3, 1, 1]).await.expect("span flood must drop cleanly without trapping");
  {
    let recorded = bounded_spans.lock().unwrap();
    let guest_only: Vec<&WasmSpanRecord> = recorded.iter().filter(|s| s.name != "svc.flood").collect();
    assert_eq!(guest_only.len(), 2, "must cap at max_guest_spans_per_invocation=2");
    for s in guest_only {
      assert_eq!(s.name.len(), 16, "span name must be truncated to max_span_string_bytes");
      assert_eq!(s.attributes.len(), 1, "attributes must be capped to max_span_attributes");
      assert_eq!(s.events.len(), 1, "events must be capped to max_span_events");
    }
  }
  bounded_spans.lock().unwrap().clear();
  // Second invocation resets guest_spans_emitted and host_calls_used cleanly.
  handle_b.call_service("svc", "second", vec![2, 1, 1, 1, 0]).await.unwrap();
  {
    let recorded = bounded_spans.lock().unwrap();
    let guest_only: Vec<&WasmSpanRecord> = recorded.iter().filter(|s| s.name == "guest.work").collect();
    assert_eq!(guest_only.len(), 2, "per-invocation span counter must reset in reset_host_call_budget");
  }
  fiber_b.dispose().await.unwrap();

  // 3. Without a span hook on WasmPluginObserver, outer-span-context still returns active trace context while on-end short-circuits in O(1).
  let no_hook_obs = WasmPluginObserver::new();
  let compiled_c = compile_bytes(&loader, "otel-no-hook", wasm, CompileOptions::default()).await.unwrap();
  let (fiber_c, handle_c, _) = mount_compiled(&ctx, &loader, compiled_c, Inject::default(), None, WasmPluginConfig::default(), Some(no_hook_obs)).await;
  let out_no_hook = with_trace_context(host_ctx, handle_c.call_service("svc", "fast", vec![5, 2, 1, 1, 0])).await.unwrap();
  let tid_len = out_no_hook[0] as usize;
  assert_eq!(std::str::from_utf8(&out_no_hook[1..1 + tid_len]).unwrap(), "4bf92f3577b34da6a3ce929d0e0e4736");
  fiber_c.dispose().await.unwrap();
}

#[cfg(feature = "wasi-http")]
#[tokio::test]
async fn wasi_http_component_correlates_otel_child_span_with_inbound_traceparent() {
  use crate::common::{compile_bytes, mount_compiled};
  use cordis_core::Inject;
  use cordis_package_wasm::{CompileOptions, WasiHttpIncomingRequestData, WasmPluginConfig, WasmPluginObserver, WasmSpanKind, WasmSpanRecord};

  let wasm = compile_wasi_http_component(
    "wasi:http + wasi:otel component",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 16384,
      data: r#"(data (i32.const 2048) "aabbccddeeff0011") (data (i32.const 2080) "http.guest.span") (data (i32.const 2112) "ok")"#,
      imports: &["fields-new", "resp-new", "resp-body", "body-write", "stream-write", "stream-drop", "body-finish", "outparam-set"],
      extra_imports: r#"(import "wasi:otel/tracing@0.2.0-rc.2" (instance $tr
        (type $dt-def (record (field "seconds" u64) (field "nanoseconds" u32)))
        (export "datetime" (type $dt (eq $dt-def)))
        (type $kv-def (record (field "key" string) (field "value" string)))
        (export "key-value" (type $kv (eq $kv-def)))
        (type $scope-def (record (field "name" string) (field "version" (option string)) (field "schema-url" (option string)) (field "attributes" (list $kv))))
        (export "instrumentation-scope" (type $scope (eq $scope-def)))
        (type $flags-def (flags "sampled"))
        (export "trace-flags" (type $flags (eq $flags-def)))
        (type $ctx-def (record (field "trace-id" string) (field "span-id" string) (field "trace-flags" $flags) (field "is-remote" bool) (field "trace-state" (list (tuple string string)))))
        (export "span-context" (type $ctx (eq $ctx-def)))
        (type $kind-def (enum "client" "server" "producer" "consumer" "internal"))
        (export "span-kind" (type $kind (eq $kind-def)))
        (type $ev-def (record (field "name" string) (field "time" $dt) (field "attributes" (list $kv))))
        (export "event" (type $ev (eq $ev-def)))
        (type $link-def (record (field "span-context" $ctx) (field "attributes" (list $kv))))
        (export "link" (type $link (eq $link-def)))
        (type $status-def (variant (case "unset") (case "ok") (case "error" string)))
        (export "status" (type $status (eq $status-def)))
        (type $sd-def (record
          (field "name" string) (field "span-context" $ctx) (field "parent-span-id" string) (field "span-kind" $kind)
          (field "start-time" $dt) (field "end-time" $dt) (field "attributes" (list $kv)) (field "events" (list $ev))
          (field "links" (list $link)) (field "status" $status) (field "instrumentation-scope" $scope)
          (field "dropped-attributes" u32) (field "dropped-events" u32) (field "dropped-links" u32)
        ))
        (export "span-data" (type $sd (eq $sd-def)))
        (export "outer-span-context" (func (result $ctx)))
        (export "on-end" (func (param "span-data" $sd)))
      ))"#,
      extra_aliases: r#"(alias export $tr "outer-span-context" (func $f-outer)) (alias export $tr "on-end" (func $f-end))"#,
      extra_lowers: r#"(core func $c-outer (canon lower (func $f-outer) (memory $memory) (realloc $realloc))) (core func $c-end (canon lower (func $f-end) (memory $memory) (realloc $realloc)))"#,
      extra_core_imports: r#"(import "env" "outer" (func $outer (param i32))) (import "env" "on-end" (func $on-end (param i32)))"#,
      extra_env_exports: r#"(export "outer" (func $c-outer)) (export "on-end" (func $c-end))"#,
      body: r#"(local $tid_p i32) (local $tid_l i32) (local $sid_p i32) (local $sid_l i32) (local $resp i32) (local $body i32) (local $stream i32)
        (call $outer (i32.const 512))
        (local.set $tid_p (i32.load (i32.const 512)))
        (local.set $tid_l (i32.load (i32.const 516)))
        (local.set $sid_p (i32.load (i32.const 520)))
        (local.set $sid_l (i32.load (i32.const 524)))
        (memory.fill (i32.const 1024) (i32.const 0) (i32.const 168))
        (i32.store (i32.const 1024) (i32.const 2080))
        (i32.store (i32.const 1028) (i32.const 15))
        (i32.store (i32.const 1032) (local.get $tid_p))
        (i32.store (i32.const 1036) (local.get $tid_l))
        (i32.store (i32.const 1040) (i32.const 2048))
        (i32.store (i32.const 1044) (i32.const 16))
        (i32.store8 (i32.const 1048) (i32.const 1))
        (i32.store (i32.const 1060) (local.get $sid_p))
        (i32.store (i32.const 1064) (local.get $sid_l))
        (i32.store8 (i32.const 1068) (i32.const 4))
        (i32.store8 (i32.const 1128) (i32.const 1))
        (call $on-end (i32.const 1024))
        (local.set $resp (call $resp-new (call $fields-new)))
        (call $resp-body (local.get $resp) (i32.const 3072))
        (local.set $body (i32.load (i32.const 3076)))
        (call $body-write (local.get $body) (i32.const 3072))
        (local.set $stream (i32.load (i32.const 3076)))
        (call $stream-write (local.get $stream) (i32.const 2112) (i32.const 2) (i32.const 3072))
        (call $stream-drop (local.get $stream))
        (call $body-finish (local.get $body) (i32.const 0) (i32.const 0) (i32.const 3072))
        (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  );
  let ctx = Context::new();
  let spans: Arc<Mutex<Vec<WasmSpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let spans_cb = Arc::clone(&spans);
  let observer = WasmPluginObserver::new().with_on_span(move |span| {
    spans_cb.lock().unwrap().push(span.clone());
  });
  let loader = default_loader();
  let compiled = compile_bytes(&loader, "http-otel", wasm, CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), Some(observer)).await;

  let resp = handle
    .handle_wasi_http_request(WasiHttpIncomingRequestData {
      method: "GET".into(),
      scheme: Some("http".into()),
      authority: Some("example.com".into()),
      path_with_query: Some("/traced".into()),
      headers: vec![("traceparent".into(), b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_vec())],
      body: Vec::new(),
    })
    .await
    .unwrap();
  assert_eq!(resp.status, 200);

  {
    let recorded = spans.lock().unwrap();
    let host_span = recorded.iter().find(|s| s.name == "wasi:http/incoming-handler.handle").expect("host HTTP span");
    let guest_span = recorded.iter().find(|s| s.name == "http.guest.span").expect("guest HTTP child span");
    assert_eq!(host_span.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(guest_span.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(guest_span.span_id, "aabbccddeeff0011");
    assert_eq!(guest_span.parent_span_id.as_deref(), Some(host_span.span_id.as_str()));
    assert_eq!(guest_span.kind, WasmSpanKind::Internal);
  }
  fiber.dispose().await.unwrap();
}

/// Builds a `cordis:plugin/guest@1.0.0` component importing `wasi:otel/tracing@0.2.0-rc.2` that
/// constructs a multi-GiB aliased amplification payload inside 4 pages of linear memory:
/// - 32 KiB string at 32768
/// - 2048 aliased `key-value` / `trace-state` pairs at 65536 (each 16 bytes -> 32 KiB), each pointing to the 32 KiB string
/// - 1024 aliased `event` entries at 131072 (each 32 bytes -> 32 KiB), each pointing to the 2048-entry kv list (~128 GiB if eagerly lifted)
/// - 1024 aliased `link` entries at 163840 (each 36 bytes -> 36 KiB), each pointing to the 2048-entry trace-state & kv list (~256 GiB if eagerly lifted)
///
/// `on-call` payload: `[call_count]`
fn build_wasi_otel_amplification_component() -> Vec<u8> {
  let mem = mem_mod_wat(
    4, 229_376, r#"(data (i32.const 2048) "4bf92f3577b34da6a3ce929d0e0e4736")
       (data (i32.const 2096) "1122334455667788")
       (data (i32.const 2128) "00f067aa0ba902b7")"#,
  );
  let wat = format!(
    r#"(component
      (import "wasi:otel/tracing@0.2.0-rc.2" (instance $tr
        (type $dt-def (record (field "seconds" u64) (field "nanoseconds" u32)))
        (export "datetime" (type $dt (eq $dt-def)))
        (type $kv-def (record (field "key" string) (field "value" string)))
        (export "key-value" (type $kv (eq $kv-def)))
        (type $scope-def (record (field "name" string) (field "version" (option string)) (field "schema-url" (option string)) (field "attributes" (list $kv))))
        (export "instrumentation-scope" (type $scope (eq $scope-def)))
        (type $flags-def (flags "sampled"))
        (export "trace-flags" (type $flags (eq $flags-def)))
        (type $ctx-def (record (field "trace-id" string) (field "span-id" string) (field "trace-flags" $flags) (field "is-remote" bool) (field "trace-state" (list (tuple string string)))))
        (export "span-context" (type $ctx (eq $ctx-def)))
        (type $kind-def (enum "client" "server" "producer" "consumer" "internal"))
        (export "span-kind" (type $kind (eq $kind-def)))
        (type $ev-def (record (field "name" string) (field "time" $dt) (field "attributes" (list $kv))))
        (export "event" (type $ev (eq $ev-def)))
        (type $link-def (record (field "span-context" $ctx) (field "attributes" (list $kv))))
        (export "link" (type $link (eq $link-def)))
        (type $status-def (variant (case "unset") (case "ok") (case "error" string)))
        (export "status" (type $status (eq $status-def)))
        (type $sd-def (record
          (field "name" string) (field "span-context" $ctx) (field "parent-span-id" string) (field "span-kind" $kind)
          (field "start-time" $dt) (field "end-time" $dt) (field "attributes" (list $kv)) (field "events" (list $ev))
          (field "links" (list $link)) (field "status" $status) (field "instrumentation-scope" $scope)
          (field "dropped-attributes" u32) (field "dropped-events" u32) (field "dropped-links" u32)
        ))
        (export "span-data" (type $sd (eq $sd-def)))
        (export "on-start" (func (param "context" $ctx)))
        (export "on-end" (func (param "span-data" $sd)))
      ))
      (alias export $tr "on-start" (func $f-start))
      (alias export $tr "on-end" (func $f-end))
      {mem}
      (core func $c-start (canon lower (func $f-start) (memory $memory) (realloc $realloc)))
      (core func $c-end (canon lower (func $f-end) (memory $memory) (realloc $realloc)))
      (core module $impl
        (import "env" "memory" (memory 4))
        (import "env" "on-start" (func $on-start (param i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "env" "on-end" (func $on-end (param i32)))
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $n i32) (local $i i32) (local $off i32)
          (local.set $n (i32.load8_u (local.get $pp)))
          ;; 32 KiB string of 'x' at 32768
          (memory.fill (i32.const 32768) (i32.const 120) (i32.const 32768))
          ;; 2048 aliased kv / trace-state entries at 65536
          (local.set $i (i32.const 0))
          (block $kd (loop $kl
            (br_if $kd (i32.ge_u (local.get $i) (i32.const 2048)))
            (local.set $off (i32.add (i32.const 65536) (i32.mul (local.get $i) (i32.const 16))))
            (i32.store (local.get $off) (i32.const 32768))
            (i32.store (i32.add (local.get $off) (i32.const 4)) (i32.const 32768))
            (i32.store (i32.add (local.get $off) (i32.const 8)) (i32.const 32768))
            (i32.store (i32.add (local.get $off) (i32.const 12)) (i32.const 32768))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $kl)
          ))
          ;; 1024 aliased event entries at 131072
          (local.set $i (i32.const 0))
          (block $ed (loop $el
            (br_if $ed (i32.ge_u (local.get $i) (i32.const 1024)))
            (local.set $off (i32.add (i32.const 131072) (i32.mul (local.get $i) (i32.const 32))))
            (i32.store (local.get $off) (i32.const 32768))
            (i32.store (i32.add (local.get $off) (i32.const 4)) (i32.const 32768))
            (i64.store (i32.add (local.get $off) (i32.const 8)) (i64.const 1700000000))
            (i32.store (i32.add (local.get $off) (i32.const 16)) (i32.const 0))
            (i32.store (i32.add (local.get $off) (i32.const 24)) (i32.const 65536))
            (i32.store (i32.add (local.get $off) (i32.const 28)) (i32.const 2048))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $el)
          ))
          ;; 1024 aliased link entries at 163840 (each 36 bytes: span-context 28 bytes + attributes 8 bytes)
          (local.set $i (i32.const 0))
          (block $ld (loop $ll
            (br_if $ld (i32.ge_u (local.get $i) (i32.const 1024)))
            (local.set $off (i32.add (i32.const 163840) (i32.mul (local.get $i) (i32.const 36))))
            (i32.store (local.get $off) (i32.const 2048))
            (i32.store (i32.add (local.get $off) (i32.const 4)) (i32.const 32))
            (i32.store (i32.add (local.get $off) (i32.const 8)) (i32.const 2096))
            (i32.store (i32.add (local.get $off) (i32.const 12)) (i32.const 16))
            (i32.store8 (i32.add (local.get $off) (i32.const 16)) (i32.const 1))
            (i32.store8 (i32.add (local.get $off) (i32.const 17)) (i32.const 0))
            (i32.store (i32.add (local.get $off) (i32.const 20)) (i32.const 65536))
            (i32.store (i32.add (local.get $off) (i32.const 24)) (i32.const 2048))
            (i32.store (i32.add (local.get $off) (i32.const 28)) (i32.const 65536))
            (i32.store (i32.add (local.get $off) (i32.const 32)) (i32.const 2048))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $ll)
          ))
          ;; Populate span-data at 1024 (168 bytes)
          (memory.fill (i32.const 1024) (i32.const 0) (i32.const 168))
          ;; name = 32 KiB
          (i32.store (i32.const 1024) (i32.const 32768))
          (i32.store (i32.const 1028) (i32.const 32768))
          ;; span-context with 2048 aliased trace-state entries
          (i32.store (i32.const 1032) (i32.const 2048))
          (i32.store (i32.const 1036) (i32.const 32))
          (i32.store (i32.const 1040) (i32.const 2096))
          (i32.store (i32.const 1044) (i32.const 16))
          (i32.store8 (i32.const 1048) (i32.const 1))
          (i32.store (i32.const 1052) (i32.const 65536))
          (i32.store (i32.const 1056) (i32.const 2048))
          ;; parent-span-id
          (i32.store (i32.const 1060) (i32.const 2128))
          (i32.store (i32.const 1064) (i32.const 16))
          ;; attributes = 2048 aliased kv
          (i32.store (i32.const 1104) (i32.const 65536))
          (i32.store (i32.const 1108) (i32.const 2048))
          ;; events = 1024 aliased events
          (i32.store (i32.const 1112) (i32.const 131072))
          (i32.store (i32.const 1116) (i32.const 1024))
          ;; links = 1024 aliased links
          (i32.store (i32.const 1120) (i32.const 163840))
          (i32.store (i32.const 1124) (i32.const 1024))
          ;; status = error(32 KiB)
          (i32.store8 (i32.const 1128) (i32.const 2))
          (i32.store (i32.const 1132) (i32.const 32768))
          (i32.store (i32.const 1136) (i32.const 32768))
          ;; instrumentation-scope with 32 KiB name & 2048 aliased attrs
          (i32.store (i32.const 1140) (i32.const 32768))
          (i32.store (i32.const 1144) (i32.const 32768))
          (i32.store (i32.const 1168) (i32.const 65536))
          (i32.store (i32.const 1172) (i32.const 2048))
          ;; Call on-start and on-end $n times
          (local.set $i (i32.const 0))
          (block $cd (loop $cl
            (br_if $cd (i32.ge_u (local.get $i) (local.get $n)))
            (call $on-start (i32.const 2048) (i32.const 32) (i32.const 2096) (i32.const 16) (i32.const 1) (i32.const 0) (i32.const 65536) (i32.const 2048))
            (call $on-end (i32.const 1024))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $cl)
          ))
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 0))
          (i32.store (i32.const 264) (i32.const 0))
          (i32.const 256)
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "on-start" (func $c-start))
        (export "on-end" (func $c-end))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  wat::parse_str(&wat).expect("parse wasi:otel amplification WAT")
}

#[tokio::test]
async fn wasi_otel_tracing_lazy_lifting_defeats_aliased_amplification_bomb() {
  use crate::common::{compile_bytes, mount_compiled};
  use cordis_core::Inject;
  use cordis_package_wasm::{CompileOptions, WasmPluginConfig, WasmPluginObserver, WasmSpanRecord, WasmSpanStatus};

  let wasm = build_wasi_otel_amplification_component();
  let ctx = Context::new();

  // 1. Without a span hook, multi-GiB aliased on-start & on-end complete instantaneously with zero lifting.
  let loader = default_loader();
  let compiled_a = compile_bytes(&loader, "otel-amp-nohook", wasm.clone(), CompileOptions::default()).await.unwrap();
  let (fiber_a, handle_a, _) = mount_compiled(&ctx, &loader, compiled_a, Inject::default(), None, WasmPluginConfig::default(), Some(WasmPluginObserver::new())).await;
  handle_a.call_service("svc", "bomb", vec![4]).await.expect("aliased amplification without hook must not OOM");
  fiber_a.dispose().await.unwrap();

  // 2. With a span hook and tight caps, only bounded entries/bytes are lifted and over-quota calls skip lifting entirely.
  let spans: Arc<Mutex<Vec<WasmSpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let spans_cb = Arc::clone(&spans);
  let observer = WasmPluginObserver::new().with_on_span(move |span| spans_cb.lock().unwrap().push(span.clone()));
  let limits = WasmResourceLimits { max_guest_spans_per_invocation: 1, max_span_attributes: 2, max_span_events: 1, max_span_string_bytes: 16, ..WasmResourceLimits::default() };
  let bounded_loader = permissive_loader(limits);
  let compiled_b = compile_bytes(&bounded_loader, "otel-amp-bounded", wasm, CompileOptions::default()).await.unwrap();
  let (fiber_b, handle_b, _) = mount_compiled(&ctx, &bounded_loader, compiled_b, Inject::default(), None, WasmPluginConfig::default(), Some(observer)).await;
  handle_b.call_service("svc", "bomb", vec![3]).await.expect("aliased amplification with hook must stay bounded");
  {
    let recorded = spans.lock().unwrap();
    let guest_only: Vec<&WasmSpanRecord> = recorded.iter().filter(|s| s.name != "svc.bomb").collect();
    assert_eq!(guest_only.len(), 1, "must cap at max_guest_spans_per_invocation=1");
    let s = guest_only[0];
    assert_eq!(s.name.len(), 16);
    assert_eq!(s.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(s.span_id, "1122334455667788");
    assert_eq!(s.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
    assert_eq!(s.attributes.len(), 2);
    assert!(s.attributes.iter().all(|(k, v)| k.len() == 16 && v.len() == 16));
    assert_eq!(s.events.len(), 1);
    assert_eq!(s.events[0].name.len(), 16);
    assert_eq!(s.events[0].attributes.len(), 2);
    assert_eq!(s.status, WasmSpanStatus::Error("x".repeat(16)));
  }
  fiber_b.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_otel_tracing_validates_w3c_hex_ids_and_rejects_control_chars() {
  use crate::common::{compile_bytes, mount_compiled};
  use cordis_core::Inject;
  use cordis_package_wasm::{CompileOptions, WasmPluginConfig, WasmPluginObserver, WasmSpanRecord, WasmTraceContext, with_trace_context};

  // Guest writes caller-supplied (trace_id, span_id, parent_span_id) from payload `[tlen, tid.., slen, sid.., plen, pid..]`
  // into `on-end`.
  let mem = mem_mod_wat(2, 16384, r#"(data (i32.const 2048) "id.check")"#);
  let wat = format!(
    r#"(component
      (import "wasi:otel/tracing@0.2.0-rc.2" (instance $tr
        (type $dt-def (record (field "seconds" u64) (field "nanoseconds" u32)))
        (export "datetime" (type $dt (eq $dt-def)))
        (type $kv-def (record (field "key" string) (field "value" string)))
        (export "key-value" (type $kv (eq $kv-def)))
        (type $scope-def (record (field "name" string) (field "version" (option string)) (field "schema-url" (option string)) (field "attributes" (list $kv))))
        (export "instrumentation-scope" (type $scope (eq $scope-def)))
        (type $flags-def (flags "sampled"))
        (export "trace-flags" (type $flags (eq $flags-def)))
        (type $ctx-def (record (field "trace-id" string) (field "span-id" string) (field "trace-flags" $flags) (field "is-remote" bool) (field "trace-state" (list (tuple string string)))))
        (export "span-context" (type $ctx (eq $ctx-def)))
        (type $kind-def (enum "client" "server" "producer" "consumer" "internal"))
        (export "span-kind" (type $kind (eq $kind-def)))
        (type $ev-def (record (field "name" string) (field "time" $dt) (field "attributes" (list $kv))))
        (export "event" (type $ev (eq $ev-def)))
        (type $link-def (record (field "span-context" $ctx) (field "attributes" (list $kv))))
        (export "link" (type $link (eq $link-def)))
        (type $status-def (variant (case "unset") (case "ok") (case "error" string)))
        (export "status" (type $status (eq $status-def)))
        (type $sd-def (record
          (field "name" string) (field "span-context" $ctx) (field "parent-span-id" string) (field "span-kind" $kind)
          (field "start-time" $dt) (field "end-time" $dt) (field "attributes" (list $kv)) (field "events" (list $ev))
          (field "links" (list $link)) (field "status" $status) (field "instrumentation-scope" $scope)
          (field "dropped-attributes" u32) (field "dropped-events" u32) (field "dropped-links" u32)
        ))
        (export "span-data" (type $sd (eq $sd-def)))
        (export "on-end" (func (param "span-data" $sd)))
      ))
      (alias export $tr "on-end" (func $f-end))
      {mem}
      (core func $c-end (canon lower (func $f-end) (memory $memory) (realloc $realloc)))
      (core module $impl
        (import "env" "memory" (memory 2))
        (import "env" "on-end" (func $on-end (param i32)))
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $pos i32) (local $tl i32) (local $tp i32) (local $sl2 i32) (local $sp2 i32) (local $pl2 i32) (local $pp2 i32)
          (local.set $pos (local.get $pp))
          (local.set $tl (i32.load8_u (local.get $pos)))
          (local.set $tp (i32.add (local.get $pos) (i32.const 1)))
          (local.set $pos (i32.add (local.get $tp) (local.get $tl)))
          (local.set $sl2 (i32.load8_u (local.get $pos)))
          (local.set $sp2 (i32.add (local.get $pos) (i32.const 1)))
          (local.set $pos (i32.add (local.get $sp2) (local.get $sl2)))
          (local.set $pl2 (i32.load8_u (local.get $pos)))
          (local.set $pp2 (i32.add (local.get $pos) (i32.const 1)))
          (memory.fill (i32.const 1024) (i32.const 0) (i32.const 168))
          (i32.store (i32.const 1024) (i32.const 2048))
          (i32.store (i32.const 1028) (i32.const 8))
          (i32.store (i32.const 1032) (local.get $tp))
          (i32.store (i32.const 1036) (local.get $tl))
          (i32.store (i32.const 1040) (local.get $sp2))
          (i32.store (i32.const 1044) (local.get $sl2))
          (i32.store (i32.const 1060) (local.get $pp2))
          (i32.store (i32.const 1064) (local.get $pl2))
          (call $on-end (i32.const 1024))
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 0))
          (i32.store (i32.const 264) (i32.const 0))
          (i32.const 256)
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "on-end" (func $c-end))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let wasm = wat::parse_str(&wat).expect("parse otel id validation WAT");
  let pack = |t: &str, s: &str, p: &str| {
    let mut out = Vec::new();
    for part in [t, s, p] {
      out.push(part.len() as u8);
      out.extend_from_slice(part.as_bytes());
    }
    out
  };

  let ctx = Context::new();
  let spans: Arc<Mutex<Vec<WasmSpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let spans_cb = Arc::clone(&spans);
  let observer = WasmPluginObserver::new().with_on_span(move |span| spans_cb.lock().unwrap().push(span.clone()));
  let loader = default_loader();
  let compiled = compile_bytes(&loader, "otel-id-check", wasm, CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), Some(observer)).await;

  // Control characters / uppercase / non-hex / wrong length -> rejected and safely correlated to the auto-created host invocation span (span_id falls back to EMPTY_SPAN_ID).
  handle.call_service("svc", "bad1", pack("4bf92f35\r\n77b34da6a3ce929d0e0e47", "1122\x0033445566778", "AABBCCDDEEFF0011")).await.unwrap();
  {
    let recorded = spans.lock().unwrap();
    let host = recorded.iter().find(|s| s.name == "svc.bad1").expect("host span");
    let s = recorded.iter().find(|s| s.name == "id.check").expect("span");
    assert_eq!(s.trace_id, host.trace_id);
    assert_eq!(s.span_id, "0000000000000000");
    assert_eq!(s.parent_span_id.as_deref(), Some(host.span_id.as_str()));
  }
  spans.lock().unwrap().clear();

  // Invalid IDs with active host trace context -> correlate trace_id and parent_span_id to derived host child span.
  let host_ctx = WasmTraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap();
  with_trace_context(host_ctx, handle.call_service("svc", "bad2", pack("not-hex!\n", "0000000000000000", "bad\tparent"))).await.unwrap();
  {
    let recorded = spans.lock().unwrap();
    let host = recorded.iter().find(|s| s.name == "svc.bad2").expect("host span");
    assert_eq!(host.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(host.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
    assert_ne!(host.span_id, "00f067aa0ba902b7");
    let s = recorded.iter().find(|s| s.name == "id.check").expect("span");
    assert_eq!(s.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(s.span_id, "0000000000000000");
    assert_eq!(s.parent_span_id.as_deref(), Some(host.span_id.as_str()));
  }
  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_otel_tracing_nested_plugin_hierarchy_and_hookless_propagation() {
  use crate::common::{compile_bytes, e2e_guest_wasm_bytes, mount_compiled};
  use cordis_core::Inject;
  use cordis_package_wasm::{CompileOptions, WasmPluginConfig, WasmPluginObserver, WasmRpcService, WasmSpanRecord, current_trace_context, decode_postcard, encode_postcard};
  use serde::Serialize;

  #[derive(Serialize)]
  struct E2eCfg<'a> {
    service_name: &'a str,
    subscribe_topic: &'a str,
    greeting: &'a str,
  }
  #[derive(Serialize)]
  struct ProxyCall<'a> {
    service: &'a str,
    method: &'a str,
    payload: Vec<u8>,
  }

  let wasm = e2e_guest_wasm_bytes().to_vec();
  let ctx = Context::new();
  let loader = default_loader().with_allowed_provides(["inner", "outer", "hookless-observer", "no-observer"]).with_allowed_inject(["inner", "trace_probe"]);
  let spans: Arc<Mutex<Vec<WasmSpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let spans_outer = Arc::clone(&spans);
  let spans_inner = Arc::clone(&spans);

  // 1. Nested plugin calls: outer plugin -> proxy_call -> inner plugin -> emit_otel_span.
  let compiled_inner = compile_bytes(&loader, "nested-inner", wasm.clone(), CompileOptions::default()).await.unwrap();
  let inner_obs = WasmPluginObserver::new().with_on_span(move |s| spans_inner.lock().unwrap().push(s.clone()));
  let (fiber_inner, handle_inner, _) = mount_compiled(
    &ctx,
    &loader,
    compiled_inner,
    Inject::default(),
    None,
    WasmPluginConfig::from_value(&E2eCfg { service_name: "inner", subscribe_topic: "", greeting: "in" }).unwrap(),
    Some(inner_obs),
  )
  .await;

  let compiled_outer = compile_bytes(&loader, "nested-outer", wasm.clone(), CompileOptions::default()).await.unwrap();
  let outer_obs = WasmPluginObserver::new().with_on_span(move |s| spans_outer.lock().unwrap().push(s.clone()));
  let (fiber_outer, handle_outer, _) = mount_compiled(
    &ctx,
    &loader,
    compiled_outer,
    Inject::from_names(["inner"]),
    None,
    WasmPluginConfig::from_value(&E2eCfg { service_name: "outer", subscribe_topic: "", greeting: "out" }).unwrap(),
    Some(outer_obs),
  )
  .await;

  let inner_payload = encode_postcard(&("inner.guest.span", "aabbccddeeff0011")).unwrap();
  let proxy_req = encode_postcard(&ProxyCall { service: "inner", method: "emit_otel_span", payload: inner_payload }).unwrap();
  let reply = handle_outer.call_service("outer", "proxy_call", proxy_req).await.unwrap();
  let (inner_outer_tid, inner_outer_sid, inner_outer_valid): (String, String, bool) = decode_postcard(&reply).unwrap();
  assert!(inner_outer_valid, "inner guest must see a valid outer_span_context");

  {
    let recorded = spans.lock().unwrap();
    let outer_span = recorded.iter().find(|s| s.name == "outer.proxy_call").expect("outer host span");
    let inner_span = recorded.iter().find(|s| s.name == "inner.emit_otel_span").expect("inner host span");
    let guest_span = recorded.iter().find(|s| s.name == "inner.guest.span").expect("inner guest child span");
    assert_eq!(inner_span.trace_id, outer_span.trace_id, "nested call must preserve trace_id");
    assert_ne!(inner_span.span_id, outer_span.span_id, "nested call must mint a distinct child span_id");
    assert_eq!(inner_span.parent_span_id.as_deref(), Some(outer_span.span_id.as_str()), "inner host span parent must be outer host span");
    assert_eq!(inner_outer_tid, outer_span.trace_id);
    assert_eq!(inner_outer_sid, inner_span.span_id);
    assert_eq!(guest_span.trace_id, outer_span.trace_id);
    assert_eq!(guest_span.parent_span_id.as_deref(), Some(inner_span.span_id.as_str()));
  }
  let _ = handle_inner.is_alive().await;
  fiber_outer.dispose().await.unwrap();
  fiber_inner.dispose().await.unwrap();

  // 2. Hookless calls (both observer without span hook and observer: None) still scope a valid non-zero WasmTraceContext
  //    visible to `outer-span-context` and outbound host RPC / traceparent propagation.
  let seen_rpc_trace: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let seen_cb = Arc::clone(&seen_rpc_trace);
  ctx
    .provide_named(
      "trace_probe",
      Arc::new(WasmRpcService::new("trace_probe", move |_method, _payload| {
        let seen_cb = Arc::clone(&seen_cb);
        Box::pin(async move {
          let active = current_trace_context().expect("outbound host call must see scoped trace context without span hook");
          seen_cb.lock().unwrap().push(active.to_traceparent());
          Ok(active.trace_id_hex().into_bytes())
        })
      })),
    )
    .unwrap();

  for (label, observer) in [("hookless-observer", Some(WasmPluginObserver::new())), ("no-observer", None)] {
    let compiled = compile_bytes(&loader, label, wasm.clone(), CompileOptions::default()).await.unwrap();
    let (fiber, handle, _) = mount_compiled(
      &ctx,
      &loader,
      compiled,
      Inject::from_names(["trace_probe"]),
      None,
      WasmPluginConfig::from_value(&E2eCfg { service_name: label, subscribe_topic: "", greeting: "hi" }).unwrap(),
      observer,
    )
    .await;

    let payload = encode_postcard(&("hookless.span", "1234567890abcdef")).unwrap();
    let out = handle.call_service(label, "emit_otel_span", payload).await.unwrap();
    let (tid, sid, valid): (String, String, bool) = decode_postcard(&out).unwrap();
    assert!(valid, "{label}: outer-span-context must be valid even without a span hook");
    assert_eq!(tid.len(), 32);
    assert_eq!(sid.len(), 16);
    assert!(tid.bytes().any(|b| b != b'0'));
    assert!(sid.bytes().any(|b| b != b'0'));

    let proxy = encode_postcard(&ProxyCall { service: "trace_probe", method: "ping", payload: Vec::new() }).unwrap();
    let trace_bytes = handle.call_service(label, "proxy_call", proxy).await.unwrap();
    assert_eq!(trace_bytes.len(), 32);
    fiber.dispose().await.unwrap();
  }
  assert_eq!(seen_rpc_trace.lock().unwrap().len(), 2, "both hookless modes must propagate traceparent to outbound host calls");
}

#[tokio::test]
async fn wasi_otel_tracing_sdk_e2e_wall_clock_timestamps_json_attrs_and_small_string_cap() {
  use crate::common::{compile_bytes, e2e_guest_wasm_bytes, mount_compiled};
  use cordis_core::Inject;
  use cordis_package_wasm::{CompileOptions, WasmPluginConfig, WasmPluginManifest, WasmPluginObserver, WasmSpanKind, WasmSpanRecord, WasmSpanStatus, WasmWasiPolicy, encode_postcard};
  use serde::Serialize;

  #[derive(Serialize)]
  struct E2eCfg<'a> {
    service_name: &'a str,
    subscribe_topic: &'a str,
    greeting: &'a str,
  }

  let wasm = e2e_guest_wasm_bytes().to_vec();
  let ctx = Context::new();

  // 1. With wall clock allowed: real non-zero Unix timestamps, non-negative duration, and normalized JSON attributes.
  let spans: Arc<Mutex<Vec<WasmSpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let spans_cb = Arc::clone(&spans);
  let observer = WasmPluginObserver::new().with_on_span(move |s| spans_cb.lock().unwrap().push(s.clone()));
  let clock_policy = WasmWasiPolicy::default().with_wall_clock(true);
  let clock_limits = WasmResourceLimits { wasi_allow_wall_clock: true, ..WasmResourceLimits::default() };
  let clock_loader = permissive_loader(clock_limits).with_wasi_policy(clock_policy.clone()).with_allowed_provides(["otel"]);
  let compiled = compile_bytes(&clock_loader, "e2e-otel-clock", wasm.clone(), CompileOptions::default()).await.unwrap();
  let manifest = WasmPluginManifest::new("e2e-otel-clock").with_allowed_provides(["otel"]).with_wasi(clock_policy);
  let (fiber, handle, _) = mount_compiled(
    &ctx,
    &clock_loader,
    compiled,
    Inject::default(),
    Some(manifest),
    WasmPluginConfig::from_value(&E2eCfg { service_name: "otel", subscribe_topic: "", greeting: "ok" }).unwrap(),
    Some(observer),
  )
  .await;

  let payload = encode_postcard(&("sdk.db.query", "fedcba9876543210")).unwrap();
  handle.call_service("otel", "emit_otel_span", payload).await.unwrap();
  {
    let recorded = spans.lock().unwrap();
    let host_span = recorded.iter().find(|s| s.name == "otel.emit_otel_span").expect("host span");
    let guest_span = recorded.iter().find(|s| s.name == "sdk.db.query").expect("SDK guest span");
    let start_ns = guest_span.start_time_unix_nanos.expect("real non-zero start_time_unix_nanos");
    let end_ns = guest_span.end_time_unix_nanos.expect("real non-zero end_time_unix_nanos");
    assert!(start_ns > 1_577_836_800_000_000_000, "start_time must be a real Unix timestamp (> 2020), got {start_ns}");
    assert!(end_ns >= start_ns, "end_time ({end_ns}) must be >= start_time ({start_ns})");
    assert_eq!(guest_span.duration_us, (end_ns - start_ns) / 1_000);
    assert_eq!(guest_span.trace_id, host_span.trace_id);
    assert_eq!(guest_span.span_id, "fedcba9876543210");
    assert_eq!(guest_span.parent_span_id.as_deref(), Some(host_span.span_id.as_str()));
    assert_eq!(guest_span.kind, WasmSpanKind::Client);
    assert_eq!(guest_span.status, WasmSpanStatus::Ok);
    assert_eq!(
      guest_span.attributes,
      vec![
        ("db.system".to_owned(), "sqlite".to_owned()),
        ("msg".to_owned(), "hello \"world\"\nline2".to_owned()),
        ("cache.hit".to_owned(), "true".to_owned()),
        ("rows".to_owned(), "7".to_owned()),
        ("tags".to_owned(), "[\"a\",\"b\"]".to_owned()),
      ]
    );
  }
  fiber.dispose().await.unwrap();

  // 2. With wall clock denied (default) and small max_span_string_bytes (< 16):
  //    - zero timestamps map cleanly to None with duration_us == 0
  //    - valid 32-char trace_id and 16-char span_id / parent_span_id are NOT truncated.
  let small_spans: Arc<Mutex<Vec<WasmSpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let small_cb = Arc::clone(&small_spans);
  let small_obs = WasmPluginObserver::new().with_on_span(move |s| small_cb.lock().unwrap().push(s.clone()));
  let small_limits = WasmResourceLimits { max_span_string_bytes: 8, ..WasmResourceLimits::default() };
  let small_loader = permissive_loader(small_limits).with_allowed_provides(["small"]);
  let compiled_s = compile_bytes(&small_loader, "e2e-otel-small", wasm, CompileOptions::default()).await.unwrap();
  let (fiber_s, handle_s, _) = mount_compiled(
    &ctx,
    &small_loader,
    compiled_s,
    Inject::default(),
    None,
    WasmPluginConfig::from_value(&E2eCfg { service_name: "small", subscribe_topic: "", greeting: "ok" }).unwrap(),
    Some(small_obs),
  )
  .await;

  let payload_s = encode_postcard(&("very.long.span.name", "0123456789abcdef")).unwrap();
  handle_s.call_service("small", "emit_otel_span", payload_s).await.unwrap();
  {
    let recorded = small_spans.lock().unwrap();
    let host_span = recorded.iter().find(|s| s.name == "small.emit_otel_span").expect("host span");
    let guest_span = recorded.iter().find(|s| s.name == "very.lon").expect("truncated guest span name");
    assert_eq!(guest_span.start_time_unix_nanos, None, "denied wall clock zero timestamp must map to None");
    assert_eq!(guest_span.end_time_unix_nanos, None, "denied wall clock zero timestamp must map to None");
    assert_eq!(guest_span.duration_us, 0);
    assert_eq!(guest_span.trace_id.len(), 32, "valid 32-char trace_id must not be truncated under small max_span_string_bytes");
    assert_eq!(guest_span.trace_id, host_span.trace_id);
    assert_eq!(guest_span.span_id, "0123456789abcdef", "valid 16-char span_id must not be truncated under small max_span_string_bytes");
    assert_eq!(guest_span.parent_span_id.as_deref(), Some(host_span.span_id.as_str()));
    assert!(guest_span.attributes.iter().all(|(k, v)| k.len() <= 8 && v.len() <= 8));
  }
  fiber_s.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_otel_tracing_truncates_multibyte_json_attr_values_without_suffix_corruption() {
  use crate::common::{compile_bytes, mount_compiled};
  use cordis_core::Inject;
  use cordis_package_wasm::{CompileOptions, WasmPluginConfig, WasmPluginObserver, WasmSpanRecord};

  let mem = mem_mod_wat(2, 16384, r#"(data (i32.const 2048) "s")(data (i32.const 2064) "k")(data (i32.const 2080) "e")"#);
  let wat = format!(
    r#"(component
      (import "wasi:otel/tracing@0.2.0-rc.2" (instance $tr
        (type $dt-def (record (field "seconds" u64) (field "nanoseconds" u32)))
        (export "datetime" (type $dt (eq $dt-def)))
        (type $kv-def (record (field "key" string) (field "value" string)))
        (export "key-value" (type $kv (eq $kv-def)))
        (type $scope-def (record (field "name" string) (field "version" (option string)) (field "schema-url" (option string)) (field "attributes" (list $kv))))
        (export "instrumentation-scope" (type $scope (eq $scope-def)))
        (type $flags-def (flags "sampled"))
        (export "trace-flags" (type $flags (eq $flags-def)))
        (type $ctx-def (record (field "trace-id" string) (field "span-id" string) (field "trace-flags" $flags) (field "is-remote" bool) (field "trace-state" (list (tuple string string)))))
        (export "span-context" (type $ctx (eq $ctx-def)))
        (type $kind-def (enum "client" "server" "producer" "consumer" "internal"))
        (export "span-kind" (type $kind (eq $kind-def)))
        (type $ev-def (record (field "name" string) (field "time" $dt) (field "attributes" (list $kv))))
        (export "event" (type $ev (eq $ev-def)))
        (type $link-def (record (field "span-context" $ctx) (field "attributes" (list $kv))))
        (export "link" (type $link (eq $link-def)))
        (type $status-def (variant (case "unset") (case "ok") (case "error" string)))
        (export "status" (type $status (eq $status-def)))
        (type $sd-def (record
          (field "name" string) (field "span-context" $ctx) (field "parent-span-id" string) (field "span-kind" $kind)
          (field "start-time" $dt) (field "end-time" $dt) (field "attributes" (list $kv)) (field "events" (list $ev))
          (field "links" (list $link)) (field "status" $status) (field "instrumentation-scope" $scope)
          (field "dropped-attributes" u32) (field "dropped-events" u32) (field "dropped-links" u32)
        ))
        (export "span-data" (type $sd (eq $sd-def)))
        (export "on-end" (func (param "span-data" $sd)))
      ))
      (alias export $tr "on-end" (func $f-end))
      {mem}
      (core func $c-end (canon lower (func $f-end) (memory $memory) (realloc $realloc)))
      (core module $impl
        (import "env" "memory" (memory 2))
        (import "env" "on-end" (func $on-end (param i32)))
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          ;; key-value at 2112 (16 bytes): key="k", value=payload
          (i32.store (i32.const 2112) (i32.const 2064))
          (i32.store (i32.const 2116) (i32.const 1))
          (i32.store (i32.const 2120) (local.get $pp))
          (i32.store (i32.const 2124) (local.get $pl))
          ;; event at 2144 (32 bytes): name="e", time=0, attributes=[kv@2112]
          (memory.fill (i32.const 2144) (i32.const 0) (i32.const 32))
          (i32.store (i32.const 2144) (i32.const 2080))
          (i32.store (i32.const 2148) (i32.const 1))
          (i32.store (i32.const 2168) (i32.const 2112))
          (i32.store (i32.const 2172) (i32.const 1))
          ;; span-data at 1024 (168 bytes): name="s", attributes=[kv@2112], events=[ev@2144]
          (memory.fill (i32.const 1024) (i32.const 0) (i32.const 168))
          (i32.store (i32.const 1024) (i32.const 2048))
          (i32.store (i32.const 1028) (i32.const 1))
          (i32.store (i32.const 1104) (i32.const 2112))
          (i32.store (i32.const 1108) (i32.const 1))
          (i32.store (i32.const 1112) (i32.const 2144))
          (i32.store (i32.const 1116) (i32.const 1))
          (call $on-end (i32.const 1024))
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 0))
          (i32.store (i32.const 264) (i32.const 0))
          (i32.const 256)
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "on-end" (func $c-end))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let wasm = wat::parse_str(&wat).expect("parse otel attr truncation WAT");

  let ctx = Context::new();
  let spans: Arc<Mutex<Vec<WasmSpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let spans_cb = Arc::clone(&spans);
  let observer = WasmPluginObserver::new().with_on_span(move |span| spans_cb.lock().unwrap().push(span.clone()));
  let limits = WasmResourceLimits { max_span_string_bytes: 4, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits);
  let compiled = compile_bytes(&loader, "otel-attr-trunc-4", wasm.clone(), CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), Some(observer)).await;

  let cases: &[(&str, &str, &str)] = &[
    ("literal-utf8", "\"ab€z\"", "ab"),
    ("unicode-escape", "\"ab\\u20ACz\"", "ab"),
    ("surrogate-pair", "\"a\\uD83D\\uDE00z\"", "a"),
    ("bad-escape-after-trunc", "\"ab€\\q\"", "\"ab"),
    ("lone-surrogate-after-trunc", "\"ab€\\uD800\"", "\"ab"),
    ("unescaped-quote-after-trunc", "\"ab€\"x\"", "\"ab"),
    ("control-byte-after-trunc", "\"ab€\n\"", "\"ab"),
    ("trailing-backslash-after-trunc", "\"ab€\\\"", "\"ab"),
  ];
  for &(label, raw_attr, expected) in cases {
    spans.lock().unwrap().clear();
    handle.call_service("svc", label, raw_attr.as_bytes().to_vec()).await.unwrap();
    let recorded = spans.lock().unwrap();
    let guest_span = recorded.iter().find(|s| s.name == "s").expect("guest span");
    assert_eq!(guest_span.attributes, vec![("k".to_owned(), expected.to_owned())], "span attr mismatch for {label}");
    assert_eq!(guest_span.events.len(), 1, "expected 1 event for {label}");
    assert_eq!(guest_span.events[0].attributes, vec![("k".to_owned(), expected.to_owned())], "event attr mismatch for {label}");
  }
  fiber.dispose().await.unwrap();

  // When max_span_string_bytes is smaller than the first multi-byte char, valid JSON yields an empty prefix (not trailing ASCII).
  let tiny_spans: Arc<Mutex<Vec<WasmSpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let tiny_cb = Arc::clone(&tiny_spans);
  let tiny_obs = WasmPluginObserver::new().with_on_span(move |span| tiny_cb.lock().unwrap().push(span.clone()));
  let tiny_loader = permissive_loader(WasmResourceLimits { max_span_string_bytes: 2, ..WasmResourceLimits::default() });
  let compiled_tiny = compile_bytes(&tiny_loader, "otel-attr-trunc-2", wasm, CompileOptions::default()).await.unwrap();
  let (fiber_tiny, handle_tiny, _) = mount_compiled(&ctx, &tiny_loader, compiled_tiny, Inject::default(), None, WasmPluginConfig::default(), Some(tiny_obs)).await;

  for &(label, raw_attr, expected) in &[("leading-literal-utf8", "\"€z\"", ""), ("leading-unicode-escape", "\"\\u20ACz\"", ""), ("leading-malformed", "\"€\\q\"", "\"")] {
    tiny_spans.lock().unwrap().clear();
    handle_tiny.call_service("svc", label, raw_attr.as_bytes().to_vec()).await.unwrap();
    let recorded = tiny_spans.lock().unwrap();
    let guest_span = recorded.iter().find(|s| s.name == "s").expect("guest span");
    assert_eq!(guest_span.attributes, vec![("k".to_owned(), expected.to_owned())], "span attr mismatch for {label}");
    assert_eq!(guest_span.events[0].attributes, vec![("k".to_owned(), expected.to_owned())], "event attr mismatch for {label}");
  }
  fiber_tiny.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_otel_guest_root_span_oversize_json_and_metrics_logs() {
  use super::common::{compile_bytes, mount_compiled};
  use cordis_core::Inject;
  use cordis_package_wasm::{
    CompileOptions, WasmOtelLogRecord, WasmOtelMetricData, WasmOtelMetricRecord, WasmOtelMetricValue, WasmPluginConfig, WasmPluginObserver, WasmSpanRecord, WasmTraceContext, with_trace_context,
  };
  use std::sync::{Arc, Mutex};

  // Component importing wasi:otel/tracing, wasi:otel/metrics, and wasi:otel/logs @0.2.0-rc.2.
  // on-call(method = "root") emits a root span with distinct trace_id and empty parent_span_id, plus an oversize JSON attr (> 6 * max_span_string_bytes).
  // on-call(method = "child") emits a span sharing the active host trace_id with empty parent_span_id.
  // on-call(method = "metric") exports a Gauge metric via wasi:otel/metrics@0.2.0-rc.2.
  // on-call(method = "log") emits a log record via wasi:otel/logs@0.2.0-rc.2.
  let mem_mod = mem_mod_wat(
    2,
    16384,
    concat!(
      r#"(data (i32.const 1024) "root-span")"#, r#"(data (i32.const 1040) "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")"#, r#"(data (i32.const 1080) "1111111111111111")"#, r#"(data (i32.const 1100) "big")"#,
      r#"(data (i32.const 1120) "\"12345678901234567890123456789012345678901234567890123456789012345678901234567890\"")"#, r#"(data (i32.const 1220) "req_count")"#,
      r#"(data (i32.const 1240) "requests")"#, r#"(data (i32.const 1260) "1")"#, r#"(data (i32.const 1280) "my-scope")"#, r#"(data (i32.const 1300) "INFO")"#,
      r#"(data (i32.const 1310) "\"hello-otel-log\"")"#, r#"(data (i32.const 1340) "evt.boot")"#,
    ),
  );
  let wat = format!(
    r#"(component
      (import "wasi:clocks/wall-clock@0.2.0" (instance $wc
        (type $dt_def (record (field "seconds" u64) (field "nanoseconds" u32)))
        (export "datetime" (type $dt (eq $dt_def)))
      ))
      (alias export $wc "datetime" (type $dt))
      (import "wasi:otel/types@0.2.0-rc.2" (instance $otel_types
        (type $kv_def (record (field "key" string) (field "value" string)))
        (export "key-value" (type $kv (eq $kv_def)))
        (type $res_def (record (field "attributes" (list $kv)) (field "schema-url" (option string))))
        (export "resource" (type $res (eq $res_def)))
        (type $is_def (record (field "name" string) (field "version" (option string)) (field "schema-url" (option string)) (field "attributes" (list $kv))))
        (export "instrumentation-scope" (type $is (eq $is_def)))
      ))
      (alias export $otel_types "key-value" (type $kv))
      (alias export $otel_types "resource" (type $res))
      (alias export $otel_types "instrumentation-scope" (type $is))
      (import "wasi:otel/tracing@0.2.0-rc.2" (instance $otel_tracing
        (alias outer 1 $dt (type $tdt))
        (alias outer 1 $kv (type $tkv))
        (alias outer 1 $is (type $tis))
        (type $tf_def (flags "sampled"))
        (export "trace-flags" (type $tf (eq $tf_def)))
        (type $sc_def (record (field "trace-id" string) (field "span-id" string) (field "trace-flags" $tf) (field "is-remote" bool) (field "trace-state" (list (tuple string string)))))
        (export "span-context" (type $sc (eq $sc_def)))
        (type $sk_def (enum "client" "server" "producer" "consumer" "internal"))
        (export "span-kind" (type $sk (eq $sk_def)))
        (type $ev_def (record (field "name" string) (field "time" $tdt) (field "attributes" (list $tkv))))
        (export "event" (type $ev (eq $ev_def)))
        (type $lk_def (record (field "span-context" $sc) (field "attributes" (list $tkv))))
        (export "link" (type $lk (eq $lk_def)))
        (type $st_def (variant (case "unset") (case "ok") (case "error" string)))
        (export "status" (type $st (eq $st_def)))
        (type $sd_def (record
          (field "name" string) (field "span-context" $sc) (field "parent-span-id" string) (field "span-kind" $sk)
          (field "start-time" $tdt) (field "end-time" $tdt) (field "attributes" (list $tkv)) (field "events" (list $ev))
          (field "links" (list $lk)) (field "status" $st) (field "instrumentation-scope" $tis)
          (field "dropped-attributes" u32) (field "dropped-events" u32) (field "dropped-links" u32)))
        (export "span-data" (type $sd (eq $sd_def)))
        (export "on-end" (func (param "span-data" $sd)))
      ))
      (import "wasi:otel/metrics@0.2.0-rc.2" (instance $otel_metrics
        (alias outer 1 $dt (type $mdt))
        (alias outer 1 $kv (type $mkv))
        (alias outer 1 $res (type $mres))
        (alias outer 1 $is (type $mis))
        (type $temp_def (enum "cumulative" "delta" "low-memory"))
        (export "temporality" (type $temp (eq $temp_def)))
        (type $dv_def (variant (case "f64" f64) (case "s64" s64) (case "u64" u64)))
        (export "data-value" (type $dv (eq $dv_def)))
        (type $dp_def (record (field "attributes" (list $mkv)) (field "value" $dv)))
        (export "data-point" (type $dp (eq $dp_def)))
        (type $hdp_def (record (field "attributes" (list $mkv)) (field "count" u64) (field "bounds" (list f64)) (field "bucket-counts" (list u64)) (field "min" (option f64)) (field "max" (option f64)) (field "sum" f64)))
        (export "histogram-data-point" (type $hdp (eq $hdp_def)))
        (type $g_def (record (field "data-points" (list $dp)) (field "start-time" (option $mdt)) (field "time" $mdt)))
        (export "gauge" (type $g (eq $g_def)))
        (type $s_def (record (field "data-points" (list $dp)) (field "start-time" $mdt) (field "time" $mdt) (field "temporality" $temp) (field "is-monotonic" bool)))
        (export "sum" (type $s (eq $s_def)))
        (type $h_def (record (field "data-points" (list $hdp)) (field "start-time" $mdt) (field "time" $mdt) (field "temporality" $temp)))
        (export "histogram" (type $h (eq $h_def)))
        (type $md_def (variant (case "gauge" $g) (case "sum" $s) (case "histogram" $h)))
        (export "metric-data" (type $md (eq $md_def)))
        (type $m_def (record (field "name" string) (field "description" string) (field "unit" string) (field "data" $md)))
        (export "metric" (type $m (eq $m_def)))
        (type $sm_def (record (field "scope" $mis) (field "metrics" (list $m))))
        (export "scope-metrics" (type $sm (eq $sm_def)))
        (type $rm_def (record (field "resource" $mres) (field "scope-metrics" (list $sm))))
        (export "resource-metrics" (type $rm (eq $rm_def)))
        (export "export" (func (param "rm" $rm) (result (result (error string)))))
      ))
      (import "wasi:otel/logs@0.2.0-rc.2" (instance $otel_logs
        (alias outer 1 $dt (type $ldt))
        (alias outer 1 $kv (type $lkv))
        (alias outer 1 $res (type $lres))
        (alias outer 1 $is (type $lis))
        (type $lr_def (record
          (field "timestamp" (option $ldt)) (field "observed-timestamp" (option $ldt))
          (field "severity-text" (option string)) (field "severity-number" (option u8))
          (field "body" (option string)) (field "attributes" (option (list $lkv)))
          (field "event-name" (option string)) (field "resource" (option $lres))
          (field "instrumentation-scope" (option $lis))))
        (export "log-record" (type $lr (eq $lr_def)))
        (export "on-emit" (func (param "data" $lr)))
      ))
      {mem_mod}
      (alias export $otel_tracing "on-end" (func $on_end))
      (alias export $otel_metrics "export" (func $export_metrics))
      (alias export $otel_logs "on-emit" (func $on_emit))
      (core func $c_on_end (canon lower (func $on_end) (memory $memory)))
      (core func $c_export_metrics (canon lower (func $export_metrics) (memory $memory) (realloc $realloc)))
      (core func $c_on_emit (canon lower (func $on_emit) (memory $memory)))
      (core module $impl
        (import "env" "memory" (memory 2))
        (import "env" "on_end" (func $on_end (param i32)))
        (import "env" "export_metrics" (func $export_metrics (param i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "env" "on_emit" (func $on_emit (param i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-call") (param i32 i32) (param $m_ptr i32) (param $m_len i32) (param $p_ptr i32) (param $p_len i32) (result i32)
          ;; mode = first byte of method: 'r' = root span, 'c' = child span (trace_id in payload), 'm' = metric, 'l' = log
          (if (i32.eq (i32.load8_u (local.get $m_ptr)) (i32.const 114))
            (then
              ;; kv at 2000: ("big", "\"12345...80\"") -> 82 bytes
              (i32.store (i32.const 2000) (i32.const 1100)) (i32.store (i32.const 2004) (i32.const 3))
              (i32.store (i32.const 2008) (i32.const 1120)) (i32.store (i32.const 2012) (i32.const 82))
              ;; span-data at 2048 (zero-initialized memory)
              (i32.store (i32.const 2048) (i32.const 1024)) (i32.store (i32.const 2052) (i32.const 9)) ;; name
              (i32.store (i32.const 2056) (i32.const 1040)) (i32.store (i32.const 2060) (i32.const 32)) ;; trace-id = "aaa..."
              (i32.store (i32.const 2064) (i32.const 1080)) (i32.store (i32.const 2068) (i32.const 16)) ;; span-id
              ;; parent-span-id left empty (ptr=0, len=0) at offset 2088..2096
              ;; attributes at offset 2128 (start-time=48..64, end-time=64..80, attributes=80..88)
              (i32.store (i32.const 2128) (i32.const 2000)) (i32.store (i32.const 2132) (i32.const 1))
              (call $on_end (i32.const 2048))
            )
          )
          (if (i32.eq (i32.load8_u (local.get $m_ptr)) (i32.const 99))
            (then
              ;; child span: trace-id = payload (active host trace_id), empty parent-span-id
              (i32.store (i32.const 2304) (i32.const 1024)) (i32.store (i32.const 2308) (i32.const 9))
              (i32.store (i32.const 2312) (local.get $p_ptr)) (i32.store (i32.const 2316) (local.get $p_len))
              (i32.store (i32.const 2320) (i32.const 1080)) (i32.store (i32.const 2324) (i32.const 16))
              (call $on_end (i32.const 2304))
            )
          )
          (if (i32.eq (i32.load8_u (local.get $m_ptr)) (i32.const 109))
            (then
              ;; data-point at 2600: attributes=[], value=U64(42) (discriminant 2 at +8, u64 at +16)
              (i32.store (i32.const 2608) (i32.const 2))
              (i64.store (i32.const 2616) (i64.const 42))
              ;; metric at 2704 (8-byte aligned): name="req_count"(9), desc="requests"(8), unit="1"(1), data=Gauge(disc 0)
              (i32.store (i32.const 2704) (i32.const 1220)) (i32.store (i32.const 2708) (i32.const 9))
              (i32.store (i32.const 2712) (i32.const 1240)) (i32.store (i32.const 2716) (i32.const 8))
              (i32.store (i32.const 2720) (i32.const 1260)) (i32.store (i32.const 2724) (i32.const 1))
              ;; data variant at +24 (2728, 8-byte aligned): disc=0 (gauge)
              ;; gauge payload at +32 (2736): data-points=(2600, 1), start-time=None(0 at +8), time=(secs=10 at +32, nanos=5 at +40)
              (i32.store (i32.const 2736) (i32.const 2600)) (i32.store (i32.const 2740) (i32.const 1))
              (i64.store (i32.const 2768) (i64.const 10)) (i32.store (i32.const 2776) (i32.const 5))
              ;; scope-metrics at 2904: scope=(name="my-scope"(8), ... -> 40 bytes), metrics=(2704, 1) at +40
              (i32.store (i32.const 2904) (i32.const 1280)) (i32.store (i32.const 2908) (i32.const 8))
              (i32.store (i32.const 2944) (i32.const 2704)) (i32.store (i32.const 2948) (i32.const 1))
              ;; flattened resource-metrics: resource=(attrs=(0,0), schema=None(0,0,0)), scope-metrics=(2904, 1), retptr=3100
              (call $export_metrics (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 2904) (i32.const 1) (i32.const 3100))
            )
          )
          (if (i32.eq (i32.load8_u (local.get $m_ptr)) (i32.const 108))
            (then
              ;; log-record at 3200:
              ;; timestamp: option<datetime> (24B @ 0): Some(10, 5)
              (i32.store8 (i32.const 3200) (i32.const 1)) (i64.store (i32.const 3208) (i64.const 10)) (i32.store (i32.const 3216) (i32.const 5))
              ;; observed-timestamp: option<datetime> (24B @ 24): None
              ;; severity-text: option<string> (12B @ 48): Some("INFO")
              (i32.store8 (i32.const 3248) (i32.const 1)) (i32.store (i32.const 3252) (i32.const 1300)) (i32.store (i32.const 3256) (i32.const 4))
              ;; severity-number: option<u8> (2B @ 60, pad to 64): Some(9)
              (i32.store8 (i32.const 3260) (i32.const 1)) (i32.store8 (i32.const 3261) (i32.const 9))
              ;; body: option<string> (12B @ 64): Some("\"hello-otel-log\"")
              (i32.store8 (i32.const 3264) (i32.const 1)) (i32.store (i32.const 3268) (i32.const 1310)) (i32.store (i32.const 3272) (i32.const 16))
              ;; attributes: option<list<kv>> (12B @ 76): None
              ;; event-name: option<string> (12B @ 88): Some("evt.boot")
              (i32.store8 (i32.const 3288) (i32.const 1)) (i32.store (i32.const 3292) (i32.const 1340)) (i32.store (i32.const 3296) (i32.const 8))
              (call $on_emit (i32.const 3200))
            )
          )
          (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256))
        (func (export "dispose"))
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "on_end" (func $c_on_end))
        (export "export_metrics" (func $c_export_metrics))
        (export "on_emit" (func $c_on_emit))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let wasm = wat::parse_str(&wat).expect("parse wasi:otel metrics/logs/root-span WAT");
  let ctx = Context::new();
  let spans: Arc<Mutex<Vec<WasmSpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let metrics: Arc<Mutex<Vec<WasmOtelMetricRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let logs: Arc<Mutex<Vec<WasmOtelLogRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let (s_cb, m_cb, l_cb) = (Arc::clone(&spans), Arc::clone(&metrics), Arc::clone(&logs));
  let obs = WasmPluginObserver::new()
    .with_on_span(move |s| s_cb.lock().unwrap().push(s.clone()))
    .with_on_metric(move |m| m_cb.lock().unwrap().push(m.clone()))
    .with_on_log(move |l| l_cb.lock().unwrap().push(l.clone()));

  let loader = permissive_loader(WasmResourceLimits { max_span_string_bytes: 8, ..WasmResourceLimits::default() });
  let compiled = compile_bytes(&loader, "otel-all", wasm, CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), Some(obs)).await;

  let host_ctx = WasmTraceContext::parse_traceparent("00-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-2222222222222222-01").unwrap();

  // 1. Guest root span with distinct trace_id and empty parent_span_id must NOT inherit host parent_span_id.
  //    Also verifies bounded JSON oversize fast-truncation (80-byte JSON string truncated to max_span_string_bytes=8).
  with_trace_context(host_ctx.clone(), handle.call_service("svc", "root", Vec::new())).await.unwrap();
  {
    let recorded = spans.lock().unwrap();
    let root_span = recorded.iter().find(|s| s.trace_id == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").expect("root span");
    assert_eq!(root_span.parent_span_id, None, "guest root span in distinct trace must not be linked to host span");
    assert_eq!(root_span.attributes, vec![("big".to_owned(), "12345678".to_owned())], "oversize JSON attr must fast-truncate to 8 bytes");
  }

  // 2. Guest span in the SAME trace as host with empty parent_span_id IS linked to the active host call span_id.
  spans.lock().unwrap().clear();
  with_trace_context(host_ctx.clone(), handle.call_service("svc", "child", host_ctx.trace_id_hex().into_bytes())).await.unwrap();
  {
    let recorded = spans.lock().unwrap();
    let host_call_span = recorded.iter().find(|s| s.name == "svc.child" && s.trace_id == host_ctx.trace_id_hex()).expect("host call span");
    let child_span = recorded.iter().find(|s| s.span_id == "1111111111111111").expect("child span");
    assert_eq!(child_span.parent_span_id.as_deref(), Some(host_call_span.span_id.as_str()));
  }

  // 3. wasi:otel/metrics@0.2.0-rc.2 export reaches observer hook with bounded string lengths.
  handle.call_service("svc", "metric", Vec::new()).await.unwrap();
  {
    let recorded = metrics.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].name, "req_coun"); // truncated to max_span_string_bytes=8
    assert_eq!(recorded[0].scope_name, "my-scope");
    match &recorded[0].data {
      WasmOtelMetricData::Gauge(pts) => {
        assert_eq!(pts.len(), 1);
        assert_eq!(pts[0].value, WasmOtelMetricValue::U64(42));
      }
      other => panic!("expected Gauge metric, got: {other:?}"),
    }
  }

  // 4. wasi:otel/logs@0.2.0-rc.2 on-emit reaches observer hook with bounded string lengths and JSON body normalization.
  handle.call_service("svc", "log", Vec::new()).await.unwrap();
  {
    let recorded = logs.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].severity_number, Some(9));
    assert_eq!(recorded[0].severity_text.as_deref(), Some("INFO"));
    assert_eq!(recorded[0].body.as_deref(), Some("hello-ot")); // decoded JSON string truncated to 8 bytes
    assert_eq!(recorded[0].event_name.as_deref(), Some("evt.boot"));
  }

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_otel_metric_and_log_budgets_are_isolated_from_span_limits() {
  use super::common::{compile_bytes, mount_compiled};
  use cordis_core::Inject;
  use cordis_package_wasm::{CompileOptions, WasmOtelLogRecord, WasmOtelMetricData, WasmOtelMetricRecord, WasmOtelMetricValue, WasmPluginConfig, WasmPluginObserver, WasmSpanRecord};
  use std::sync::{Arc, Mutex};

  // 1. Verify WasmResourceLimits::clamp_to clamps all three new fields with min.
  let high = WasmResourceLimits { max_guest_metrics_per_invocation: 100, max_guest_logs_per_invocation: 100, max_metric_data_points: 32, ..WasmResourceLimits::default() };
  let ceiling = WasmResourceLimits { max_guest_metrics_per_invocation: 12, max_guest_logs_per_invocation: 8, max_metric_data_points: 4, ..WasmResourceLimits::default() };
  let clamped = high.clamp_to(&ceiling);
  assert_eq!(clamped.max_guest_metrics_per_invocation, 12);
  assert_eq!(clamped.max_guest_logs_per_invocation, 8);
  assert_eq!(clamped.max_metric_data_points, 4);
  let clamped_rev = ceiling.clamp_to(&high);
  assert_eq!(clamped_rev.max_guest_metrics_per_invocation, 12);
  assert_eq!(clamped_rev.max_guest_logs_per_invocation, 8);
  assert_eq!(clamped_rev.max_metric_data_points, 4);

  // Guest component that emits:
  //   's' -> 2 spans (each with 2 events)
  //   'm' -> 3 metric export calls (each gauge with 3 data points: 10, 20, 30)
  //   'l' -> 3 log records
  let mem_mod = mem_mod_wat(
    2,
    16384,
    concat!(
      r#"(data (i32.const 1024) "guest-span")"#, r#"(data (i32.const 1040) "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")"#, r#"(data (i32.const 1080) "1111111111111111")"#, r#"(data (i32.const 1100) "ev1")"#,
      r#"(data (i32.const 1110) "ev2")"#, r#"(data (i32.const 1220) "req_count")"#, r#"(data (i32.const 1240) "requests")"#, r#"(data (i32.const 1260) "1")"#, r#"(data (i32.const 1280) "my-scope")"#,
      r#"(data (i32.const 1300) "INFO")"#, r#"(data (i32.const 1310) "\"hello-log\"")"#, r#"(data (i32.const 1340) "evt.log")"#,
    ),
  );
  let wat = format!(
    r#"(component
      (import "wasi:clocks/wall-clock@0.2.0" (instance $wc
        (type $dt_def (record (field "seconds" u64) (field "nanoseconds" u32)))
        (export "datetime" (type $dt (eq $dt_def)))
      ))
      (alias export $wc "datetime" (type $dt))
      (import "wasi:otel/types@0.2.0-rc.2" (instance $otel_types
        (type $kv_def (record (field "key" string) (field "value" string)))
        (export "key-value" (type $kv (eq $kv_def)))
        (type $res_def (record (field "attributes" (list $kv)) (field "schema-url" (option string))))
        (export "resource" (type $res (eq $res_def)))
        (type $is_def (record (field "name" string) (field "version" (option string)) (field "schema-url" (option string)) (field "attributes" (list $kv))))
        (export "instrumentation-scope" (type $is (eq $is_def)))
      ))
      (alias export $otel_types "key-value" (type $kv))
      (alias export $otel_types "resource" (type $res))
      (alias export $otel_types "instrumentation-scope" (type $is))
      (import "wasi:otel/tracing@0.2.0-rc.2" (instance $otel_tracing
        (alias outer 1 $dt (type $tdt))
        (alias outer 1 $kv (type $tkv))
        (alias outer 1 $is (type $tis))
        (type $tf_def (flags "sampled"))
        (export "trace-flags" (type $tf (eq $tf_def)))
        (type $sc_def (record (field "trace-id" string) (field "span-id" string) (field "trace-flags" $tf) (field "is-remote" bool) (field "trace-state" (list (tuple string string)))))
        (export "span-context" (type $sc (eq $sc_def)))
        (type $sk_def (enum "client" "server" "producer" "consumer" "internal"))
        (export "span-kind" (type $sk (eq $sk_def)))
        (type $ev_def (record (field "name" string) (field "time" $tdt) (field "attributes" (list $tkv))))
        (export "event" (type $ev (eq $ev_def)))
        (type $lk_def (record (field "span-context" $sc) (field "attributes" (list $tkv))))
        (export "link" (type $lk (eq $lk_def)))
        (type $st_def (variant (case "unset") (case "ok") (case "error" string)))
        (export "status" (type $st (eq $st_def)))
        (type $sd_def (record
          (field "name" string) (field "span-context" $sc) (field "parent-span-id" string) (field "span-kind" $sk)
          (field "start-time" $tdt) (field "end-time" $tdt) (field "attributes" (list $tkv)) (field "events" (list $ev))
          (field "links" (list $lk)) (field "status" $st) (field "instrumentation-scope" $tis)
          (field "dropped-attributes" u32) (field "dropped-events" u32) (field "dropped-links" u32)))
        (export "span-data" (type $sd (eq $sd_def)))
        (export "on-end" (func (param "span-data" $sd)))
      ))
      (import "wasi:otel/metrics@0.2.0-rc.2" (instance $otel_metrics
        (alias outer 1 $dt (type $mdt))
        (alias outer 1 $kv (type $mkv))
        (alias outer 1 $res (type $mres))
        (alias outer 1 $is (type $mis))
        (type $temp_def (enum "cumulative" "delta" "low-memory"))
        (export "temporality" (type $temp (eq $temp_def)))
        (type $dv_def (variant (case "f64" f64) (case "s64" s64) (case "u64" u64)))
        (export "data-value" (type $dv (eq $dv_def)))
        (type $dp_def (record (field "attributes" (list $mkv)) (field "value" $dv)))
        (export "data-point" (type $dp (eq $dp_def)))
        (type $hdp_def (record (field "attributes" (list $mkv)) (field "count" u64) (field "bounds" (list f64)) (field "bucket-counts" (list u64)) (field "min" (option f64)) (field "max" (option f64)) (field "sum" f64)))
        (export "histogram-data-point" (type $hdp (eq $hdp_def)))
        (type $g_def (record (field "data-points" (list $dp)) (field "start-time" (option $mdt)) (field "time" $mdt)))
        (export "gauge" (type $g (eq $g_def)))
        (type $s_def (record (field "data-points" (list $dp)) (field "start-time" $mdt) (field "time" $mdt) (field "temporality" $temp) (field "is-monotonic" bool)))
        (export "sum" (type $s (eq $s_def)))
        (type $h_def (record (field "data-points" (list $hdp)) (field "start-time" $mdt) (field "time" $mdt) (field "temporality" $temp)))
        (export "histogram" (type $h (eq $h_def)))
        (type $md_def (variant (case "gauge" $g) (case "sum" $s) (case "histogram" $h)))
        (export "metric-data" (type $md (eq $md_def)))
        (type $m_def (record (field "name" string) (field "description" string) (field "unit" string) (field "data" $md)))
        (export "metric" (type $m (eq $m_def)))
        (type $sm_def (record (field "scope" $mis) (field "metrics" (list $m))))
        (export "scope-metrics" (type $sm (eq $sm_def)))
        (type $rm_def (record (field "resource" $mres) (field "scope-metrics" (list $sm))))
        (export "resource-metrics" (type $rm (eq $rm_def)))
        (export "export" (func (param "rm" $rm) (result (result (error string)))))
      ))
      (import "wasi:otel/logs@0.2.0-rc.2" (instance $otel_logs
        (alias outer 1 $dt (type $ldt))
        (alias outer 1 $kv (type $lkv))
        (alias outer 1 $res (type $lres))
        (alias outer 1 $is (type $lis))
        (type $lr_def (record
          (field "timestamp" (option $ldt)) (field "observed-timestamp" (option $ldt))
          (field "severity-text" (option string)) (field "severity-number" (option u8))
          (field "body" (option string)) (field "attributes" (option (list $lkv)))
          (field "event-name" (option string)) (field "resource" (option $lres))
          (field "instrumentation-scope" (option $lis))))
        (export "log-record" (type $lr (eq $lr_def)))
        (export "on-emit" (func (param "data" $lr)))
      ))
      {mem_mod}
      (alias export $otel_tracing "on-end" (func $on_end))
      (alias export $otel_metrics "export" (func $export_metrics))
      (alias export $otel_logs "on-emit" (func $on_emit))
      (core func $c_on_end (canon lower (func $on_end) (memory $memory)))
      (core func $c_export_metrics (canon lower (func $export_metrics) (memory $memory) (realloc $realloc)))
      (core func $c_on_emit (canon lower (func $on_emit) (memory $memory)))
      (core module $impl
        (import "env" "memory" (memory 2))
        (import "env" "on_end" (func $on_end (param i32)))
        (import "env" "export_metrics" (func $export_metrics (param i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "env" "on_emit" (func $on_emit (param i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-call") (param i32 i32) (param $m_ptr i32) (param $m_len i32) (param $p_ptr i32) (param $p_len i32) (result i32)
          (if (i32.eq (i32.load8_u (local.get $m_ptr)) (i32.const 115))
            (then
              ;; 2 events at 2400 (32 bytes each): ev1, ev2
              (i32.store (i32.const 2400) (i32.const 1100)) (i32.store (i32.const 2404) (i32.const 3))
              (i32.store (i32.const 2432) (i32.const 1110)) (i32.store (i32.const 2436) (i32.const 3))
              ;; span-data at 2048: name="guest-span"(10), trace-id, span-id, events=(2400, 2) at +88 (2136)
              (i32.store (i32.const 2048) (i32.const 1024)) (i32.store (i32.const 2052) (i32.const 10))
              (i32.store (i32.const 2056) (i32.const 1040)) (i32.store (i32.const 2060) (i32.const 32))
              (i32.store (i32.const 2064) (i32.const 1080)) (i32.store (i32.const 2068) (i32.const 16))
              (i32.store (i32.const 2136) (i32.const 2400)) (i32.store (i32.const 2140) (i32.const 2))
              (call $on_end (i32.const 2048))
              (call $on_end (i32.const 2048))
            )
          )
          (if (i32.eq (i32.load8_u (local.get $m_ptr)) (i32.const 109))
            (then
              ;; 3 data-points at 2600 (24 bytes each): U64(10), U64(20), U64(30)
              (i32.store (i32.const 2608) (i32.const 2)) (i64.store (i32.const 2616) (i64.const 10))
              (i32.store (i32.const 2632) (i32.const 2)) (i64.store (i32.const 2640) (i64.const 20))
              (i32.store (i32.const 2656) (i32.const 2)) (i64.store (i32.const 2664) (i64.const 30))
              ;; metric at 2704: gauge with 3 data points
              (i32.store (i32.const 2704) (i32.const 1220)) (i32.store (i32.const 2708) (i32.const 9))
              (i32.store (i32.const 2712) (i32.const 1240)) (i32.store (i32.const 2716) (i32.const 8))
              (i32.store (i32.const 2720) (i32.const 1260)) (i32.store (i32.const 2724) (i32.const 1))
              (i32.store (i32.const 2736) (i32.const 2600)) (i32.store (i32.const 2740) (i32.const 3))
              (i64.store (i32.const 2768) (i64.const 10)) (i32.store (i32.const 2776) (i32.const 5))
              ;; scope-metrics at 2904
              (i32.store (i32.const 2904) (i32.const 1280)) (i32.store (i32.const 2908) (i32.const 8))
              (i32.store (i32.const 2944) (i32.const 2704)) (i32.store (i32.const 2948) (i32.const 1))
              (call $export_metrics (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 2904) (i32.const 1) (i32.const 3100))
              (call $export_metrics (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 2904) (i32.const 1) (i32.const 3100))
              (call $export_metrics (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 2904) (i32.const 1) (i32.const 3100))
            )
          )
          (if (i32.eq (i32.load8_u (local.get $m_ptr)) (i32.const 108))
            (then
              ;; log-record at 3200
              (i32.store8 (i32.const 3200) (i32.const 1)) (i64.store (i32.const 3208) (i64.const 10)) (i32.store (i32.const 3216) (i32.const 5))
              (i32.store8 (i32.const 3248) (i32.const 1)) (i32.store (i32.const 3252) (i32.const 1300)) (i32.store (i32.const 3256) (i32.const 4))
              (i32.store8 (i32.const 3260) (i32.const 1)) (i32.store8 (i32.const 3261) (i32.const 9))
              (i32.store8 (i32.const 3264) (i32.const 1)) (i32.store (i32.const 3268) (i32.const 1310)) (i32.store (i32.const 3272) (i32.const 11))
              (i32.store8 (i32.const 3288) (i32.const 1)) (i32.store (i32.const 3292) (i32.const 1340)) (i32.store (i32.const 3296) (i32.const 7))
              (call $on_emit (i32.const 3200))
              (call $on_emit (i32.const 3200))
              (call $on_emit (i32.const 3200))
            )
          )
          (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256))
        (func (export "dispose"))
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "on_end" (func $c_on_end))
        (export "export_metrics" (func $c_export_metrics))
        (export "on_emit" (func $c_on_emit))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let wasm = wat::parse_str(&wat).expect("parse wasi:otel budget isolation WAT");

  async fn run_case(wasm: Vec<u8>, name: &str, limits: WasmResourceLimits) -> (Vec<WasmSpanRecord>, Vec<WasmOtelMetricRecord>, Vec<WasmOtelLogRecord>) {
    let ctx = Context::new();
    let spans: Arc<Mutex<Vec<WasmSpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let metrics: Arc<Mutex<Vec<WasmOtelMetricRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let logs: Arc<Mutex<Vec<WasmOtelLogRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let (s_cb, m_cb, l_cb) = (Arc::clone(&spans), Arc::clone(&metrics), Arc::clone(&logs));
    let obs = WasmPluginObserver::new()
      .with_on_span(move |s| s_cb.lock().unwrap().push(s.clone()))
      .with_on_metric(move |m| m_cb.lock().unwrap().push(m.clone()))
      .with_on_log(move |l| l_cb.lock().unwrap().push(l.clone()));
    let loader = permissive_loader(limits);
    let compiled = compile_bytes(&loader, name, wasm, CompileOptions::default()).await.unwrap();
    let (fiber, handle, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), Some(obs)).await;
    handle.call_service("svc", "span", Vec::new()).await.unwrap();
    handle.call_service("svc", "metric", Vec::new()).await.unwrap();
    handle.call_service("svc", "log", Vec::new()).await.unwrap();
    fiber.dispose().await.unwrap();
    let guest_spans = spans.lock().unwrap().iter().filter(|s| s.name == "guest-span").cloned().collect();
    let out_metrics = metrics.lock().unwrap().clone();
    let out_logs = logs.lock().unwrap().clone();
    (guest_spans, out_metrics, out_logs)
  }

  // Case A: zero span limits must NOT throttle metrics, metric data points, or logs.
  let (spans_a, metrics_a, logs_a) = run_case(wasm.clone(), "otel-iso-a", WasmResourceLimits { max_guest_spans_per_invocation: 0, max_span_events: 0, ..WasmResourceLimits::default() }).await;
  assert_eq!(spans_a.len(), 0, "max_guest_spans_per_invocation=0 must drop guest spans");
  assert_eq!(metrics_a.len(), 3, "zero span budget must not throttle metrics");
  for m in &metrics_a {
    match &m.data {
      WasmOtelMetricData::Gauge(pts) => assert_eq!(pts.len(), 3, "max_span_events=0 must not throttle metric data points"),
      other => panic!("expected Gauge, got {other:?}"),
    }
  }
  assert_eq!(logs_a.len(), 3, "zero span budget must not throttle logs");

  // Case B: independent non-zero caps on metrics, metric data points, and logs must not throttle spans.
  let (spans_b, metrics_b, logs_b) =
    run_case(wasm.clone(), "otel-iso-b", WasmResourceLimits { max_guest_metrics_per_invocation: 2, max_metric_data_points: 1, max_guest_logs_per_invocation: 2, ..WasmResourceLimits::default() })
      .await;
  assert_eq!(spans_b.len(), 2, "metric/log caps must not throttle guest spans");
  assert!(spans_b.iter().all(|s| s.events.len() == 2), "max_metric_data_points must not throttle span events");
  assert_eq!(metrics_b.len(), 2, "max_guest_metrics_per_invocation=2 must cap metrics");
  for m in &metrics_b {
    match &m.data {
      WasmOtelMetricData::Gauge(pts) => {
        assert_eq!(pts.len(), 1, "max_metric_data_points=1 must cap data points");
        assert_eq!(pts[0].value, WasmOtelMetricValue::U64(10));
      }
      other => panic!("expected Gauge, got {other:?}"),
    }
  }
  assert_eq!(logs_b.len(), 2, "max_guest_logs_per_invocation=2 must cap logs");

  // Case C: zero metric/log/data-point budgets drop cleanly without trapping.
  let (spans_c, metrics_c, logs_c) =
    run_case(wasm.clone(), "otel-iso-c", WasmResourceLimits { max_guest_metrics_per_invocation: 0, max_guest_logs_per_invocation: 0, max_metric_data_points: 0, ..WasmResourceLimits::default() })
      .await;
  assert_eq!(spans_c.len(), 2);
  assert_eq!(metrics_c.len(), 0, "max_guest_metrics_per_invocation=0 must drop metrics cleanly");
  assert_eq!(logs_c.len(), 0, "max_guest_logs_per_invocation=0 must drop logs cleanly");

  // Case D: zero max_metric_data_points alone emits metrics with 0 data points without trapping.
  let (_, metrics_d, _) = run_case(wasm, "otel-iso-d", WasmResourceLimits { max_metric_data_points: 0, ..WasmResourceLimits::default() }).await;
  assert_eq!(metrics_d.len(), 3);
  for m in &metrics_d {
    match &m.data {
      WasmOtelMetricData::Gauge(pts) => assert_eq!(pts.len(), 0, "max_metric_data_points=0 must drop data points cleanly"),
      other => panic!("expected Gauge, got {other:?}"),
    }
  }
}
