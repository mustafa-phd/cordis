//! Real compiled `wasmcloud:secrets/{store,reveal}@0.1.0-draft` component integration tests.
use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, default_loader, mem_mod_wat, mount_loaded, permissive_loader};
use cordis_core::Context;
use cordis_package_wasm::{
  ComponentOptions, SecretValue, SecretsBackend, SecretsError, SecretsFuture, SecretsStore, VariablesStore, WasmPluginManifest, WasmPluginObserver, WasmResourceLimits, WasmRpcCallerContext,
  decl_wasm_manifest_schema, diff_manifest_capabilities, infer_capability_for_wit_interface, inspect_wasm_component, manifest_canonical_digest,
};
use std::{
  collections::HashMap,
  sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
};

struct CountingVaultBackend {
  entries: HashMap<(String, Option<String>), SecretValue>,
  calls: AtomicUsize,
}

impl CountingVaultBackend {
  fn new(entries: impl IntoIterator<Item = ((&'static str, Option<&'static str>), SecretValue)>) -> Arc<Self> {
    Arc::new(Self { entries: entries.into_iter().map(|((k, f), v)| ((k.to_owned(), f.map(str::to_owned)), v)).collect(), calls: AtomicUsize::new(0) })
  }

  fn call_count(&self) -> usize {
    self.calls.load(Ordering::Acquire)
  }
}

impl SecretsBackend for CountingVaultBackend {
  fn get<'a>(&'a self, _caller: &'a WasmRpcCallerContext, key: &'a str, field: Option<&'a str>) -> SecretsFuture<'a, SecretValue> {
    self.calls.fetch_add(1, Ordering::AcqRel);
    let key = key.to_owned();
    let field = field.map(str::to_owned);
    Box::pin(async move {
      if key == "io_error_key" {
        return Err(SecretsError::Io("vault connection refused".to_owned()));
      }
      self.entries.get(&(key, field)).cloned().ok_or(SecretsError::NotFound)
    })
  }
}

/// Builds a `cordis:plugin/guest@1.0.0` component importing `wasmcloud:secrets/store@0.1.0-draft`,
/// `wasmcloud:secrets/reveal@0.1.0-draft`, and `wasi:config/store@0.2.0-rc.1`.
///
/// `on-call` methods:
/// - `"get"` (len 3): calls `store.get(payload)`, `reveal(h)`, `drop(h)` -> `[0, kind, bytes..]` on Ok, `[1, err_tag, msg..]` on Err
/// - `"get_only"` (len 8): calls `store.get(payload)`, `drop(h)` without revealing -> `[0]` on Ok, `[1, err_tag, msg..]` on Err
/// - `"opaque"` (len 6): payload = `key\0field` (or `key` with no NUL -> `None`); calls `store.get-opaque(key, field)`, `reveal(h)`, `drop(h)` -> `[0, kind, bytes..]` or `[1, err_tag, msg..]`
/// - `"leak"` (len 4): payload = `[count, key..]`; calls `store.get(key)` `count` times WITHOUT dropping -> `[opened, err_tag, msg..]`
/// - `"loop_drop"` (len 9): payload = `[count, key..]`; calls `store.get(key)` + `drop(h)` `count` times in one call -> `[0]` on Ok, `[1, err_tag, msg..]` on Err
/// - `"cfg_all"` (len 7): calls `wasi:config/store.get-all()` -> `[0, count, (klen, k.., vlen, v..)...]` on Ok, `[1, msg..]` on Err
fn build_wasi_secrets_component() -> Vec<u8> {
  let mem = mem_mod_wat(2, 16384, "");
  let wat = format!(
    r#"(component
      (import "wasmcloud:secrets/store@0.1.0-draft" (instance $sec-store
        (type $sv-def (variant (case "string" string) (case "binary" (list u8))))
        (export "secret-value" (type $sv (eq $sv-def)))
        (type $se-def (variant (case "upstream" string) (case "io" string) (case "not-found")))
        (export "secrets-error" (type $se (eq $se-def)))
        (export "secret" (type $secret (sub resource)))
        (export "get" (func (param "key" string) (result (result (own $secret) (error $se)))))
        (export "get-opaque" (func (param "key" string) (param "field" (option string)) (result (result (own $secret) (error $se)))))
      ))
      (alias export $sec-store "secret" (type $secret-ty))
      (alias export $sec-store "secret-value" (type $sv-ty))
      (import "wasmcloud:secrets/reveal@0.1.0-draft" (instance $sec-reveal
        (export "secret" (type $r-secret (eq $secret-ty)))
        (export "secret-value" (type $r-sv (eq $sv-ty)))
        (export "reveal" (func (param "s" (borrow $r-secret)) (result $r-sv)))
      ))
      (import "wasi:config/store@0.2.0-rc.1" (instance $cfg
        (type $cfg-err-def (variant (case "upstream" string) (case "io" string)))
        (export "error" (type $cfg-err (eq $cfg-err-def)))
        (export "get-all" (func (result (result (list (tuple string string)) (error $cfg-err)))))
      ))
      (alias export $sec-store "get" (func $sec-get))
      (alias export $sec-store "get-opaque" (func $sec-get-opaque))
      (alias export $sec-reveal "reveal" (func $sec-reveal-fn))
      (alias export $cfg "get-all" (func $cfg-get-all))
      {mem}
      (core func $c-get (canon lower (func $sec-get) (memory $memory) (realloc $realloc)))
      (core func $c-get-opaque (canon lower (func $sec-get-opaque) (memory $memory) (realloc $realloc)))
      (core func $c-reveal (canon lower (func $sec-reveal-fn) (memory $memory) (realloc $realloc)))
      (core func $c-drop (canon resource.drop $secret-ty))
      (core func $c-cfg-all (canon lower (func $cfg-get-all) (memory $memory) (realloc $realloc)))
      (core module $impl
        (import "env" "memory" (memory 2))
        (import "env" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
        (import "env" "sec-get" (func $sec-get (param i32 i32 i32)))
        (import "env" "sec-get-opaque" (func $sec-get-opaque (param i32 i32 i32 i32 i32 i32)))
        (import "env" "sec-reveal" (func $sec-reveal (param i32 i32)))
        (import "env" "sec-drop" (func $sec-drop (param i32)))
        (import "env" "cfg-all" (func $cfg-all (param i32)))
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        (func $ret-bytes (param $ptr i32) (param $len i32) (result i32)
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (local.get $ptr))
          (i32.store (i32.const 264) (local.get $len))
          (i32.const 256)
        )
        (func $format-sec-err (result i32)
          (local $etag i32) (local $p i32) (local $l i32) (local $out i32)
          (local.set $etag (i32.load8_u (i32.const 516)))
          (if (i32.eq (local.get $etag) (i32.const 2)) (then
            (i32.store8 (i32.const 1024) (i32.const 1))
            (i32.store8 (i32.const 1025) (i32.const 2))
            (return (call $ret-bytes (i32.const 1024) (i32.const 2)))
          ))
          (local.set $p (i32.load (i32.const 520)))
          (local.set $l (i32.load (i32.const 524)))
          (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $l) (i32.const 2))))
          (i32.store8 (local.get $out) (i32.const 1))
          (i32.store8 (i32.add (local.get $out) (i32.const 1)) (local.get $etag))
          (memory.copy (i32.add (local.get $out) (i32.const 2)) (local.get $p) (local.get $l))
          (call $ret-bytes (local.get $out) (i32.add (local.get $l) (i32.const 2)))
        )
        (func $reveal-and-drop (param $h i32) (result i32)
          (local $kind i32) (local $p i32) (local $l i32) (local $out i32)
          (call $sec-reveal (local.get $h) (i32.const 640))
          (call $sec-drop (local.get $h))
          (local.set $kind (i32.load8_u (i32.const 640)))
          (local.set $p (i32.load (i32.const 644)))
          (local.set $l (i32.load (i32.const 648)))
          (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $l) (i32.const 2))))
          (i32.store8 (local.get $out) (i32.const 0))
          (i32.store8 (i32.add (local.get $out) (i32.const 1)) (local.get $kind))
          (memory.copy (i32.add (local.get $out) (i32.const 2)) (local.get $p) (local.get $l))
          (call $ret-bytes (local.get $out) (i32.add (local.get $l) (i32.const 2)))
        )
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $h i32) (local $i i32) (local $sep i32) (local $p i32) (local $n i32) (local $pos i32) (local $out i32)
          (local $kp i32) (local $kl i32) (local $vp i32) (local $vl i32)
          ;; "get" (len 3)
          (if (i32.eq (local.get $ml) (i32.const 3)) (then
            (call $sec-get (local.get $pp) (local.get $pl) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (return (call $format-sec-err))))
            (return (call $reveal-and-drop (i32.load (i32.const 516))))
          ))
          ;; "leak" (len 4): payload = [count, key..]
          (if (i32.eq (local.get $ml) (i32.const 4)) (then
            (local.set $n (i32.load8_u (local.get $pp)))
            (local.set $i (i32.const 0))
            (block $lk_done (loop $lk_lp
              (br_if $lk_done (i32.ge_u (local.get $i) (local.get $n)))
              (call $sec-get (i32.add (local.get $pp) (i32.const 1)) (i32.sub (local.get $pl) (i32.const 1)) (i32.const 512))
              (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
                (local.set $p (i32.load (i32.const 520)))
                (local.set $vl (i32.load (i32.const 524)))
                (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $vl) (i32.const 2))))
                (i32.store8 (local.get $out) (local.get $i))
                (i32.store8 (i32.add (local.get $out) (i32.const 1)) (i32.load8_u (i32.const 516)))
                (memory.copy (i32.add (local.get $out) (i32.const 2)) (local.get $p) (local.get $vl))
                (return (call $ret-bytes (local.get $out) (i32.add (local.get $vl) (i32.const 2))))
              ))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $lk_lp)
            ))
            (i32.store8 (i32.const 1024) (local.get $i))
            (return (call $ret-bytes (i32.const 1024) (i32.const 1)))
          ))
          ;; "loop_drop" (len 9): payload = [count, key..]
          (if (i32.eq (local.get $ml) (i32.const 9)) (then
            (local.set $n (i32.load8_u (local.get $pp)))
            (local.set $i (i32.const 0))
            (block $ld_done (loop $ld_lp
              (br_if $ld_done (i32.ge_u (local.get $i) (local.get $n)))
              (call $sec-get (i32.add (local.get $pp) (i32.const 1)) (i32.sub (local.get $pl) (i32.const 1)) (i32.const 512))
              (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (return (call $format-sec-err))))
              (call $sec-drop (i32.load (i32.const 516)))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $ld_lp)
            ))
            (i32.store8 (i32.const 1024) (i32.const 0))
            (return (call $ret-bytes (i32.const 1024) (i32.const 1)))
          ))
          ;; "opaque" (len 6)
          (if (i32.eq (local.get $ml) (i32.const 6)) (then
            (local.set $sep (i32.const -1))
            (local.set $i (i32.const 0))
            (block $find_done (loop $find_lp
              (br_if $find_done (i32.ge_u (local.get $i) (local.get $pl)))
              (if (i32.eqz (i32.load8_u (i32.add (local.get $pp) (local.get $i)))) (then
                (local.set $sep (local.get $i))
                (br $find_done)
              ))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $find_lp)
            ))
            (if (i32.lt_s (local.get $sep) (i32.const 0))
              (then (call $sec-get-opaque (local.get $pp) (local.get $pl) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 512)))
              (else (call $sec-get-opaque
                (local.get $pp) (local.get $sep)
                (i32.const 1) (i32.add (local.get $pp) (i32.add (local.get $sep) (i32.const 1)))
                (i32.sub (local.get $pl) (i32.add (local.get $sep) (i32.const 1)))
                (i32.const 512)
              ))
            )
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (return (call $format-sec-err))))
            (return (call $reveal-and-drop (i32.load (i32.const 516))))
          ))
          ;; "get_only" (len 8)
          (if (i32.eq (local.get $ml) (i32.const 8)) (then
            (call $sec-get (local.get $pp) (local.get $pl) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (return (call $format-sec-err))))
            (call $sec-drop (i32.load (i32.const 516)))
            (i32.store8 (i32.const 1024) (i32.const 0))
            (return (call $ret-bytes (i32.const 1024) (i32.const 1)))
          ))
          ;; "cfg_all" (len 7)
          (call $cfg-all (i32.const 512))
          (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
            (local.set $p (i32.load (i32.const 520)))
            (local.set $n (i32.load (i32.const 524)))
            (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $n) (i32.const 1))))
            (i32.store8 (local.get $out) (i32.const 1))
            (memory.copy (i32.add (local.get $out) (i32.const 1)) (local.get $p) (local.get $n))
            (return (call $ret-bytes (local.get $out) (i32.add (local.get $n) (i32.const 1))))
          ))
          (local.set $p (i32.load (i32.const 516)))
          (local.set $n (i32.load (i32.const 520)))
          (local.set $out (i32.const 2048))
          (i32.store8 (local.get $out) (i32.const 0))
          (i32.store8 (i32.add (local.get $out) (i32.const 1)) (local.get $n))
          (local.set $pos (i32.add (local.get $out) (i32.const 2)))
          (local.set $i (i32.const 0))
          (block $done (loop $lp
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
          ))
          (call $ret-bytes (local.get $out) (i32.sub (local.get $pos) (local.get $out)))
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "realloc" (func $realloc))
        (export "sec-get" (func $c-get))
        (export "sec-get-opaque" (func $c-get-opaque))
        (export "sec-reveal" (func $c-reveal))
        (export "sec-drop" (func $c-drop))
        (export "cfg-all" (func $c-cfg-all))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  wat::parse_str(&wat).expect("parse wasmcloud:secrets component WAT")
}

fn parse_cfg_all(res: &[u8]) -> Vec<(String, String)> {
  assert_eq!(res[0], 0, "expected Ok from cfg_all, got {:?}", String::from_utf8_lossy(&res[1..]));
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
  pairs
}

#[tokio::test]
async fn wasi_secrets_string_binary_opaque_backend_and_config_isolation() {
  let backend = CountingVaultBackend::new([(("vault_token", None), SecretValue::string("vlt-secret-xyz")), (("vault_cert", Some("der")), SecretValue::binary(vec![0xDE, 0xAD, 0xBE, 0xEF]))]);
  let secrets = SecretsStore::new().with_backend(Arc::clone(&backend) as Arc<dyn SecretsBackend>);
  secrets.set_string("api_key", "sk-live-12345");
  secrets.set_binary("hmac_key", vec![0x01, 0x02, 0xFF, 0x00, 0x42]);
  secrets.set_opaque_field("db_creds", "password", SecretValue::string("pg-s3cr3t"));

  let vars = VariablesStore::new();
  vars.set("app_env", "production");
  vars.set("region", "us-west-2");

  let loader = default_loader()
    .with_variables_store(vars)
    .with_secrets_store(secrets)
    .with_allowed_variables(["app_env", "region"])
    .with_allowed_secrets(["api_key", "hmac_key", "db_creds", "vault_token", "vault_cert", "missing_key", "io_error_key"])
    .with_allowed_secret_reveals(["api_key", "hmac_key", "db_creds", "vault_token", "vault_cert"]);

  let ctx = Context::new();
  let (fiber, handle) = mount_loaded(&ctx, &loader, "secrets-plugin", build_wasi_secrets_component()).await.expect("mount secrets plugin");

  // 1. In-memory string secret via get + reveal
  let res = handle.call_service("s", "get", b"api_key".to_vec()).await.unwrap();
  assert_eq!(&res[..2], &[0, 0], "expected Ok(SecretValue::String)");
  assert_eq!(&res[2..], b"sk-live-12345");

  // 2. In-memory binary secret via get + reveal
  let res = handle.call_service("s", "get", b"hmac_key".to_vec()).await.unwrap();
  assert_eq!(&res[..2], &[0, 1], "expected Ok(SecretValue::Binary)");
  assert_eq!(&res[2..], &[0x01, 0x02, 0xFF, 0x00, 0x42]);

  // 3. In-memory opaque field secret via get-opaque + reveal
  let res = handle.call_service("s", "opaque", b"db_creds\0password".to_vec()).await.unwrap();
  assert_eq!(&res[..2], &[0, 0], "expected Ok(SecretValue::String) for opaque field");
  assert_eq!(&res[2..], b"pg-s3cr3t");

  // In-memory hits must not invoke external SecretsBackend
  assert_eq!(backend.call_count(), 0);

  // 4. Async SecretsBackend fallback for string & binary opaque field
  let res = handle.call_service("s", "get", b"vault_token".to_vec()).await.unwrap();
  assert_eq!(&res[..2], &[0, 0]);
  assert_eq!(&res[2..], b"vlt-secret-xyz");

  let res = handle.call_service("s", "opaque", b"vault_cert\0der".to_vec()).await.unwrap();
  assert_eq!(&res[..2], &[0, 1]);
  assert_eq!(&res[2..], &[0xDE, 0xAD, 0xBE, 0xEF]);

  // 5. NotFound & Io errors from backend
  let res = handle.call_service("s", "get", b"missing_key".to_vec()).await.unwrap();
  assert_eq!(res, vec![1, 2], "expected Err(SecretsError::NotFound)");

  let res = handle.call_service("s", "get", b"io_error_key".to_vec()).await.unwrap();
  assert_eq!(&res[..2], &[1, 1], "expected Err(SecretsError::Io)");
  assert!(String::from_utf8_lossy(&res[2..]).contains("vault connection refused"));
  assert_eq!(backend.call_count(), 4);

  // 6. wasi:config/store.get-all returns ONLY allowed_variables and NEVER includes any SecretsStore entry
  let cfg_res = handle.call_service("s", "cfg_all", Vec::new()).await.unwrap();
  let pairs = parse_cfg_all(&cfg_res);
  assert_eq!(pairs, vec![("app_env".to_owned(), "production".to_owned()), ("region".to_owned(), "us-west-2".to_owned())]);

  let _ = fiber.dispose().await;
}

#[tokio::test]
async fn wasi_secrets_capability_denial_blocks_before_backend_and_fails_closed_without_store() {
  let backend = CountingVaultBackend::new([(("forbidden_key", None), SecretValue::string("must-not-be-fetched"))]);
  let secrets = SecretsStore::from_backend(Arc::clone(&backend) as Arc<dyn SecretsBackend>);

  let loader = default_loader().with_secrets_store(secrets).with_allowed_secrets(["allowed_only"]);
  let ctx = Context::new();
  let (fiber, handle) = mount_loaded(&ctx, &loader, "cap-plugin", build_wasi_secrets_component()).await.expect("mount");

  let res = handle.call_service("s", "get", b"forbidden_key".to_vec()).await.unwrap();
  assert_eq!(&res[..2], &[1, 0], "expected Err(SecretsError::Upstream) on capability denial");
  let msg = String::from_utf8_lossy(&res[2..]);
  assert!(msg.contains("capability denied"), "unexpected denial error: {msg}");
  assert!(msg.contains("allowed_secrets"), "expected allowed_secrets hint: {msg}");
  assert!(!msg.contains("must-not-be-fetched"), "secret bytes must never appear in error messages");
  assert_eq!(backend.call_count(), 0, "capability denial must reject before reaching SecretsBackend");

  let res_opaque = handle.call_service("s", "opaque", b"forbidden_key\0field".to_vec()).await.unwrap();
  assert_eq!(&res_opaque[..2], &[1, 0]);
  assert_eq!(backend.call_count(), 0, "get-opaque denial must reject before reaching SecretsBackend");
  let _ = fiber.dispose().await;

  // Fail closed when no SecretsStore is attached
  let loader_no_store = default_loader().with_allowed_secrets(["api_key"]);
  let ctx2 = Context::new();
  let (fiber2, handle2) = mount_loaded(&ctx2, &loader_no_store, "no-store-plugin", build_wasi_secrets_component()).await.expect("mount");
  let res_no_store = handle2.call_service("s", "get", b"api_key".to_vec()).await.unwrap();
  assert_eq!(&res_no_store[..2], &[1, 1], "expected Err(SecretsError::Io) when no store attached");
  assert!(String::from_utf8_lossy(&res_no_store[2..]).contains("not attached"));
  let _ = fiber2.dispose().await;
}

#[tokio::test]
async fn wasi_secrets_observer_audit_hook_records_plugin_and_key_without_secret_bytes() {
  let secrets = SecretsStore::new();
  secrets.set_string("stripe_secret", "sk_live_never_in_audit_hook");
  secrets.set_binary("signing_seed", vec![0xAA, 0xBB, 0xCC]);

  let audit_log: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
  let log_clone = Arc::clone(&audit_log);
  let observer = WasmPluginObserver::new().with_on_secret_reveal(move |plugin, key| {
    log_clone.lock().unwrap().push((plugin.to_owned(), key.to_owned()));
  });

  let manifest = WasmPluginManifest::new("billing-plugin").with_allowed_secrets(["stripe_secret", "signing_seed"]).with_allowed_secret_reveals(["stripe_secret", "signing_seed"]);
  let loader = default_loader().with_secrets_store(secrets).with_allowed_secrets(["stripe_secret", "signing_seed"]).with_allowed_secret_reveals(["stripe_secret", "signing_seed"]);
  let component = loader.load_bytes("billing-plugin", build_wasi_secrets_component(), ComponentOptions::new().with_manifest(manifest).with_observer(observer.clone())).await.expect("load");
  let ctx = Context::new();
  let fiber = ctx.use_component(component).expect("mount");
  fiber.await_active().await.expect("active");
  let handle = observer.latest_handle().expect("handle");

  // Fetching an opaque handle without calling reveal must NOT trigger the reveal audit hook.
  let res = handle.call_service("s", "get_only", b"stripe_secret".to_vec()).await.unwrap();
  assert_eq!(res, vec![0]);
  assert!(audit_log.lock().unwrap().is_empty(), "get without reveal must not fire reveal audit hook");

  // Calling reveal triggers the audit hook with (plugin_name, key) and never secret bytes.
  let res1 = handle.call_service("s", "get", b"stripe_secret".to_vec()).await.unwrap();
  assert_eq!(&res1[2..], b"sk_live_never_in_audit_hook");
  let res2 = handle.call_service("s", "get", b"signing_seed".to_vec()).await.unwrap();
  assert_eq!(&res2[2..], &[0xAA, 0xBB, 0xCC]);

  let recorded = audit_log.lock().unwrap().clone();
  assert_eq!(recorded, vec![("billing-plugin".to_owned(), "stripe_secret".to_owned()), ("billing-plugin".to_owned(), "signing_seed".to_owned())]);
  for (plugin, key) in &recorded {
    assert!(!plugin.contains("sk_live") && !key.contains("sk_live"));
  }

  let _ = fiber.dispose().await;
}

#[tokio::test]
async fn wasi_secrets_resource_tracker_heap_budget_payload_and_host_call_limits() {
  // 1. Resource handle & HostHeapReservation cleanup on drop:
  //    With max_wasi_resources=2 and max_wasi_http_host_bytes=512, repeatedly fetching + revealing + dropping
  //    a 128-byte secret 10 times must succeed (no leaked handles or heap reservations).
  let secrets = SecretsStore::new();
  secrets.set_string("token_128", "x".repeat(128));
  secrets.set_string("token_huge", "y".repeat(2048));

  let limits = WasmResourceLimits { max_wasi_resources: 2, max_wasi_http_host_bytes: 512, max_payload_bytes: 1024, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_secrets_store(secrets.clone()).with_allowed_secrets(["token_128", "token_huge"]);
  let ctx = Context::new();
  let (fiber, handle) = mount_loaded(&ctx, &loader, "secrets-limits", build_wasi_secrets_component()).await.expect("mount");

  // Opening and dropping 10 handles in a single invocation succeeds even with max_wasi_resources=2 and 256B heap budget
  let mut loop_payload = vec![10u8];
  loop_payload.extend_from_slice(b"token_128");
  assert_eq!(handle.call_service("s", "loop_drop", loop_payload).await.unwrap(), vec![0]);

  // Oversized secret value rejected by max_payload_bytes
  let res_huge = handle.call_service("s", "get", b"token_huge".to_vec()).await.unwrap();
  assert_eq!(&res_huge[..2], &[1, 1], "expected Err(SecretsError::Io) on payload limit");
  assert!(String::from_utf8_lossy(&res_huge[2..]).contains("exceeds maximum allowed"));

  // Leaking handles without dropping inside one invocation exhausts max_wasi_resources (2)
  let mut leak_payload = vec![5u8];
  leak_payload.extend_from_slice(b"token_128");
  let res_exhausted = handle.call_service("s", "leak", leak_payload).await.unwrap();
  assert_eq!(res_exhausted[0], 2, "expected exactly 2 handles opened before max_wasi_resources cap");
  assert_eq!(res_exhausted[1], 1, "expected SecretsError::Io on resource table limit");
  assert!(String::from_utf8_lossy(&res_exhausted[2..]).contains("resource table limit"));
  let _ = fiber.dispose().await;

  // 2. HostHeapBudget enforced independently of max_payload_bytes
  let heap_limits = WasmResourceLimits { max_wasi_http_host_bytes: 64, max_payload_bytes: 4096, ..WasmResourceLimits::default() };
  let loader_heap = permissive_loader(heap_limits).with_secrets_store(secrets.clone()).with_allowed_secrets(["token_128"]);
  let ctx2 = Context::new();
  let (fiber2, handle2) = mount_loaded(&ctx2, &loader_heap, "secrets-heap", build_wasi_secrets_component()).await.expect("mount");
  let res_heap = handle2.call_service("s", "get", b"token_128".to_vec()).await.unwrap();
  assert_eq!(&res_heap[..2], &[1, 1]);
  assert!(String::from_utf8_lossy(&res_heap[2..]).contains("host heap budget"));
  let _ = fiber2.dispose().await;

  // 3. max_host_calls enforced on store.get + reveal (1 call budget allows store.get, traps on reveal)
  let call_limits = WasmResourceLimits { max_host_calls: Some(1), ..WasmResourceLimits::default() };
  let loader_calls = permissive_loader(call_limits).with_secrets_store(secrets).with_allowed_secrets(["token_128"]).with_allowed_secret_reveals(["token_128"]);
  let ctx3 = Context::new();
  let (fiber3, handle3) = mount_loaded(&ctx3, &loader_calls, "secrets-calls", build_wasi_secrets_component()).await.expect("mount");
  // get_only performs 1 host call (store.get) -> succeeds
  assert_eq!(handle3.call_service("s", "get_only", b"token_128".to_vec()).await.unwrap(), vec![0]);
  // get performs 2 host calls (store.get + reveal) -> reveal traps on host call limit
  let err = handle3.call_service("s", "get", b"token_128".to_vec()).await.expect_err("reveal must enforce charge_host_call");
  assert!(err.to_string().contains("host call limit"), "unexpected host call limit err: {err}");
  let _ = fiber3.dispose().await;
}

#[test]
fn wasi_secrets_inspect_manifest_diff_redaction_and_schema() {
  assert_eq!(infer_capability_for_wit_interface("wasmcloud:secrets/store@0.1.0-draft"), Some("allowed_secrets"));
  assert_eq!(infer_capability_for_wit_interface("wasmcloud:secrets/reveal@0.1.0-draft"), Some("allowed_secret_reveals"));

  let wasm = build_wasi_secrets_component();
  let report = inspect_wasm_component(None, &wasm, true).expect("inspect secrets component");
  assert_eq!(report.link_check.as_ref().map(|l| l.ok), Some(true), "secrets component must link cleanly: {:?}", report.link_check);
  let sec_cap = report.inferred_capabilities.iter().find(|c| c.capability == "allowed_secrets").expect("allowed_secrets must be inferred");
  assert!(sec_cap.imports.iter().any(|i| i == "wasmcloud:secrets/store@0.1.0-draft"));
  let rev_cap = report.inferred_capabilities.iter().find(|c| c.capability == "allowed_secret_reveals").expect("allowed_secret_reveals must be inferred");
  assert!(rev_cap.imports.iter().any(|i| i == "wasmcloud:secrets/reveal@0.1.0-draft"));

  let missing_manifest = WasmPluginManifest::new("p").with_allowed_variables(["app_env"]);
  let diff_missing = diff_manifest_capabilities(&report.inferred_capabilities, &missing_manifest);
  assert!(diff_missing.missing_capabilities.contains(&"allowed_secrets"));
  assert!(diff_missing.missing_capabilities.contains(&"allowed_secret_reveals"));

  let granted_manifest = missing_manifest.with_allowed_secrets(["api_key"]).with_allowed_secret_reveals(["api_key"]);
  let diff_ok = diff_manifest_capabilities(&report.inferred_capabilities, &granted_manifest);
  assert!(!diff_ok.missing_capabilities.contains(&"allowed_secrets"));
  assert!(!diff_ok.missing_capabilities.contains(&"allowed_secret_reveals"));
  assert!(!diff_ok.unused_capabilities.contains(&"allowed_secrets"));
  assert!(!diff_ok.unused_capabilities.contains(&"allowed_secret_reveals"));

  // Unused allowed_secrets & allowed_secret_reveals flagged when component does not import wasmcloud:secrets/*
  let unused_diff = diff_manifest_capabilities(&[], &granted_manifest);
  assert!(unused_diff.unused_capabilities.contains(&"allowed_secrets"));
  assert!(unused_diff.unused_capabilities.contains(&"allowed_secret_reveals"));

  // SecretValue Debug never leaks secret bytes
  let s_dbg = format!("{:?}", SecretValue::string("super-secret-value"));
  let b_dbg = format!("{:?}", SecretValue::binary(b"super-secret-bytes".to_vec()));
  assert!(!s_dbg.contains("super-secret-value") && s_dbg.contains("REDACTED"));
  assert!(!b_dbg.contains("super-secret-bytes") && b_dbg.contains("REDACTED"));

  // Manifest validation, canonical digest sensitivity, and declarative schema
  let err = WasmPluginManifest::new("bad").with_allowed_secrets(["  "]).validate().unwrap_err();
  assert!(err.to_string().contains("secret") || err.to_string().contains("empty"), "unexpected error: {err}");
  let err = WasmPluginManifest::new("bad").with_allowed_secret_reveals(["  "]).validate().unwrap_err();
  assert!(err.to_string().contains("secret") || err.to_string().contains("empty"), "unexpected error: {err}");
  let m1 = WasmPluginManifest::new("p").with_allowed_secrets(["k1"]);
  let m2 = WasmPluginManifest::new("p").with_allowed_secrets(["k1", "k2"]);
  let m3 = WasmPluginManifest::new("p").with_allowed_secrets(["k1"]).with_allowed_secret_reveals(["k1"]);
  assert!(m1.has_policy_overrides());
  assert_ne!(manifest_canonical_digest(&m1), manifest_canonical_digest(&m2));
  assert_ne!(manifest_canonical_digest(&m1), manifest_canonical_digest(&m3));
  let schema_str = format!("{:?}", decl_wasm_manifest_schema());
  assert!(schema_str.contains("allowed_secrets") && schema_str.contains("allowedSecrets"));
  assert!(schema_str.contains("allowed_secret_reveals") && schema_str.contains("allowedSecretReveals"));
}

#[tokio::test]
async fn wasi_secrets_reveal_capability_gating_and_wasmcloud_namespace_reservation() {
  use cordis_package_wasm::{CompileOptions, WasmComponentDependency, WasmSource};

  let secrets = SecretsStore::new();
  secrets.set_string("opaque_only", "never-revealed");
  secrets.set_string("revealable", "yes-revealed");

  let audit_log: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
  let log_clone = Arc::clone(&audit_log);
  let observer = WasmPluginObserver::new().with_on_secret_reveal(move |plugin, key| {
    log_clone.lock().unwrap().push((plugin.to_owned(), key.to_owned()));
  });

  // Grant opaque handle for both keys, but reveal ONLY for `revealable`.
  let loader = default_loader().with_secrets_store(secrets).with_allowed_secrets(["opaque_only", "revealable"]).with_allowed_secret_reveals(["revealable"]);
  let comp = loader.load_bytes("reveal-gate", build_wasi_secrets_component(), ComponentOptions::new().with_observer(observer.clone())).await.expect("load");
  let ctx = Context::new();
  let fiber = ctx.use_component(comp).expect("mount");
  fiber.await_active().await.expect("active");
  let handle = observer.latest_handle().expect("handle");

  // Opaque handle fetch without reveal succeeds for `opaque_only`.
  assert_eq!(handle.call_service("s", "get_only", b"opaque_only".to_vec()).await.unwrap(), vec![0]);
  // Calling reveal on `opaque_only` fails closed without firing audit hook or leaking bytes.
  let err = handle.call_service("s", "get", b"opaque_only".to_vec()).await.expect_err("reveal without allowed_secret_reveals must fail closed");
  let err_str = err.to_string();
  assert!(err_str.contains("allowed_secret_reveals"), "expected allowed_secret_reveals hint, got: {err_str}");
  assert!(!err_str.contains("never-revealed"), "secret bytes must not leak");
  assert!(audit_log.lock().unwrap().is_empty(), "denied reveal must not fire audit hook");

  // Calling reveal on `revealable` succeeds and records audit entry.
  let ok = handle.call_service("s", "get", b"revealable".to_vec()).await.unwrap();
  assert_eq!(&ok[2..], b"yes-revealed");
  assert_eq!(audit_log.lock().unwrap().as_slice(), &[("reveal-gate".to_owned(), "revealable".to_owned())]);
  let _ = fiber.dispose().await;

  // Component composition must reject any dependency exporting a reserved `wasmcloud:` interface.
  let spoof_dep = wat::parse_str(
    r#"(component
      (core module $m (func (export "noop")))
      (core instance $i (instantiate $m))
      (func $f (canon lift (core func $i "noop")))
      (instance $exp (export "noop" (func $f)))
      (export "wasmcloud:secrets/store@0.1.0-draft" (instance $exp))
    )"#,
  )
  .expect("parse spoof dep");
  let loader_comp = permissive_loader(WasmResourceLimits::default()).with_dependency(WasmComponentDependency::new("spoof", spoof_dep));
  let comp_err = loader_comp.compile(WasmSource::bytes("root", build_wasi_secrets_component()), CompileOptions::default()).await.err().expect("wasmcloud: export must be rejected during composition");
  assert!(comp_err.to_string().contains("reserved") && comp_err.to_string().contains("wasmcloud:"), "unexpected composition error: {comp_err}");
}

struct HangingSecretsBackend;
impl SecretsBackend for HangingSecretsBackend {
  fn get<'a>(&'a self, _caller: &'a WasmRpcCallerContext, _key: &'a str, _field: Option<&'a str>) -> SecretsFuture<'a, SecretValue> {
    Box::pin(std::future::pending())
  }
}

#[tokio::test]
async fn wasi_secrets_async_backend_enforces_max_call_duration_timeout() {
  use std::time::Duration;

  tokio::time::pause();
  let secrets = SecretsStore::from_backend(Arc::new(HangingSecretsBackend));
  let limits = WasmResourceLimits { max_call_duration: Some(Duration::from_millis(50)), ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_secrets_store(secrets).with_allowed_secrets(["slow_key"]).with_allowed_secret_reveals(["slow_key"]);
  let ctx = Context::new();
  let (fiber, handle) = mount_loaded(&ctx, &loader, "secrets-timeout", build_wasi_secrets_component()).await.expect("mount");

  let res = handle.call_service("s", "get", b"slow_key".to_vec()).await.expect("hostcall returns structured timeout error");
  assert_eq!(&res[..2], &[1, 1], "expected Err(SecretsError::Io) on backend timeout");
  assert!(String::from_utf8_lossy(&res[2..]).contains("timed out"), "expected timeout message, got: {:?}", String::from_utf8_lossy(&res[2..]));
  let _ = fiber.dispose().await;
}
