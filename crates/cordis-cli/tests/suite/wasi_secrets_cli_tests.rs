use crate::common::{TestProject, assert_err_contains, boot_runtime, no_env_opts, ps, rd, sv};
use cordis_cli::{BuiltinTemplate, CliAction, CliSecretValue, WorkerConfig, decl_wasm_manifest_schema, parse_args, parse_decl_wasm_manifest, parse_yaml, run_wit_for_world};
use cordis_package_wasm::WasmPluginManifest;
use std::collections::HashSet;

/// Minimal WAT component importing `wasmcloud:secrets/{store,reveal}@0.1.0-draft` and exporting `cordis:plugin/guest@1.0.0`.
/// `on-call`:
/// - `"get"` (len 3): calls `store.get(payload)`, `reveal(h)`, `drop(h)` -> `[0, kind, bytes..]` or `[1, err_tag]`
/// - `"get_only"` (len 8): calls `store.get(payload)`, `drop(h)` -> `[0]` or `[1, err_tag]`
fn build_secrets_cli_test_component() -> Vec<u8> {
  let wat = r#"(component
    (import "wasmcloud:secrets/store@0.1.0-draft" (instance $sec-store
      (type $sv-def (variant (case "string" string) (case "binary" (list u8))))
      (export "secret-value" (type $sv (eq $sv-def)))
      (type $se-def (variant (case "upstream" string) (case "io" string) (case "not-found")))
      (export "secrets-error" (type $se (eq $se-def)))
      (export "secret" (type $secret (sub resource)))
      (export "get" (func (param "key" string) (result (result (own $secret) (error $se)))))
    ))
    (alias export $sec-store "secret" (type $secret-ty))
    (alias export $sec-store "secret-value" (type $sv-ty))
    (import "wasmcloud:secrets/reveal@0.1.0-draft" (instance $sec-reveal
      (export "secret" (type $r-secret (eq $secret-ty)))
      (export "secret-value" (type $r-sv (eq $sv-ty)))
      (export "reveal" (func (param "s" (borrow $r-secret)) (result $r-sv)))
    ))
    (alias export $sec-store "get" (func $sec-get))
    (alias export $sec-reveal "reveal" (func $sec-reveal-fn))
    (core module $mem-mod
      (memory (export "memory") 2)
      (global $hp (mut i32) (i32.const 16384))
      (func (export "realloc") (param $op i32) (param $os i32) (param $al i32) (param $ns i32) (result i32)
        (local $p i32)
        (local.set $p (global.get $hp))
        (global.set $hp (i32.add (local.get $p) (local.get $ns)))
        (local.get $p)
      )
    )
    (core instance $mem-inst (instantiate $mem-mod))
    (alias core export $mem-inst "memory" (core memory $memory))
    (alias core export $mem-inst "realloc" (core func $realloc))
    (core func $c-get (canon lower (func $sec-get) (memory $memory) (realloc $realloc)))
    (core func $c-reveal (canon lower (func $sec-reveal-fn) (memory $memory) (realloc $realloc)))
    (core func $c-drop (canon resource.drop $secret-ty))
    (core module $impl
      (import "env" "memory" (memory 2))
      (import "env" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
      (import "env" "sec-get" (func $sec-get (param i32 i32 i32)))
      (import "env" "sec-reveal" (func $sec-reveal (param i32 i32)))
      (import "env" "sec-drop" (func $sec-drop (param i32)))
      (func (export "apply") (param i32 i32) (result i32)
        (i32.store8 (i32.const 128) (i32.const 0))
        (i32.const 128)
      )
      (func (export "on-event") (param i32 i32 i32 i32) (result i32)
        (i32.store8 (i32.const 128) (i32.const 0))
        (i32.const 128)
      )
      (func (export "dispose"))
      (func $ret-bytes (param $ptr i32) (param $len i32) (result i32)
        (i32.store (i32.const 256) (i32.const 0))
        (i32.store (i32.const 260) (local.get $ptr))
        (i32.store (i32.const 264) (local.get $len))
        (i32.const 256)
      )
      (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
        (local $h i32) (local $kind i32) (local $p i32) (local $l i32) (local $out i32)
        (call $sec-get (local.get $pp) (local.get $pl) (i32.const 512))
        (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
          (i32.store8 (i32.const 1024) (i32.const 1))
          (i32.store8 (i32.const 1025) (i32.load8_u (i32.const 516)))
          (return (call $ret-bytes (i32.const 1024) (i32.const 2)))
        ))
        (local.set $h (i32.load (i32.const 516)))
        (if (i32.eq (local.get $ml) (i32.const 8)) (then
          (call $sec-drop (local.get $h))
          (i32.store8 (i32.const 1024) (i32.const 0))
          (return (call $ret-bytes (i32.const 1024) (i32.const 1)))
        ))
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
    )
    (core instance $impl-inst (instantiate $impl (with "env" (instance
      (export "memory" (memory $memory))
      (export "realloc" (func $realloc))
      (export "sec-get" (func $c-get))
      (export "sec-reveal" (func $c-reveal))
      (export "sec-drop" (func $c-drop))
    ))))
    (func $l-apply (param "config" (list u8)) (result (result (error string)))
      (canon lift (core func $impl-inst "apply") (memory $memory) (realloc $realloc)))
    (func $l-on-event (param "topic" string) (param "payload" (list u8)) (result (result (error string)))
      (canon lift (core func $impl-inst "on-event") (memory $memory) (realloc $realloc)))
    (func $l-on-call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
      (canon lift (core func $impl-inst "on-call") (memory $memory) (realloc $realloc)))
    (func $l-dispose (canon lift (core func $impl-inst "dispose")))
    (instance $guest-inst
      (export "apply" (func $l-apply))
      (export "on-event" (func $l-on-event))
      (export "on-call" (func $l-on-call))
      (export "dispose" (func $l-dispose))
    )
    (export "cordis:plugin/guest@1.0.0" (instance $guest-inst))
  )"#;
  wat::parse_str(wat).expect("valid secrets WAT component")
}

#[test]
fn wit_export_and_wasi_cloud_scaffold_include_secrets_draft() {
  let dir = TestProject::new("wit-export-secrets");
  let wit_out = dir.path().join("wit-out");
  let wit_out_str = ps(&wit_out);
  run_wit_for_world("0.1.0", "wasi-cloud", Some(&wit_out_str)).unwrap();
  let secrets_wit = rd(wit_out.join("deps/secrets-draft/world.wit"));
  assert!(secrets_wit.contains("package wasmcloud:secrets@0.1.0-draft;"), "missing secrets-draft package in {secrets_wit}");
  assert!(secrets_wit.contains("interface store") && secrets_wit.contains("interface reveal"), "missing store/reveal interfaces");

  let cloud_files = BuiltinTemplate::WasiCloud.files();
  let yml = cloud_files.iter().find(|f| f.path == "cordis.yml").expect("wasi-cloud cordis.yml").contents;
  assert!(yml.contains("allowed_secrets") && yml.contains("allowed_secret_reveals"), "missing secrets guidance in wasi-cloud cordis.yml");
}

#[test]
fn wasm_manifest_schema_and_cli_flags_support_secrets_allowlists() {
  let manifest_schema = decl_wasm_manifest_schema();
  let raw_yaml = r#"
name: secret-plugin
allowed_secrets:
  - API_KEY
  - OPAQUE_ONLY
allowed_secret_reveals:
  - API_KEY
"#;
  let val = parse_yaml(raw_yaml).value;
  manifest_schema.validate(&val).expect("wasm-manifest schema should accept allowed_secrets and allowed_secret_reveals");
  let parsed: WasmPluginManifest = parse_decl_wasm_manifest(&val).unwrap();
  assert_eq!(parsed.allowed_secrets, HashSet::from(["API_KEY".to_owned(), "OPAQUE_ONLY".to_owned()]));
  assert_eq!(parsed.allowed_secret_reveals, HashSet::from(["API_KEY".to_owned()]));

  // CLI parsing for `--secret KEY=VALUE` on `run`, `dev`, and `run-wasm`.
  let CliAction::Run(run_opts) = parse_args(&sv(&["run", "--secret", "API_KEY=s3cr3t", "--secret", "DB_PASS=p=ss"]), WorkerConfig::default()).unwrap() else {
    panic!("expected Run");
  };
  assert_eq!(run_opts.config.secrets, vec![("API_KEY".to_owned(), CliSecretValue::string("s3cr3t")), ("DB_PASS".to_owned(), CliSecretValue::string("p=ss"))]);

  let CliAction::RunWasm(rw) = parse_args(&sv(&["run", "--secret", "TOKEN=abc", "p.wasm"]), WorkerConfig::default()).unwrap() else {
    panic!("expected RunWasm");
  };
  assert_eq!(rw.secrets, vec![("TOKEN".to_owned(), CliSecretValue::string("abc"))]);

  assert_err_contains(parse_args(&sv(&["run", "--secret", "MISSING_EQUALS"]), WorkerConfig::default()), "KEY=VALUE");
}

#[tokio::test]
async fn native_runtime_boot_wires_secrets_store_and_enforces_reveal_allowlist() {
  let dir = TestProject::new("cli-secrets-e2e");
  let wasm = build_secrets_cli_test_component();
  let wasm_path = dir.write_file("sec-plugin.wasm", &wasm);
  let cfg_path = dir.write_file(
    "cordis.yml",
    format!(
      r#"- id: sec-plugin
  name: {}
  allowed_secrets:
    - API_KEY
    - OPAQUE_ONLY
  allowed_secret_reveals:
    - API_KEY
"#,
      wasm_path.display()
    ),
  );
  let secrets =
    vec![("API_KEY".to_owned(), CliSecretValue::string("super-secret-42")), ("OPAQUE_ONLY".to_owned(), CliSecretValue::string("hidden-val")), ("FORBIDDEN".to_owned(), CliSecretValue::string("nope"))];

  let cfg = WorkerConfig { path: ps(&cfg_path), allow_unsigned_wasm: true, secrets, env: no_env_opts(), ..WorkerConfig::default() };
  let runtime = boot_runtime(&cfg).await;

  let active = runtime.include().wasm_plugins().get(&wasm_path).expect("mounted sec-plugin active entry");
  let handle = active.observer.latest_handle().expect("mounted sec-plugin handle");

  // 1) Allowed secret + allowed reveal -> returns string value.
  let res = handle.call_service("self", "get", b"API_KEY".to_vec()).await.unwrap();
  assert_eq!(res[0], 0, "expected Ok secret get+reveal");
  assert_eq!(res[1], 0, "expected string variant");
  assert_eq!(&res[2..], b"super-secret-42");

  // 2) Denied secret key -> store.get returns error variant (tag 1).
  let res = handle.call_service("self", "get", b"FORBIDDEN".to_vec()).await.unwrap();
  assert_eq!(res[0], 1, "expected Err for denied secret key");

  // 3) Allowed get without reveal on OPAQUE_ONLY -> succeeds.
  let res = handle.call_service("self", "get_only", b"OPAQUE_ONLY".to_vec()).await.unwrap();
  assert_eq!(res, vec![0], "expected Ok for get_only on OPAQUE_ONLY");

  // 4) Calling reveal on OPAQUE_ONLY (not in allowed_secret_reveals) -> traps/denied by host!
  let reveal_err = handle.call_service("self", "get", b"OPAQUE_ONLY".to_vec()).await.expect_err("expected host trap/denial when revealing non-reveal-allowed secret");
  let reveal_msg = reveal_err.to_string().to_ascii_lowercase();
  assert!(reveal_msg.contains("reveal") || reveal_msg.contains("denied") || reveal_msg.contains("trap") || reveal_msg.contains("secret"), "unexpected reveal error: {reveal_err}");

  runtime.shutdown().await;
}
