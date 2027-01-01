use super::common::{self, compile_bytes, permissive_loader};
use super::common_wat::{WAT_CLI_RUN_EXPORT, WAT_CLI_STDERR, WAT_CLI_STDIN, WAT_CLI_STDOUT, WAT_IO_ERROR, WAT_STREAMS_OUT_BWF};
use cordis_core::{Context, Inject};
use cordis_package_wasm::{CompileOptions, WasmComponentWorld, WasmPluginConfig, WasmPluginManifest, WasmResourceLimits, WasmTrapKind, WasmWasiPolicy};

fn cli_command_wat(imports_wat: &str, body_wat: &str, data_wat: &str) -> Vec<u8> {
  let wat = format!(
    r#"(component
      {imports_wat}
      (core module $m
        (memory (export "memory") 1)
        {data_wat}
        (func (export "run") (result i32)
          {body_wat}
        )
      )
      (core instance $i (instantiate $m))
      {WAT_CLI_RUN_EXPORT}
    )"#
  );
  wat::parse_str(&wat).expect("parse cli_command_wat")
}

#[tokio::test]
async fn wasi_cli_command_world_detection_stdio_exit_codes_and_limits() {
  let ctx = Context::new();

  // 1. Standard wasi:cli/command component writing to stdout & stderr and returning Ok(()).
  let stdio_wat = format!(
    r#"
    (component
      {WAT_IO_ERROR}
      {WAT_STREAMS_OUT_BWF}
      {WAT_CLI_STDOUT}
      {WAT_CLI_STDERR}
      (core module $mem_mod
        (memory (export "memory") 1)
        (data (i32.const 1024) "hello stdout\n")
        (data (i32.const 1100) "hello stderr\n")
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias export $stdout "get-stdout" (func $get_out))
      (alias export $stderr "get-stderr" (func $get_err))
      (alias export $streams "[method]output-stream.blocking-write-and-flush" (func $write_fn))
      (core func $c_out (canon lower (func $get_out)))
      (core func $c_err (canon lower (func $get_err)))
      (core func $c_write (canon lower (func $write_fn) (memory $mem)))
      (core module $m
        (import "w" "memory" (memory 1))
        (import "w" "get-stdout" (func $get_stdout (result i32)))
        (import "w" "get-stderr" (func $get_stderr (result i32)))
        (import "w" "write" (func $write (param i32 i32 i32 i32)))
        (func (export "run") (result i32)
          (call $write (call $get_stdout) (i32.const 1024) (i32.const 13) (i32.const 2048))
          (call $write (call $get_stderr) (i32.const 1100) (i32.const 13) (i32.const 2064))
          (i32.const 0)
        )
      )
      (core instance $i (instantiate $m (with "w" (instance
        (export "memory" (memory $mem))
        (export "get-stdout" (func $c_out))
        (export "get-stderr" (func $c_err))
        (export "write" (func $c_write))
      ))))
      {WAT_CLI_RUN_EXPORT}
    )
  "#
  );
  let stdio_wasm = wat::parse_str(&stdio_wat).expect("parse stdio cli command WAT");
  let policy = WasmWasiPolicy::bounded_logger();
  let limits = WasmResourceLimits { wasi_allow_stdout: true, wasi_allow_stderr: true, ..Default::default() };
  let loader = permissive_loader(limits).with_wasi_policy(policy.clone());
  let manifest = WasmPluginManifest::new("cli-stdio").with_wasi(policy);
  let compiled = compile_bytes(&loader, "cli-stdio", stdio_wasm, CompileOptions::default()).await.unwrap();
  assert_eq!(compiled.world(), WasmComponentWorld::WasiCliCommand);
  let (f1, h1, _) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), Some(manifest), WasmPluginConfig::default(), None).await;

  let out = h1.run_wasi_command().await.expect("run_wasi_command must succeed");
  assert_eq!(out.exit_code, 0);
  assert_eq!(out.stdout, b"hello stdout\n");
  assert_eq!(out.stderr, b"hello stderr\n");

  // Calling Cordis plugin event API on a WasiCliCommand component returns a clear world mismatch error.
  let wrong_world = h1.call_event("ping", vec![]).await.expect_err("call_event on WasiCliCommand must fail").to_string();
  assert!(wrong_world.contains("wasi:cli/run"), "expected world mismatch error, got: {wrong_world}");
  f1.dispose().await.unwrap();

  // 2. Returning Err(()) from wasi:cli/run produces exit_code == 1.
  let err_wasm = cli_command_wat("", "(i32.const 1)", "");
  let loader2 = permissive_loader(WasmResourceLimits::default());
  let compiled2 = compile_bytes(&loader2, "cli-err", err_wasm, CompileOptions::default()).await.unwrap();
  assert_eq!(compiled2.world(), WasmComponentWorld::WasiCliCommand);
  let (f2, h2, _) = common::mount_compiled(&ctx, &loader2, compiled2, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let out2 = h2.run_wasi_command().await.expect("Err(()) run returns exit_code 1");
  assert_eq!(out2.exit_code, 1);
  f2.dispose().await.unwrap();

  // 3. Calling wasi:cli/exit.exit-with-code(42) produces exit_code == 42.
  let exit_code_wat = format!(
    r#"
    (component
      (import "wasi:cli/exit@0.2.0" (instance $exit
        (export "exit-with-code" (func (param "status-code" u8)))
      ))
      (alias export $exit "exit-with-code" (func $exit_fn))
      (core func $c_exit (canon lower (func $exit_fn)))
      (core module $m
        (import "w" "exit" (func $exit (param i32)))
        (func (export "run") (result i32)
          (call $exit (i32.const 42))
          (i32.const 0)
        )
      )
      (core instance $i (instantiate $m (with "w" (instance (export "exit" (func $c_exit))))))
      {WAT_CLI_RUN_EXPORT}
    )
  "#
  );
  let exit_wasm = wat::parse_str(&exit_code_wat).expect("parse exit-with-code WAT");
  let compiled3 = compile_bytes(&loader2, "cli-exit-42", exit_wasm, CompileOptions::default()).await.unwrap();
  let (f3, h3, _) = common::mount_compiled(&ctx, &loader2, compiled3, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let out3 = h3.run_wasi_command().await.expect("exit-with-code(42) returns exit_code 42");
  assert_eq!(out3.exit_code, 42);
  f3.dispose().await.unwrap();

  // 4. Fuel exhaustion traps cleanly with OutOfFuel.
  let spin_wasm = cli_command_wat("", "(loop $spin (br $spin)) (i32.const 0)", "");
  let fuel_loader = permissive_loader(WasmResourceLimits { initial_fuel: Some(10_000), epoch_deadline: None, epoch_tick_interval: None, ..Default::default() });
  let compiled4 = compile_bytes(&fuel_loader, "cli-spin", spin_wasm, CompileOptions::default()).await.unwrap();
  let (f4, h4, _) = common::mount_compiled(&ctx, &fuel_loader, compiled4, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let fuel_err = h4.run_wasi_command().await.expect_err("infinite loop must trap with OutOfFuel");
  assert_eq!(fuel_err.trap_kind(), Some(&WasmTrapKind::OutOfFuel { budget: Some(10_000) }), "expected OutOfFuel, got: {fuel_err}");
  f4.dispose().await.unwrap();

  // 5. Calling run_wasi_command on a CordisPlugin component returns a clear world mismatch error.
  let plugin_wasm = common::build_static_plugin_wasm(b"ok", b"ok");
  let compiled_plugin = compile_bytes(&loader2, "not-a-cli", plugin_wasm, CompileOptions::default()).await.unwrap();
  assert_eq!(compiled_plugin.world(), WasmComponentWorld::CordisPlugin);
  let (f5, h5, _) = common::mount_compiled(&ctx, &loader2, compiled_plugin, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let err5 = h5.run_wasi_command().await.expect_err("run_wasi_command on CordisPlugin must fail").to_string();
  assert!(err5.contains("wasi:cli/run"), "expected wasi:cli/run error, got: {err5}");
  f5.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_cli_command_stdin_args_env_overrides_policy_and_pool_isolation() {
  use cordis_package_wasm::{WasiCommandInput, WasmHostError, WasmWasiClampLimits};

  // 1. Default policy and resource limits deny stdin; clamp_to requires policy + ceiling + limits.
  assert!(!WasmWasiPolicy::default().allow_stdin);
  assert!(!WasmResourceLimits::default().wasi_allow_stdin);
  let req_in = WasmWasiPolicy::default().with_stdin(true);
  let ceil_in = WasmWasiPolicy::default().with_stdin(true);
  assert!(!req_in.clamp_to(&ceil_in, WasmWasiClampLimits { allow_stdin: false, ..Default::default() }).allow_stdin);
  assert!(!req_in.clamp_to(&WasmWasiPolicy::default(), WasmWasiClampLimits { allow_stdin: true, ..Default::default() }).allow_stdin);
  assert!(req_in.clamp_to(&ceil_in, WasmWasiClampLimits { allow_stdin: true, ..Default::default() }).allow_stdin);

  // Component that reads stdin (up to 256 bytes), reads args and env, and writes a structured summary to stdout:
  //   stdin=<bytes>\nargs=<a0>,<a1>,...\nenv=<k>=<v>,...\n
  let echo_wat = format!(
    r#"
    (component
      {WAT_IO_ERROR}
      (import "wasi:io/streams@0.2.0" (instance $streams
        (alias outer 1 $error (type $se))
        (type $serr_def (variant (case "last-operation-failed" (own $se)) (case "closed")))
        (export "stream-error" (type $serr (eq $serr_def)))
        (export "input-stream" (type $in (sub resource)))
        (export "output-stream" (type $out (sub resource)))
        (export "[method]input-stream.blocking-read" (func
          (param "self" (borrow $in))
          (param "len" u64)
          (result (result (list u8) (error $serr)))))
        (export "[method]output-stream.blocking-write-and-flush" (func
          (param "self" (borrow $out))
          (param "contents" (list u8))
          (result (result (error $serr)))))
      ))
      (alias export $streams "input-stream" (type $in_stream))
      (alias export $streams "output-stream" (type $out_stream))
      {WAT_CLI_STDIN}
      {WAT_CLI_STDOUT}
      (import "wasi:cli/environment@0.2.0" (instance $env
        (export "get-arguments" (func (result (list string))))
        (export "get-environment" (func (result (list (tuple string string)))))
      ))
      (core module $mem_mod
        (memory (export "memory") 2)
        (global $bump (mut i32) (i32.const 16384))
        (func (export "realloc") (param $old i32) (param $old_sz i32) (param $align i32) (param $new_sz i32) (result i32)
          (local $ptr i32)
          (local.set $ptr (i32.and (i32.add (global.get $bump) (i32.sub (local.get $align) (i32.const 1))) (i32.xor (i32.sub (local.get $align) (i32.const 1)) (i32.const -1))))
          (global.set $bump (i32.add (local.get $ptr) (local.get $new_sz)))
          (local.get $ptr)
        )
        (data (i32.const 1024) "stdin=")
        (data (i32.const 1040) "\nargs=")
        (data (i32.const 1056) "\nenv=")
        (data (i32.const 1072) ",")
        (data (i32.const 1080) "=")
        (data (i32.const 1088) "\n")
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "realloc" (core func $realloc))
      (alias export $stdin "get-stdin" (func $get_in))
      (alias export $stdout "get-stdout" (func $get_out))
      (alias export $streams "[method]input-stream.blocking-read" (func $read_fn))
      (alias export $streams "[method]output-stream.blocking-write-and-flush" (func $write_fn))
      (alias export $env "get-arguments" (func $get_args))
      (alias export $env "get-environment" (func $get_env))
      (core func $c_in (canon lower (func $get_in)))
      (core func $c_out (canon lower (func $get_out)))
      (core func $c_read (canon lower (func $read_fn) (memory $mem) (realloc $realloc)))
      (core func $c_write (canon lower (func $write_fn) (memory $mem)))
      (core func $c_args (canon lower (func $get_args) (memory $mem) (realloc $realloc)))
      (core func $c_env (canon lower (func $get_env) (memory $mem) (realloc $realloc)))
      (core module $m
        (import "w" "memory" (memory 2))
        (import "w" "get-stdin" (func $get_stdin (result i32)))
        (import "w" "get-stdout" (func $get_stdout (result i32)))
        (import "w" "read" (func $read (param i32 i64 i32)))
        (import "w" "write" (func $write (param i32 i32 i32 i32)))
        (import "w" "get-args" (func $get_args (param i32)))
        (import "w" "get-env" (func $get_env (param i32)))
        (func (export "run") (result i32)
          (local $out i32)
          (local $in i32)
          (local $ptr i32)
          (local $len i32)
          (local $i i32)
          (local $entry i32)
          (local.set $out (call $get_stdout))
          (local.set $in (call $get_stdin))

          ;; Write "stdin=" + bytes read from stdin (ret area at 2048: tag u8, pad, ptr i32, len i32)
          (call $write (local.get $out) (i32.const 1024) (i32.const 6) (i32.const 4096))
          (call $read (local.get $in) (i64.const 256) (i32.const 2048))
          (if (i32.eqz (i32.load8_u (i32.const 2048)))
            (then
              (call $write (local.get $out) (i32.load (i32.const 2052)) (i32.load (i32.const 2056)) (i32.const 4096))
            )
          )

          ;; Write "\nargs=" + comma-separated args (ret area at 2100: ptr i32, len i32)
          (call $write (local.get $out) (i32.const 1040) (i32.const 6) (i32.const 4096))
          (call $get_args (i32.const 2100))
          (local.set $ptr (i32.load (i32.const 2100)))
          (local.set $len (i32.load (i32.const 2104)))
          (local.set $i (i32.const 0))
          (block $args_done
            (loop $args_loop
              (br_if $args_done (i32.ge_u (local.get $i) (local.get $len)))
              (if (i32.gt_u (local.get $i) (i32.const 0))
                (then (call $write (local.get $out) (i32.const 1072) (i32.const 1) (i32.const 4096)))
              )
              (local.set $entry (i32.add (local.get $ptr) (i32.mul (local.get $i) (i32.const 8))))
              (call $write (local.get $out) (i32.load (local.get $entry)) (i32.load (i32.add (local.get $entry) (i32.const 4))) (i32.const 4096))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $args_loop)
            )
          )

          ;; Write "\nenv=" + comma-separated k=v pairs (ret area at 2120: ptr i32, len i32)
          (call $write (local.get $out) (i32.const 1056) (i32.const 5) (i32.const 4096))
          (call $get_env (i32.const 2120))
          (local.set $ptr (i32.load (i32.const 2120)))
          (local.set $len (i32.load (i32.const 2124)))
          (local.set $i (i32.const 0))
          (block $env_done
            (loop $env_loop
              (br_if $env_done (i32.ge_u (local.get $i) (local.get $len)))
              (if (i32.gt_u (local.get $i) (i32.const 0))
                (then (call $write (local.get $out) (i32.const 1072) (i32.const 1) (i32.const 4096)))
              )
              (local.set $entry (i32.add (local.get $ptr) (i32.mul (local.get $i) (i32.const 16))))
              (call $write (local.get $out) (i32.load (local.get $entry)) (i32.load (i32.add (local.get $entry) (i32.const 4))) (i32.const 4096))
              (call $write (local.get $out) (i32.const 1080) (i32.const 1) (i32.const 4096))
              (call $write (local.get $out) (i32.load (i32.add (local.get $entry) (i32.const 8))) (i32.load (i32.add (local.get $entry) (i32.const 12))) (i32.const 4096))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $env_loop)
            )
          )
          (call $write (local.get $out) (i32.const 1088) (i32.const 1) (i32.const 4096))
          (i32.const 0)
        )
      )
      (core instance $i (instantiate $m (with "w" (instance
        (export "memory" (memory $mem))
        (export "get-stdin" (func $c_in))
        (export "get-stdout" (func $c_out))
        (export "read" (func $c_read))
        (export "write" (func $c_write))
        (export "get-args" (func $c_args))
        (export "get-env" (func $c_env))
      ))))
      {WAT_CLI_RUN_EXPORT}
    )
  "#
  );
  let echo_wasm = wat::parse_str(&echo_wat).expect("parse echo cli command WAT");
  let ctx = Context::new();

  // 2. Fail-closed policy denials when allow_stdin / wasi_allow_args / wasi_allow_env are false.
  let denied_policy = WasmWasiPolicy::bounded_logger();
  let denied_limits = WasmResourceLimits { wasi_allow_stdout: true, ..Default::default() };
  let denied_loader = permissive_loader(denied_limits).with_wasi_policy(denied_policy.clone());
  let denied_manifest = WasmPluginManifest::new("cli-denied").with_wasi(denied_policy);
  let denied_compiled = compile_bytes(&denied_loader, "cli-denied", echo_wasm.clone(), CompileOptions::default()).await.unwrap();
  let (fd, hd, _) = common::mount_compiled(&ctx, &denied_loader, denied_compiled, Inject::default(), Some(denied_manifest), WasmPluginConfig::default(), None).await;

  fn root_err(e: &WasmHostError) -> &WasmHostError {
    match e {
      WasmHostError::Plugin { source, .. } => source.as_ref(),
      other => other,
    }
  }
  let err_stdin = hd.run_wasi_command_with(WasiCommandInput::new().with_stdin(b"secret".to_vec())).await.expect_err("stdin must be denied");
  assert!(matches!(root_err(&err_stdin), WasmHostError::CapabilityDenied(_)), "expected CapabilityDenied for stdin, got: {err_stdin:?}");
  let err_args = hd.run_wasi_command_with(WasiCommandInput::new().with_args(["--flag"])).await.expect_err("args must be denied");
  assert!(matches!(root_err(&err_args), WasmHostError::CapabilityDenied(_)), "expected CapabilityDenied for args, got: {err_args:?}");
  let err_env = hd.run_wasi_command_with(WasiCommandInput::new().with_env([("K", "V")])).await.expect_err("env must be denied");
  assert!(matches!(root_err(&err_env), WasmHostError::CapabilityDenied(_)), "expected CapabilityDenied for env, got: {err_env:?}");
  fd.dispose().await.unwrap();

  // 3. Enabled policy with base args/env: verify stdin echo, per-call args/env overrides, validation, payload limits, and pool isolation.
  let base_policy = WasmWasiPolicy::bounded_logger().with_stdin(true).with_arg("base-arg").with_env("BASE", "1").with_env("SHARED", "base");
  let allowed_limits = WasmResourceLimits {
    wasi_allow_stdin: true,
    wasi_allow_stdout: true,
    wasi_allow_args: true,
    wasi_allow_env: true,
    max_payload_bytes: 64,
    max_wasi_args: 4,
    max_wasi_env_entries: 4,
    ..Default::default()
  };
  let allowed_keys = ["BASE", "SHARED", "EXTRA", "E1", "E2", "K1"];
  let loader = permissive_loader(allowed_limits).with_wasi_policy(base_policy.clone()).with_allowed_env(allowed_keys);
  let manifest = WasmPluginManifest::new("cli-echo").with_wasi(base_policy).with_allowed_env(allowed_keys);
  let compiled = compile_bytes(&loader, "cli-echo", echo_wasm.clone(), CompileOptions::default()).await.unwrap();
  let (f, h, _) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), Some(manifest), WasmPluginConfig::default(), None).await;

  // 3a. Default invocation sees empty stdin, base args, and base env.
  let default_out = h.run_wasi_command().await.expect("default run_wasi_command must succeed");
  assert_eq!(default_out.exit_code, 0);
  assert_eq!(String::from_utf8(default_out.stdout).unwrap(), "stdin=\nargs=base-arg\nenv=BASE=1,SHARED=base\n");

  // 3b. Overridden invocation sees stdin bytes, replaced args, and merged/overridden env.
  let ov_out = h
    .run_wasi_command_with(WasiCommandInput::new().with_stdin(b"hello-stdin").with_args(["ov1", "ov2"]).with_env([("SHARED", "override"), ("EXTRA", "2")]))
    .await
    .expect("overridden run_wasi_command_with must succeed");
  assert_eq!(ov_out.exit_code, 0);
  assert_eq!(String::from_utf8(ov_out.stdout).unwrap(), "stdin=hello-stdin\nargs=ov1,ov2\nenv=BASE=1,EXTRA=2,SHARED=override\n");

  // 3c. Subsequent default invocation is completely isolated (no leaked stdin/args/env from previous overridden run).
  let after_out = h.run_wasi_command().await.expect("subsequent default run_wasi_command must succeed");
  assert_eq!(after_out.exit_code, 0);
  assert_eq!(String::from_utf8(after_out.stdout).unwrap(), "stdin=\nargs=base-arg\nenv=BASE=1,SHARED=base\n");

  // 3d. Payload size limit on stdin returns PayloadTooLarge.
  let big_err = h.run_wasi_command_with(WasiCommandInput::new().with_stdin(vec![b'x'; 65])).await.expect_err("oversized stdin must fail");
  assert!(matches!(root_err(&big_err), WasmHostError::PayloadTooLarge { actual_bytes: 65, max_bytes: 64 }), "expected PayloadTooLarge, got: {big_err:?}");

  // 3e. NUL bytes and invalid env keys are rejected consistently with WasmWasiPolicy::validate.
  let nul_arg = h.run_wasi_command_with(WasiCommandInput::new().with_args(["bad\0arg"])).await.expect_err("NUL in arg must fail");
  assert!(matches!(root_err(&nul_arg), WasmHostError::InvalidManifest(_)), "expected InvalidManifest for NUL arg, got: {nul_arg:?}");
  let bad_env_key = h.run_wasi_command_with(WasiCommandInput::new().with_env([("BAD=KEY", "1")])).await.expect_err("'=' in env key must fail");
  assert!(matches!(root_err(&bad_env_key), WasmHostError::InvalidManifest(_)), "expected InvalidManifest for '=' in env key, got: {bad_env_key:?}");
  let nul_env_key = h.run_wasi_command_with(WasiCommandInput::new().with_env([("BAD\0KEY", "1")])).await.expect_err("NUL in env key must fail");
  assert!(matches!(root_err(&nul_env_key), WasmHostError::InvalidManifest(_)), "expected InvalidManifest for NUL in env key, got: {nul_env_key:?}");
  let empty_env_key = h.run_wasi_command_with(WasiCommandInput::new().with_env([("  ", "1")])).await.expect_err("blank env key must fail");
  assert!(matches!(root_err(&empty_env_key), WasmHostError::InvalidManifest(_)), "expected InvalidManifest for blank env key, got: {empty_env_key:?}");
  let nul_env_val = h.run_wasi_command_with(WasiCommandInput::new().with_env([("OK", "bad\0val")])).await.expect_err("NUL in env value must fail");
  assert!(matches!(root_err(&nul_env_val), WasmHostError::InvalidManifest(_)), "expected InvalidManifest for NUL env value, got: {nul_env_val:?}");

  // 3f. Boundary-value caps for max_wasi_args (4), args byte cap (64), max_wasi_env_entries (4 merged), and env byte cap (64).
  let exact_args = h.run_wasi_command_with(WasiCommandInput::new().with_args(["a1", "a2", "a3", "a4"])).await.expect("exact max_wasi_args (4) must succeed");
  assert_eq!(exact_args.exit_code, 0);
  let over_args = h.run_wasi_command_with(WasiCommandInput::new().with_args(["a1", "a2", "a3", "a4", "a5"])).await.expect_err("exceeding max_wasi_args (5 > 4) must fail");
  assert!(matches!(root_err(&over_args), WasmHostError::CapabilityDenied(msg) if msg.contains("max_wasi_args")), "expected CapabilityDenied for max_wasi_args, got: {over_args:?}");

  let exact_args_bytes = h.run_wasi_command_with(WasiCommandInput::new().with_args(["a".repeat(32), "b".repeat(32)])).await.expect("exact args byte cap (64) must succeed");
  assert_eq!(exact_args_bytes.exit_code, 0);
  let over_args_bytes = h.run_wasi_command_with(WasiCommandInput::new().with_args(["a".repeat(32), "b".repeat(33)])).await.expect_err("exceeding args byte cap (65 > 64) must fail");
  assert!(matches!(root_err(&over_args_bytes), WasmHostError::PayloadTooLarge { actual_bytes: 65, max_bytes: 64 }), "expected PayloadTooLarge for args bytes, got: {over_args_bytes:?}");

  // Base policy already has 2 env entries (BASE, SHARED). Adding 2 new + overriding 1 existing => merged count == 4 (allowed).
  let exact_env_entries = h.run_wasi_command_with(WasiCommandInput::new().with_env([("SHARED", "ov"), ("E1", "1"), ("E2", "2")])).await.expect("exact merged max_wasi_env_entries (4) must succeed");
  assert_eq!(exact_env_entries.exit_code, 0);
  // Adding 3 new env entries => merged count == 5 > 4 (denied).
  let over_env_entries = h.run_wasi_command_with(WasiCommandInput::new().with_env([("E1", "1"), ("E2", "2"), ("E3", "3")])).await.expect_err("exceeding merged max_wasi_env_entries (5 > 4) must fail");
  assert!(
    matches!(root_err(&over_env_entries), WasmHostError::CapabilityDenied(msg) if msg.contains("max_wasi_env_entries")),
    "expected CapabilityDenied for max_wasi_env_entries, got: {over_env_entries:?}"
  );

  let exact_env_bytes = h.run_wasi_command_with(WasiCommandInput::new().with_env([("K1", "v".repeat(62))])).await.expect("exact env byte cap (64) must succeed");
  assert_eq!(exact_env_bytes.exit_code, 0);
  let over_env_bytes = h.run_wasi_command_with(WasiCommandInput::new().with_env([("K1", "v".repeat(63))])).await.expect_err("exceeding env byte cap (65 > 64) must fail");
  assert!(matches!(root_err(&over_env_bytes), WasmHostError::PayloadTooLarge { actual_bytes: 65, max_bytes: 64 }), "expected PayloadTooLarge for env bytes, got: {over_env_bytes:?}");

  f.dispose().await.unwrap();

  // 4. Fail-closed allowed_env enforcement for WasiCommandInput::env and WasmWasiPolicy::env.
  let gate_limits = WasmResourceLimits { wasi_allow_stdin: true, wasi_allow_stdout: true, wasi_allow_args: true, wasi_allow_env: true, max_wasi_env_entries: 8, ..Default::default() };
  let gate_policy = WasmWasiPolicy::bounded_logger().with_env("BASE_OK", "1");
  let gate_loader = permissive_loader(gate_limits.clone()).with_wasi_policy(gate_policy.clone()).with_allowed_env(["BASE_OK", "INPUT_OK", "SECRET"]);
  let gate_manifest = WasmPluginManifest::new("env-gate").with_wasi(gate_policy).with_allowed_env(["BASE_OK", "INPUT_OK"]);
  let gate_compiled = compile_bytes(&gate_loader, "env-gate", echo_wasm.clone(), CompileOptions::default()).await.unwrap();
  let (fg, hg, _) = common::mount_compiled(&ctx, &gate_loader, gate_compiled, Inject::default(), Some(gate_manifest), WasmPluginConfig::default(), None).await;

  let ok_out = hg.run_wasi_command_with(WasiCommandInput::new().with_env([("INPUT_OK", "2")])).await.expect("allowed env keys must succeed");
  assert_eq!(ok_out.exit_code, 0);
  assert_eq!(String::from_utf8(ok_out.stdout).unwrap(), "stdin=\nargs=\nenv=BASE_OK=1,INPUT_OK=2\n");

  let denied_input = hg.run_wasi_command_with(WasiCommandInput::new().with_env([("SECRET", "leak")])).await.expect_err("disallowed WasiCommandInput::env key must fail");
  assert!(
    matches!(root_err(&denied_input), WasmHostError::CapabilityDenied(msg) if msg.contains("SECRET") && msg.contains("allowed_env")),
    "expected CapabilityDenied naming SECRET and allowed_env, got: {denied_input:?}"
  );
  fg.dispose().await.unwrap();

  let bad_policy = WasmWasiPolicy::bounded_logger().with_env("LEAKED_POLICY_KEY", "secret");
  let policy_loader = permissive_loader(gate_limits).with_wasi_policy(bad_policy.clone()).with_allowed_env(["OTHER_ONLY"]);
  let bad_manifest = WasmPluginManifest::new("env-policy-gate").with_wasi(bad_policy).with_allowed_env(["OTHER_ONLY"]);
  let bad_compiled = compile_bytes(&policy_loader, "env-policy-gate", echo_wasm, CompileOptions::default()).await.unwrap();
  let bad_comp = policy_loader.into_component(bad_compiled, cordis_package_wasm::ComponentOptions::new().with_manifest(bad_manifest)).unwrap();
  let fp = ctx.use_component_with(bad_comp, std::sync::Arc::new(WasmPluginConfig::default()), cordis_core::FiberOptions::default()).unwrap();
  let denied_policy = fp.await_active().await.expect_err("disallowed WasmWasiPolicy::env key must fail in WasmStoreState::new");
  let denied_msg = denied_policy.to_string();
  assert!(
    denied_msg.contains("capability denied") && denied_msg.contains("LEAKED_POLICY_KEY") && denied_msg.contains("allowed_env"),
    "expected CapabilityDenied naming LEAKED_POLICY_KEY and allowed_env, got: {denied_msg}"
  );
  let _ = fp.dispose().await;
}
