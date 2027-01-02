use super::common::{self, compile_bytes, permissive_loader};
use super::common_wat::{build_wasi_cli_command_wasm, build_wasi_cli_echo_wasm, build_wasi_cli_exit_code_wasm, build_wasi_cli_stdio_wasm};
use cordis_core::{Context, Inject};
use cordis_package_wasm::{CompileOptions, WasmComponentWorld, WasmPluginConfig, WasmPluginManifest, WasmResourceLimits, WasmTrapKind, WasmWasiPolicy};

#[tokio::test]
async fn wasi_cli_command_world_detection_stdio_exit_codes_and_limits() {
  let ctx = Context::new();

  // 1. Standard wasi:cli/command component writing to stdout & stderr and returning Ok(()).
  let stdio_wasm = build_wasi_cli_stdio_wasm("hello stdout\n", "hello stderr\n");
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
  let err_wasm = build_wasi_cli_command_wasm("", "(i32.const 1)", "");
  let loader2 = permissive_loader(WasmResourceLimits::default());
  let compiled2 = compile_bytes(&loader2, "cli-err", err_wasm, CompileOptions::default()).await.unwrap();
  assert_eq!(compiled2.world(), WasmComponentWorld::WasiCliCommand);
  let (f2, h2, _) = common::mount_compiled(&ctx, &loader2, compiled2, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let out2 = h2.run_wasi_command().await.expect("Err(()) run returns exit_code 1");
  assert_eq!(out2.exit_code, 1);
  f2.dispose().await.unwrap();

  // 3. Calling wasi:cli/exit.exit-with-code(42) produces exit_code == 42.
  let exit_wasm = build_wasi_cli_exit_code_wasm(42);
  let compiled3 = compile_bytes(&loader2, "cli-exit-42", exit_wasm, CompileOptions::default()).await.unwrap();
  let (f3, h3, _) = common::mount_compiled(&ctx, &loader2, compiled3, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let out3 = h3.run_wasi_command().await.expect("exit-with-code(42) returns exit_code 42");
  assert_eq!(out3.exit_code, 42);
  f3.dispose().await.unwrap();

  // 4. Fuel exhaustion traps cleanly with OutOfFuel.
  let spin_wasm = build_wasi_cli_command_wasm("", "(loop $spin (br $spin)) (i32.const 0)", "");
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
  let echo_wasm = build_wasi_cli_echo_wasm();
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

  // Base policy retains BASE=1 (5 bytes) + SHARED=base (10 bytes) = 15 bytes when not overridden.
  // Adding K1 + 47-byte value (49 bytes) => merged total == 64 bytes (exact cap).
  let exact_env_bytes = h.run_wasi_command_with(WasiCommandInput::new().with_env([("K1", "v".repeat(47))])).await.expect("exact merged env byte cap (64) must succeed");
  assert_eq!(exact_env_bytes.exit_code, 0);
  // Adding K1 + 48-byte value (50 bytes) + 15 retained policy bytes => 65 > 64 (rejected).
  let over_env_bytes = h.run_wasi_command_with(WasiCommandInput::new().with_env([("K1", "v".repeat(48))])).await.expect_err("exceeding merged env byte cap (65 > 64) must fail");
  assert!(matches!(root_err(&over_env_bytes), WasmHostError::PayloadTooLarge { actual_bytes: 65, max_bytes: 64 }), "expected PayloadTooLarge for merged env bytes, got: {over_env_bytes:?}");
  // Overriding BASE and SHARED replaces their retained bytes rather than double-counting them:
  // BASE=1 (5) + SHARED=1 (7) + K1 + 50-byte value (52) => 64 bytes (allowed).
  let replaced_env_bytes = h
    .run_wasi_command_with(WasiCommandInput::new().with_env([("BASE", "1".to_owned()), ("SHARED", "1".to_owned()), ("K1", "v".repeat(50))]))
    .await
    .expect("overriding base keys replaces retained bytes");
  assert_eq!(replaced_env_bytes.exit_code, 0);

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

#[tokio::test]
async fn wasi_cli_i32_exit_does_not_poison_warm_instance_pool() {
  let wat = format!(
    r#"(component
      (import "wasi:cli/exit@0.2.0" (instance $exit_if
        (export "exit" (func (param "status" (result))))
      ))
      (alias export $exit_if "exit" (func $exit_fn))
      (core func $c_exit (canon lower (func $exit_fn)))
      {mem}
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "e" "exit" (func $exit (param i32)))
        (global $poisoned (mut i32) (i32.const 0))
        (func (export "apply") (param i32 i32) (result i32) {ok})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {ok})
        (func (export "dispose"))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (i32.store (i32.const 256) (global.get $poisoned))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 256))
          (i32.store (i32.const 520) (i32.const 4))
          (i32.const 512)
        )
        (func (export "run") (result i32)
          (global.set $poisoned (i32.const 99))
          (call $exit (i32.const 1))
          (i32.const 0)
        )
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "e" (instance (export "exit" (func $c_exit))))
      ))
      (func $run_lift (result (result)) (canon lift (core func $impl_inst "run")))
      (instance $run_exp (export "run" (func $run_lift)))
      (export "wasi:cli/run@0.2.0" (instance $run_exp))
      {lifts}
    )"#,
    mem = common::mem_mod_wat(1, 1024, ""),
    ok = common::OK_UNIT_WAT,
    lifts = common::GUEST_LIFTS_AND_EXPORT_WAT,
  );
  let wasm = wat::parse_str(&wat).expect("parse dual-export I32Exit component");

  let ctx = Context::new();
  let loader = permissive_loader(WasmResourceLimits { max_concurrent_instances: Some(1), ..WasmResourceLimits::default() });
  let compiled = compile_bytes(&loader, "i32-exit-pool", wasm, CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;

  // 1. Baseline call observes clean instance state (poisoned == 0).
  assert_eq!(handle.call_service("svc", "read", vec![]).await.unwrap(), 0u32.to_le_bytes().to_vec());

  // 2. run_wasi_command mutates global to 99 and unwinds via wasi:cli/exit (I32Exit(1)).
  let out = handle.run_wasi_command().await.expect("I32Exit should return exit code");
  assert_eq!(out.exit_code, 1);

  // 3. Subsequent call must run on a fresh instance (poisoned == 0), NOT the unwound instance (99).
  assert_eq!(handle.call_service("svc", "read", vec![]).await.unwrap(), 0u32.to_le_bytes().to_vec(), "unwound I32Exit instance must not be recycled into warm idle pool");
  fiber.dispose().await.unwrap();
}
