use super::common::{self, compile_bytes, permissive_loader};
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
      (func $run (result (result)) (canon lift (core func $i "run")))
      (instance $cli_run (export "run" (func $run)))
      (export "wasi:cli/run@0.2.0" (instance $cli_run))
    )"#
  );
  wat::parse_str(&wat).expect("parse cli_command_wat")
}

#[tokio::test]
async fn wasi_cli_command_world_detection_stdio_exit_codes_and_limits() {
  let ctx = Context::new();

  // 1. Standard wasi:cli/command component writing to stdout & stderr and returning Ok(()).
  let stdio_wat = r#"
    (component
      (import "wasi:io/error@0.2.0" (instance $io_err
        (export "error" (type (sub resource)))
      ))
      (alias export $io_err "error" (type $error))
      (import "wasi:io/streams@0.2.0" (instance $streams
        (alias outer 1 $error (type $se))
        (type $serr_def (variant (case "last-operation-failed" (own $se)) (case "closed")))
        (export "stream-error" (type $serr (eq $serr_def)))
        (export "output-stream" (type $out (sub resource)))
        (export "[method]output-stream.blocking-write-and-flush" (func
          (param "self" (borrow $out))
          (param "contents" (list u8))
          (result (result (error $serr)))))
      ))
      (alias export $streams "output-stream" (type $out))
      (import "wasi:cli/stdout@0.2.0" (instance $stdout
        (alias outer 1 $out (type $o))
        (export "get-stdout" (func (result (own $o))))
      ))
      (import "wasi:cli/stderr@0.2.0" (instance $stderr
        (alias outer 1 $out (type $e))
        (export "get-stderr" (func (result (own $e))))
      ))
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
      (func $run (result (result)) (canon lift (core func $i "run")))
      (instance $cli_run (export "run" (func $run)))
      (export "wasi:cli/run@0.2.0" (instance $cli_run))
    )
  "#;
  let stdio_wasm = wat::parse_str(stdio_wat).expect("parse stdio cli command WAT");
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
  let exit_code_wat = r#"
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
      (func $run (result (result)) (canon lift (core func $i "run")))
      (instance $cli_run (export "run" (func $run)))
      (export "wasi:cli/run@0.2.0" (instance $cli_run))
    )
  "#;
  let exit_wasm = wat::parse_str(exit_code_wat).expect("parse exit-with-code WAT");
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
