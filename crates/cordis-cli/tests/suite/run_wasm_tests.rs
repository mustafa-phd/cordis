use crate::common::common_wat::{WAT_CLI_RUN_EXPORT, WAT_CLI_STDOUT, WAT_IO_ERROR, WAT_STREAMS_OUT_BWF, build_wasi_cli_echo_wasm, build_wasi_cli_stdio_wasm};
#[cfg(feature = "builder")]
use crate::common::common_wat::{build_wasi_cli_command_wasm, build_wasi_cli_exit_code_wasm};
use crate::common::{TempDir, assert_err_contains, bmap, build_static_plugin_wasm, keygen, ps, sv, wr};
use cordis_cli::{CliAction, CliError, RunWasmOptions, WorkerConfig, extract_global_options, parse_args, run_wasm_command_with_io, show_command_help};
use cordis_package_wasm::{WasmWasiPreopenDir, WasmWasiPreopenMode};
#[cfg(feature = "builder")]
use std::io::Write as _;
#[cfg(feature = "builder")]
use std::process::{Command, Stdio};

fn preopen_probe_wasi_component_wasm() -> Vec<u8> {
  let wat = format!(
    r#"
    (component
      {WAT_IO_ERROR}
      {WAT_STREAMS_OUT_BWF}
      {WAT_CLI_STDOUT}
      (import "wasi:filesystem/types@0.2.0" (instance $ft
        (export "descriptor" (type $descriptor (sub resource)))
        (type $filesize' u64)
        (export "filesize" (type $filesize (eq $filesize')))
        (type $path-flags' (flags "symlink-follow"))
        (export "path-flags" (type $path-flags (eq $path-flags')))
        (type $open-flags' (flags "create" "directory" "exclusive" "truncate"))
        (export "open-flags" (type $open-flags (eq $open-flags')))
        (type $descriptor-flags' (flags "read" "write" "file-integrity-sync" "data-integrity-sync" "requested-write-sync" "mutate-directory"))
        (export "descriptor-flags" (type $descriptor-flags (eq $descriptor-flags')))
        (type $error-code' (enum "access" "would-block" "already" "bad-descriptor" "busy" "deadlock" "quota" "exist" "file-too-large" "illegal-byte-sequence" "in-progress" "interrupted" "invalid" "io" "is-directory" "loop" "too-many-links" "message-size" "name-too-long" "no-device" "no-entry" "no-lock" "insufficient-memory" "insufficient-space" "not-directory" "not-empty" "not-recoverable" "unsupported" "no-tty" "no-such-device" "overflow" "not-permitted" "pipe" "read-only" "invalid-seek" "text-file-busy" "cross-device"))
        (export "error-code" (type $error-code (eq $error-code')))
        (type $bdesc (borrow $descriptor))
        (type $odesc (own $descriptor))
        (export "[method]descriptor.open-at" (func
          (param "self" $bdesc)
          (param "path-flags" $path-flags)
          (param "path" string)
          (param "open-flags" $open-flags)
          (param "flags" $descriptor-flags)
          (result (result $odesc (error $error-code)))))
        (export "[method]descriptor.read" (func
          (param "self" $bdesc)
          (param "length" $filesize)
          (param "offset" $filesize)
          (result (result (tuple (list u8) bool) (error $error-code)))))
      ))
      (alias export $ft "descriptor" (type $d))
      (type $od (own $d))
      (type $pe (tuple $od string))
      (import "wasi:filesystem/preopens@0.2.0" (instance $fp
        (export "get-directories" (func (result (list $pe))))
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
        (data (i32.const 1024) "dirs=0\n")
        (data (i32.const 1040) "dir=")
        (data (i32.const 1056) "\nread=")
        (data (i32.const 1072) "\nwrite=ok\n")
        (data (i32.const 1088) "\nwrite=denied\n")
        (data (i32.const 1120) "hello.txt")
        (data (i32.const 1140) "out.txt")
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "realloc" (core func $realloc))
      (alias export $stdout "get-stdout" (func $get_out))
      (alias export $streams "[method]output-stream.blocking-write-and-flush" (func $write_fn))
      (alias export $fp "get-directories" (func $get_dirs))
      (alias export $ft "[method]descriptor.open-at" (func $open_at))
      (alias export $ft "[method]descriptor.read" (func $desc_read))
      (core func $c_out (canon lower (func $get_out)))
      (core func $c_write (canon lower (func $write_fn) (memory $mem)))
      (core func $c_dirs (canon lower (func $get_dirs) (memory $mem) (realloc $realloc)))
      (core func $c_open (canon lower (func $open_at) (memory $mem)))
      (core func $c_read (canon lower (func $desc_read) (memory $mem) (realloc $realloc)))
      (core module $m
        (import "w" "memory" (memory 2))
        (import "w" "get-stdout" (func $get_stdout (result i32)))
        (import "w" "write" (func $write (param i32 i32 i32 i32)))
        (import "w" "get-dirs" (func $get_dirs (param i32)))
        (import "w" "open-at" (func $open_at (param i32 i32 i32 i32 i32 i32 i32)))
        (import "w" "desc-read" (func $desc_read (param i32 i64 i64 i32)))
        (func (export "run") (result i32)
          (local $out i32)
          (local $ptr i32)
          (local $len i32)
          (local $dir_fd i32)
          (local $file_fd i32)
          (local.set $out (call $get_stdout))
          (call $get_dirs (i32.const 2048))
          (local.set $ptr (i32.load (i32.const 2048)))
          (local.set $len (i32.load (i32.const 2052)))
          (if (i32.eqz (local.get $len))
            (then
              (call $write (local.get $out) (i32.const 1024) (i32.const 7) (i32.const 4096))
              (return (i32.const 0))
            )
          )
          ;; Each tuple (own<descriptor>, string) is 12 bytes: fd(i32), ptr(i32), len(i32)
          (local.set $dir_fd (i32.load (local.get $ptr)))
          (call $write (local.get $out) (i32.const 1040) (i32.const 4) (i32.const 4096))
          (call $write (local.get $out) (i32.load (i32.add (local.get $ptr) (i32.const 4))) (i32.load (i32.add (local.get $ptr) (i32.const 8))) (i32.const 4096))

          ;; Open "hello.txt" read-only (descriptor-flags = 1 = read)
          (call $write (local.get $out) (i32.const 1056) (i32.const 6) (i32.const 4096))
          (call $open_at (local.get $dir_fd) (i32.const 0) (i32.const 1120) (i32.const 9) (i32.const 0) (i32.const 1) (i32.const 2100))
          (if (i32.eqz (i32.load8_u (i32.const 2100)))
            (then
              (local.set $file_fd (i32.load (i32.const 2104)))
              (call $desc_read (local.get $file_fd) (i64.const 128) (i64.const 0) (i32.const 2200))
              (if (i32.eqz (i32.load8_u (i32.const 2200)))
                (then
                  (call $write (local.get $out) (i32.load (i32.const 2204)) (i32.load (i32.const 2208)) (i32.const 4096))
                )
              )
            )
          )

          ;; Attempt to open "out.txt" with open-flags=create(1), descriptor-flags=write(2)
          (call $open_at (local.get $dir_fd) (i32.const 0) (i32.const 1140) (i32.const 7) (i32.const 1) (i32.const 2) (i32.const 2300))
          (if (i32.eqz (i32.load8_u (i32.const 2300)))
            (then (call $write (local.get $out) (i32.const 1072) (i32.const 10) (i32.const 4096)))
            (else (call $write (local.get $out) (i32.const 1088) (i32.const 14) (i32.const 4096)))
          )
          (i32.const 0)
        )
      )
      (core instance $i (instantiate $m (with "w" (instance
        (export "memory" (memory $mem))
        (export "get-stdout" (func $c_out))
        (export "write" (func $c_write))
        (export "get-dirs" (func $c_dirs))
        (export "open-at" (func $c_open))
        (export "desc-read" (func $c_read))
      ))))
      {WAT_CLI_RUN_EXPORT}
    )
  "#
  );
  wat::parse_str(&wat).expect("parse preopen probe WASI component WAT")
}

fn cordis_plugin_world_wasm() -> Vec<u8> {
  build_static_plugin_wasm(b"ok", b"ok")
}

#[test]
fn extract_global_options_stops_at_run_wasm_target_and_preserves_yaml_behavior() {
  let (g1, out1) = extract_global_options(&sv(&["run", "./tool.wasm", "-q", "--verbose", "-C", "/tmp", "--color", "always", "arg1"])).unwrap();
  assert!(!g1.quiet && !g1.verbose && g1.cwd.is_none());
  assert_eq!(out1, sv(&["run", "./tool.wasm", "-q", "--verbose", "-C", "/tmp", "--color", "always", "arg1"]));

  let (g2, out2) = extract_global_options(&sv(&["-q", "run", "--allow-unsigned-wasm", "./tool.wasm", "--verbose"])).unwrap();
  assert!(g2.quiet && !g2.verbose);
  assert_eq!(out2, sv(&["run", "--allow-unsigned-wasm", "./tool.wasm", "--verbose"]));

  let (g3, out3) = extract_global_options(&sv(&["start", "./tool.wasm", "-q"])).unwrap();
  assert!(!g3.quiet);
  assert_eq!(out3, sv(&["start", "./tool.wasm", "-q"]));

  let (g4, out4) = extract_global_options(&sv(&["run", "./cordis.yml", "-q"])).unwrap();
  assert!(g4.quiet);
  assert_eq!(out4, sv(&["run", "./cordis.yml"]));
}

#[test]
fn parse_args_routes_wasm_targets_and_rejects_app_only_flags() {
  let help = show_command_help("run").expect("run help");
  assert!(help.contains("cordis run [config | wasm] [options] [-- args...]"), "help missing updated usage:\n{help}");
  assert!(help.contains("--env <KEY=VALUE>"), "help missing --env:\n{help}");

  let act =
    parse_args(&sv(&["run", "--allow-unsigned-wasm", "--dir", ".", "--env", "FOO=bar", "--env-allow", "HOME", "./tool.wasm", "--verbose", "-q", "input.txt"]), WorkerConfig::default()).unwrap();
  assert_eq!(
    act,
    CliAction::RunWasm(RunWasmOptions {
      wasm_path: "./tool.wasm".into(),
      guest_args: sv(&["--verbose", "-q", "input.txt"]),
      wasm_profile: None,
      wasm_manifest: None,
      env_allow: sv(&["HOME"]),
      env: vec![("FOO".into(), "bar".into())],
      preopened_dirs: vec![WasmWasiPreopenDir { host_path: ".".into(), guest_path: ".".into(), mode: WasmWasiPreopenMode::ReadOnly }],
      trust_keys: vec![],
      allow_unsigned_wasm: true,
      require_provenance: false,
      provenance_builders: vec![],
      provenance_build_types: vec![],
      provenance_max_age_secs: None,
      provenance_min_finished_on_unix_secs: None,
      listen: None,
      host: None,
      port: None,
      variables: vec![],
      kv_store: None,
      blob_store: None,
      allow_loopback_http: false,
      ..Default::default()
    })
  );

  // Explicit `--` separation after `.wasm` strips the single separator and passes guest flags verbatim.
  let sep_after = parse_args(&sv(&["run", "--allow-unsigned-wasm", "./tool.wasm", "--", "--help", "--daemon"]), WorkerConfig::default()).unwrap();
  match sep_after {
    CliAction::RunWasm(o) => assert_eq!(o.guest_args, sv(&["--help", "--daemon"])),
    other => panic!("expected RunWasm, got {other:?}"),
  }

  // Explicit `--` before `.wasm` passes trailing flags verbatim and preserves a subsequent `--`.
  let sep_before = parse_args(&sv(&["run", "--allow-unsigned-wasm", "--", "./tool.wasm", "--", "--verbose"]), WorkerConfig::default()).unwrap();
  match sep_before {
    CliAction::RunWasm(o) => assert_eq!(o.guest_args, sv(&["--", "--verbose"])),
    other => panic!("expected RunWasm, got {other:?}"),
  }

  // App-only flags must fail with CliError::Syntax (exit code 2).
  let app_only_cases: &[&[&str]] = &[
    &["run", "--daemon", "./tool.wasm"],
    &["run", "--watch", "./tool.wasm"],
    &["run", "--in-process", "./tool.wasm"],
    &["run", "--config", "server.port=8080", "./tool.wasm"],
    &["run", "--mode", "prod", "./tool.wasm"],
    &["run", "--log-file", "app.log", "./tool.wasm"],
    &["run", "--wasm", "./other.wasm", "./tool.wasm"],
  ];
  for case in app_only_cases {
    let err = parse_args(&sv(case), WorkerConfig::default()).unwrap_err();
    assert!(matches!(err, CliError::Syntax(_)), "expected syntax error for {case:?}, got {err:?}");
  }

  // Standalone WASI HTTP & Cloud flags are accepted on `.wasm` targets.
  let http_act = parse_args(
    &sv(&[
      "run", "--listen", "127.0.0.1:9090", "--host", "127.0.0.1", "--port", "8080", "--variable", "API_KEY=secret", "--kv-store", "./kv.bin", "--blob-store", "./blobs", "--allow-loopback-http",
      "./proxy.wasm",
    ]),
    WorkerConfig::default(),
  )
  .unwrap();
  match http_act {
    CliAction::RunWasm(o) => {
      assert_eq!(o.listen.as_deref(), Some("127.0.0.1:9090"));
      assert_eq!(o.host.as_deref(), Some("127.0.0.1"));
      assert_eq!(o.port, Some(8080));
      assert_eq!(o.variables, vec![("API_KEY".into(), "secret".into())]);
      assert_eq!(o.kv_store.as_deref(), Some("./kv.bin"));
      assert_eq!(o.blob_store.as_deref(), Some("./blobs"));
      assert!(o.allow_loopback_http);
    }
    other => panic!("expected RunWasm, got {other:?}"),
  }

  // `--env` is rejected on YAML config targets and malformed `--env` values are rejected.
  assert!(matches!(parse_args(&sv(&["run", "./cordis.yml", "--env", "FOO=bar"]), WorkerConfig::default()), Err(CliError::Syntax(_))));
  assert!(matches!(parse_args(&sv(&["run", "--env", "MISSING_EQ", "./tool.wasm"]), WorkerConfig::default()), Err(CliError::Syntax(_))));
  assert!(matches!(parse_args(&sv(&["run", "--env", "=val", "./tool.wasm"]), WorkerConfig::default()), Err(CliError::Syntax(_))));
  assert!(matches!(parse_args(&sv(&["run", "--wasm-manifest", "a.json", "--wasm-manifest", "b.json", "./tool.wasm"]), WorkerConfig::default()), Err(CliError::Syntax(_))));

  // YAML config target still parses into CliAction::Run without regression.
  assert!(matches!(parse_args(&sv(&["run", "./cordis.yml", "--port", "8080"]), WorkerConfig::default()), Ok(CliAction::Run(_))));
}

#[tokio::test]
async fn run_wasm_command_with_io_handles_args_env_stdin_preopens_signatures_and_world_mismatch() {
  let dir = TempDir::new("cordis-run-wasm-inproc");
  let echo_path = dir.path().join("echo.wasm");
  let preopen_path = dir.path().join("preopen.wasm");
  let plugin_path = dir.path().join("plugin.wasm");
  let mount_dir = dir.path().join("data");
  std::fs::create_dir_all(&mount_dir).unwrap();
  wr(mount_dir.join("hello.txt"), b"hi-from-dir");
  wr(&echo_path, build_wasi_cli_echo_wasm());
  wr(&preopen_path, preopen_probe_wasi_component_wasm());
  wr(&plugin_path, cordis_plugin_world_wasm());

  // 1. Echo stdin, argv, env-allow + --env override (and deny ungranted host env).
  let host_env = bmap(&[("HOST_ONLY", "from-host"), ("SHARED", "host-val"), ("SECRET", "do-not-leak")]);
  let out = run_wasm_command_with_io(
    &RunWasmOptions {
      wasm_path: ps(&echo_path),
      guest_args: sv(&["arg1", "--guest-flag"]),
      env_allow: sv(&["HOST_ONLY", "SHARED"]),
      env: vec![("FOO".into(), "bar".into()), ("SHARED".into(), "cli-override".into())],
      allow_unsigned_wasm: true,
      ..Default::default()
    },
    Some(b"piped-bytes".to_vec()),
    Some(&host_env),
  )
  .await
  .expect("echo component must succeed");
  assert_eq!(out.exit_code, 0);
  assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("stdin=piped-bytes\nargs={},arg1,--guest-flag\nenv=FOO=bar,HOST_ONLY=from-host,SHARED=cli-override\n", ps(&echo_path)));
  assert!(out.stderr.is_empty());

  // 2. Preopened dir isolation: no --dir => dirs=0; :ro => read ok, write denied; :rw => write ok.
  let no_dir = run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&preopen_path), allow_unsigned_wasm: true, ..Default::default() }, None, None).await.unwrap();
  assert_eq!(String::from_utf8(no_dir.stdout).unwrap(), "dirs=0\n");

  let ro_dir = run_wasm_command_with_io(
    &RunWasmOptions {
      wasm_path: ps(&preopen_path),
      preopened_dirs: vec![WasmWasiPreopenDir { host_path: ps(&mount_dir), guest_path: "/mnt".into(), mode: WasmWasiPreopenMode::ReadOnly }],
      allow_unsigned_wasm: true,
      ..Default::default()
    },
    None,
    None,
  )
  .await
  .unwrap();
  assert_eq!(String::from_utf8(ro_dir.stdout).unwrap(), "dir=/mnt\nread=hi-from-dir\nwrite=denied\n");

  let rw_dir = run_wasm_command_with_io(
    &RunWasmOptions {
      wasm_path: ps(&preopen_path),
      preopened_dirs: vec![WasmWasiPreopenDir { host_path: ps(&mount_dir), guest_path: "/mnt".into(), mode: WasmWasiPreopenMode::ReadWrite }],
      allow_unsigned_wasm: true,
      ..Default::default()
    },
    None,
    None,
  )
  .await
  .unwrap();
  assert_eq!(String::from_utf8(rw_dir.stdout).unwrap(), "dir=/mnt\nread=hi-from-dir\nwrite=ok\n");
  assert!(mount_dir.join("out.txt").exists());

  // 3. Strict ML-DSA-65 signature enforcement by default; signed component + --trust-key succeeds.
  assert_err_contains(run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&echo_path), allow_unsigned_wasm: false, ..Default::default() }, None, None).await, "signature");
  let sk = dir.path().join("test.sk");
  let pk = dir.path().join("test.pk");
  keygen(&sk, &pk, true).unwrap();
  cordis_cli::run_sign_wasm(&cordis_cli::SignWasmOptions { wasm_path: ps(&echo_path), secret_key_path: ps(&sk), ..Default::default() }).unwrap();
  let signed_out = run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&echo_path), trust_keys: vec![ps(&pk)], allow_unsigned_wasm: false, ..Default::default() }, None, None)
    .await
    .expect("signed component with trusted key must succeed");
  assert_eq!(signed_out.exit_code, 0);

  // 4. Wrong component world returns a clear error.
  assert_err_contains(run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&plugin_path), allow_unsigned_wasm: true, ..Default::default() }, None, None).await, "wasi:cli/run");
}

#[cfg(feature = "builder")]
#[test]
fn cordis_binary_run_wasm_cli_end_to_end() {
  let dir = TempDir::new("cordis-run-wasm-cli");
  let bin = env!("CARGO_BIN_EXE_cordis");
  let echo_path = dir.path().join("echo.wasm");
  let stdio_path = dir.path().join("stdio.wasm");
  let exit42_path = dir.path().join("exit42.wasm");
  let err1_path = dir.path().join("err1.wasm");
  let plugin_path = dir.path().join("plugin.wasm");
  wr(&echo_path, build_wasi_cli_echo_wasm());
  wr(&stdio_path, build_wasi_cli_stdio_wasm("out-line\n", "err-line\n"));
  wr(&exit42_path, build_wasi_cli_exit_code_wasm(42));
  wr(&err1_path, build_wasi_cli_command_wasm("", "(i32.const 1)", ""));
  wr(&plugin_path, cordis_plugin_world_wasm());

  // 1. Piped stdin + guest flags (including -q / --verbose) + --env + --env-allow.
  let mut child = Command::new(bin)
    .args(["run", "--allow-unsigned-wasm", "--env", "FOO=bar", "--env-allow", "ALLOW_ME", echo_path.to_str().unwrap(), "arg1", "--guest-flag", "-q", "--verbose"])
    .env("ALLOW_ME", "visible")
    .env("HIDDEN_HOST", "secret")
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
  child.stdin.take().unwrap().write_all(b"hello-pipe").unwrap();
  let out = child.wait_with_output().unwrap();
  assert_eq!(out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out.stderr));
  assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("stdin=hello-pipe\nargs={},arg1,--guest-flag,-q,--verbose\nenv=ALLOW_ME=visible,FOO=bar\n", ps(&echo_path)));
  assert!(out.stderr.is_empty(), "expected clean stderr, got: {}", String::from_utf8_lossy(&out.stderr));

  // 2. Stdout and stderr separation with zero Cordis framing.
  let stdio_out = Command::new(bin).args(["run", "--allow-unsigned-wasm", stdio_path.to_str().unwrap()]).stdin(Stdio::null()).output().unwrap();
  assert_eq!(stdio_out.status.code(), Some(0));
  assert_eq!(stdio_out.stdout, b"out-line\n");
  assert_eq!(stdio_out.stderr, b"err-line\n");

  // 3. Non-zero exit codes propagate verbatim (both I32Exit(42) and Err(()) -> 1).
  let ex42 = Command::new(bin).args(["run", "--allow-unsigned-wasm", exit42_path.to_str().unwrap()]).stdin(Stdio::null()).output().unwrap();
  assert_eq!(ex42.status.code(), Some(42));
  assert!(ex42.stdout.is_empty() && ex42.stderr.is_empty());

  let ex1 = Command::new(bin).args(["run", "--allow-unsigned-wasm", err1_path.to_str().unwrap()]).stdin(Stdio::null()).output().unwrap();
  assert_eq!(ex1.status.code(), Some(1));

  // 4. App-only flag exits with code 2 and actionable stderr message.
  let bad_flag = Command::new(bin).args(["run", "--daemon", echo_path.to_str().unwrap()]).stdin(Stdio::null()).output().unwrap();
  assert_eq!(bad_flag.status.code(), Some(2));
  assert!(bad_flag.stdout.is_empty());
  assert!(String::from_utf8_lossy(&bad_flag.stderr).contains("--daemon"));

  // 5. Wrong world exits with code 1 and clear stderr message.
  let wrong_world = Command::new(bin).args(["run", "--allow-unsigned-wasm", plugin_path.to_str().unwrap()]).stdin(Stdio::null()).output().unwrap();
  assert_eq!(wrong_world.status.code(), Some(1));
  assert!(wrong_world.stdout.is_empty());
  assert!(String::from_utf8_lossy(&wrong_world.stderr).contains("wasi:cli/run"));

  // 6. Unsigned component rejected by default (exit code 1).
  let unsigned = Command::new(bin).args(["run", echo_path.to_str().unwrap()]).stdin(Stdio::null()).output().unwrap();
  assert_eq!(unsigned.status.code(), Some(1));
  assert!(unsigned.stdout.is_empty());
}

#[tokio::test]
async fn run_wasm_command_with_io_enforces_manifest_allowed_env_ceiling() {
  let dir = TempDir::new("cordis-run-wasm-env-ceiling");
  let echo_path = dir.path().join("echo.wasm");
  let manifest_path = dir.path().join("echo.manifest.postcard");
  wr(&echo_path, build_wasi_cli_echo_wasm());

  let manifest = cordis_package_wasm::WasmPluginManifest::new("echo-tool").with_allowed_env(["ALLOWED_KEY"]);
  wr(&manifest_path, postcard::to_allocvec(&manifest).unwrap());

  // 1. Explicit --env key inside manifest allowed_env succeeds.
  let ok_out = run_wasm_command_with_io(
    &RunWasmOptions { wasm_path: ps(&echo_path), wasm_manifest: Some(ps(&manifest_path)), env: vec![("ALLOWED_KEY".into(), "ok-val".into())], allow_unsigned_wasm: true, ..Default::default() },
    None,
    None,
  )
  .await
  .expect("allowed --env key must succeed");
  assert_eq!(ok_out.exit_code, 0);
  assert_eq!(String::from_utf8(ok_out.stdout).unwrap(), format!("stdin=\nargs={}\nenv=ALLOWED_KEY=ok-val\n", ps(&echo_path)));

  // 2. Explicit --env key outside manifest allowed_env fails fast with capability error.
  let err = run_wasm_command_with_io(
    &RunWasmOptions { wasm_path: ps(&echo_path), wasm_manifest: Some(ps(&manifest_path)), env: vec![("SECRET_KEY".into(), "leaked".into())], allow_unsigned_wasm: true, ..Default::default() },
    None,
    None,
  )
  .await
  .expect_err("disallowed --env key must fail against manifest ceiling");
  assert!(err.contains("capability denied") && err.contains("SECRET_KEY") && err.contains("allowed_env"), "unexpected error: {err}");

  // 3. Explicit host_env with opts.env_allow:
  //    3a. ALLOWED_KEY succeeds and prints value from host_env.
  let host_env_with_secret = std::collections::BTreeMap::from([("ALLOWED_KEY".to_owned(), "host-ok".to_owned()), ("SECRET_KEY".to_owned(), "host-secret".to_owned())]);
  let allow_ok = run_wasm_command_with_io(
    &RunWasmOptions { wasm_path: ps(&echo_path), wasm_manifest: Some(ps(&manifest_path)), env_allow: vec!["ALLOWED_KEY".into()], allow_unsigned_wasm: true, ..Default::default() },
    None,
    Some(&host_env_with_secret),
  )
  .await
  .expect("allowed --env-allow key present in host_env must succeed");
  assert_eq!(allow_ok.exit_code, 0);
  assert_eq!(String::from_utf8(allow_ok.stdout).unwrap(), format!("stdin=\nargs={}\nenv=ALLOWED_KEY=host-ok\n", ps(&echo_path)));

  //    3b. SECRET_KEY present in host_env fails fast with capability denial.
  let allow_denied = run_wasm_command_with_io(
    &RunWasmOptions { wasm_path: ps(&echo_path), wasm_manifest: Some(ps(&manifest_path)), env_allow: vec!["SECRET_KEY".into()], allow_unsigned_wasm: true, ..Default::default() },
    None,
    Some(&host_env_with_secret),
  )
  .await
  .expect_err("disallowed --env-allow key present in host_env must fail with capability denial");
  assert!(allow_denied.contains("capability denied") && allow_denied.contains("SECRET_KEY") && allow_denied.contains("allowed_env"), "unexpected error: {allow_denied}");

  //    3c. SECRET_KEY absent from host_env succeeds without exposing any secret.
  let host_env_without_secret = std::collections::BTreeMap::from([("ALLOWED_KEY".to_owned(), "host-ok".to_owned())]);
  let allow_absent = run_wasm_command_with_io(
    &RunWasmOptions { wasm_path: ps(&echo_path), wasm_manifest: Some(ps(&manifest_path)), env_allow: vec!["SECRET_KEY".into()], allow_unsigned_wasm: true, ..Default::default() },
    None,
    Some(&host_env_without_secret),
  )
  .await
  .expect("absent --env-allow key in host_env must succeed without exposing");
  assert_eq!(allow_absent.exit_code, 0);
  assert_eq!(String::from_utf8(allow_absent.stdout).unwrap(), format!("stdin=\nargs={}\nenv=\n", ps(&echo_path)));
}

fn large_memory_wasi_component_wasm(pages: u32) -> Vec<u8> {
  let wat = format!(
    r#"
    (component
      (core module $m
        (memory {pages})
        (func (export "run") (result i32) (i32.const 0))
      )
      (core instance $i (instantiate $m))
      {WAT_CLI_RUN_EXPORT}
    )
  "#
  );
  wat::parse_str(&wat).expect("parse large-memory WASI component WAT")
}

#[tokio::test]
async fn run_wasm_promotes_manifest_profile_and_clamps_explicit_cli_profile() {
  let dir = TempDir::new("cordis-run-wasm-profile-promote");
  let big_mem_path = dir.path().join("big-mem.wasm");
  let manifest_path = dir.path().join("big-mem.manifest.postcard");
  // 300 pages = 19.2 MiB (> 16 MiB Minimal limit, < 64 MiB Standard limit).
  wr(&big_mem_path, large_memory_wasi_component_wasm(300));

  let mut std_manifest = cordis_package_wasm::WasmPluginManifest::new("big-mem-tool");
  std_manifest.profile = Some(cordis_package_wasm::WasmResourceProfile::Standard);
  wr(&manifest_path, postcard::to_allocvec(&std_manifest).unwrap());

  // 1. Omitted --wasm-profile promotes to manifest.profile (Standard) and succeeds.
  let ok_out = run_wasm_command_with_io(
    &RunWasmOptions { wasm_path: ps(&big_mem_path), wasm_manifest: Some(ps(&manifest_path)), wasm_profile: None, allow_unsigned_wasm: true, ..Default::default() },
    None,
    None,
  )
  .await
  .expect("omitted --wasm-profile must promote to Standard manifest profile");
  assert_eq!(ok_out.exit_code, 0);

  // 2. Unverified disk sidecar MUST NOT promote profile when --wasm-manifest is omitted (even with --allow-unsigned-wasm).
  let sidecar_path = dir.path().join("big-mem.wasm.postcard");
  wr(&sidecar_path, postcard::to_allocvec(&std_manifest).unwrap());
  let unsigned_sidecar_err = run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&big_mem_path), wasm_profile: None, allow_unsigned_wasm: true, ..Default::default() }, None, None)
    .await
    .expect_err("unsigned disk sidecar must not promote profile above Minimal");
  assert!(unsigned_sidecar_err.contains("memory") || unsigned_sidecar_err.contains("limit"), "unexpected error: {unsigned_sidecar_err}");

  // 2b. Validly signed Standard sidecar with matching trust key DOES promote profile after signature verification.
  let sk = dir.path().join("sign.sk");
  let pk = dir.path().join("sign.pk");
  cordis_cli::run_keygen(&cordis_cli::KeygenOptions {
    out_secret: ps(&sk),
    out_public: ps(&pk),
    role: Default::default(),
    out_trust_store: None,
    encrypt: false,
    password_stdin: false,
    force: true,
    json: false,
  })
  .unwrap();
  cordis_cli::run_sign_wasm(&cordis_cli::SignWasmOptions { wasm_path: ps(&big_mem_path), secret_key_path: ps(&sk), manifest_path: Some(ps(&sidecar_path)), ..Default::default() }).unwrap();
  let verified_sidecar_out =
    run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&big_mem_path), wasm_profile: None, trust_keys: vec![ps(&pk)], allow_unsigned_wasm: false, ..Default::default() }, None, None)
      .await
      .expect("validly signed sidecar Standard manifest must promote after verification");
  assert_eq!(verified_sidecar_out.exit_code, 0);

  // 2c. Tampered sidecar claiming Polyglot is rejected in strict mode and refused promotion under --allow-unsigned-wasm.
  let mut poly_manifest = std_manifest.clone();
  poly_manifest.profile = Some(cordis_package_wasm::WasmResourceProfile::Polyglot);
  wr(&sidecar_path, postcard::to_allocvec(&poly_manifest).unwrap());
  assert_err_contains(
    run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&big_mem_path), wasm_profile: None, trust_keys: vec![ps(&pk)], allow_unsigned_wasm: false, ..Default::default() }, None, None).await,
    "verification failed",
  );
  let tampered_unsigned_err =
    run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&big_mem_path), wasm_profile: None, trust_keys: vec![ps(&pk)], allow_unsigned_wasm: true, ..Default::default() }, None, None)
      .await
      .expect_err("tampered sidecar must not promote profile under --allow-unsigned-wasm");
  assert!(tampered_unsigned_err.contains("memory") || tampered_unsigned_err.contains("limit"), "unexpected error: {tampered_unsigned_err}");
  let _ = std::fs::remove_file(&sidecar_path);
  let _ = std::fs::remove_file(dir.path().join("big-mem.wasm.ml-dsa-65.sig"));

  // 3. Explicit --wasm-profile minimal still clamps Standard manifest back to Minimal ceiling.
  let clamped_err = run_wasm_command_with_io(
    &RunWasmOptions {
      wasm_path: ps(&big_mem_path),
      wasm_manifest: Some(ps(&manifest_path)),
      wasm_profile: Some(cordis_package_wasm::WasmResourceProfile::Minimal),
      allow_unsigned_wasm: true,
      ..Default::default()
    },
    None,
    None,
  )
  .await
  .expect_err("explicit --wasm-profile minimal must clamp Standard manifest");
  assert!(clamped_err.contains("memory") || clamped_err.contains("limit"), "unexpected error: {clamped_err}");

  // 4. Invalid manifest limit overrides fail fast before execution.
  let mut bad_manifest = cordis_package_wasm::WasmPluginManifest::new("bad-limits");
  bad_manifest.limits = Some(cordis_package_wasm::WasmManifestLimits { max_memory_bytes: Some(0), ..Default::default() });
  let bad_manifest_path = dir.path().join("bad-limits.postcard");
  wr(&bad_manifest_path, postcard::to_allocvec(&bad_manifest).unwrap());
  assert_err_contains(
    run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&big_mem_path), wasm_manifest: Some(ps(&bad_manifest_path)), allow_unsigned_wasm: true, ..Default::default() }, None, None).await,
    "max_memory_bytes",
  );
}

#[cfg(feature = "builder")]
#[test]
fn cordis_binary_run_wasm_applies_manifest_max_payload_bytes_to_piped_stdin() {
  let dir = TempDir::new("cordis-run-wasm-stdin-limit");
  let bin = env!("CARGO_BIN_EXE_cordis");
  let echo_path = dir.path().join("echo.wasm");
  let manifest_path = dir.path().join("echo.manifest.postcard");
  wr(&echo_path, build_wasi_cli_echo_wasm());

  let mut manifest = cordis_package_wasm::WasmPluginManifest::new("stdin-bounded");
  manifest.limits = Some(cordis_package_wasm::WasmManifestLimits { max_payload_bytes: Some(256), ..Default::default() });
  wr(&manifest_path, postcard::to_allocvec(&manifest).unwrap());

  // 1. Piped stdin within manifest max_payload_bytes (256) succeeds.
  let mut ok_child = Command::new(bin)
    .args(["run", "--allow-unsigned-wasm", "--wasm-manifest", manifest_path.to_str().unwrap(), echo_path.to_str().unwrap()])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
  ok_child.stdin.take().unwrap().write_all(b"12345678").unwrap();
  let ok_out = ok_child.wait_with_output().unwrap();
  assert_eq!(ok_out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&ok_out.stderr));
  assert!(String::from_utf8_lossy(&ok_out.stdout).starts_with("stdin=12345678\n"));

  // 2. Piped stdin exceeding manifest max_payload_bytes (256) fails with clear size error.
  let mut err_child = Command::new(bin)
    .args(["run", "--allow-unsigned-wasm", "--wasm-manifest", manifest_path.to_str().unwrap(), echo_path.to_str().unwrap()])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
  let _ = err_child.stdin.take().unwrap().write_all(&[b'x'; 300]);
  let err_out = err_child.wait_with_output().unwrap();
  assert_eq!(err_out.status.code(), Some(1));
  assert!(String::from_utf8_lossy(&err_out.stderr).contains("256 bytes"), "unexpected stderr: {}", String::from_utf8_lossy(&err_out.stderr));
}

fn pad_component_with_custom_section(base: &[u8], target_min_bytes: usize) -> Vec<u8> {
  let mut out = base.to_vec();
  if out.len() >= target_min_bytes {
    return out;
  }
  let name = b"pad";
  let payload_len = (target_min_bytes - out.len()).max(16);
  let section_len = 1 + name.len() + payload_len;
  out.push(0x00); // custom section id
  // LEB128 encode section_len
  let mut rem = section_len;
  loop {
    let mut byte = (rem & 0x7f) as u8;
    rem >>= 7;
    if rem != 0 {
      byte |= 0x80;
    }
    out.push(byte);
    if rem == 0 {
      break;
    }
  }
  out.push(name.len() as u8);
  out.extend_from_slice(name);
  out.resize(out.len() + payload_len, 0u8);
  out
}

#[tokio::test]
async fn run_wasm_signed_polyglot_exceeding_32mib_and_explicit_profile_clamp() {
  let dir = TempDir::new("cordis-run-wasm-polyglot-cap");
  let wasm_path = dir.path().join("polyglot-big.wasm");
  // 33 MiB (> Standard 32 MiB max_wasm_bytes, < Polyglot 64 MiB max_wasm_bytes).
  let big_wasm = pad_component_with_custom_section(&build_wasi_cli_echo_wasm(), 33 * 1024 * 1024);
  wr(&wasm_path, &big_wasm);

  let sk = dir.path().join("poly.sk");
  let pk = dir.path().join("poly.pk");
  cordis_cli::run_keygen(&cordis_cli::KeygenOptions {
    out_secret: ps(&sk),
    out_public: ps(&pk),
    role: Default::default(),
    out_trust_store: None,
    encrypt: false,
    password_stdin: false,
    force: true,
    json: false,
  })
  .unwrap();

  let sidecar_path = dir.path().join("polyglot-big.wasm.postcard");
  let mut poly_manifest = cordis_package_wasm::WasmPluginManifest::new("polyglot-big");
  poly_manifest.profile = Some(cordis_package_wasm::WasmResourceProfile::Polyglot);
  wr(&sidecar_path, postcard::to_allocvec(&poly_manifest).unwrap());
  cordis_cli::run_sign_wasm(&cordis_cli::SignWasmOptions { wasm_path: ps(&wasm_path), secret_key_path: ps(&sk), manifest_path: Some(ps(&sidecar_path)), ..Default::default() }).unwrap();

  // 1. Omitted --wasm-profile accepts signed Polyglot component >32 MiB.
  let ok = run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&wasm_path), trust_keys: vec![ps(&pk)], ..Default::default() }, None, None)
    .await
    .expect("omitted --wasm-profile must accept signed Polyglot >32 MiB");
  assert_eq!(ok.exit_code, 0);

  // 2. Explicit --wasm-profile standard clamps pre_verify_max to 32 MiB and rejects the >32 MiB bundle.
  let clamped = run_wasm_command_with_io(
    &RunWasmOptions { wasm_path: ps(&wasm_path), wasm_profile: Some(cordis_package_wasm::WasmResourceProfile::Standard), trust_keys: vec![ps(&pk)], ..Default::default() },
    None,
    None,
  )
  .await
  .expect_err("explicit --wasm-profile standard must reject >32 MiB Polyglot bundle");
  assert!(clamped.contains("exceeds") || clamped.contains("limit") || clamped.contains("size"), "unexpected error: {clamped}");

  // 3. Signed Standard sidecar on >32 MiB component is rejected after verification.
  let mut std_manifest = cordis_package_wasm::WasmPluginManifest::new("polyglot-big");
  std_manifest.profile = Some(cordis_package_wasm::WasmResourceProfile::Standard);
  wr(&sidecar_path, postcard::to_allocvec(&std_manifest).unwrap());
  cordis_cli::run_sign_wasm(&cordis_cli::SignWasmOptions { wasm_path: ps(&wasm_path), secret_key_path: ps(&sk), manifest_path: Some(ps(&sidecar_path)), ..Default::default() }).unwrap();
  let std_err = run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&wasm_path), trust_keys: vec![ps(&pk)], ..Default::default() }, None, None)
    .await
    .expect_err("signed Standard sidecar must reject >32 MiB component");
  assert!(std_err.contains("exceeds") || std_err.contains("limit") || std_err.contains("size"), "unexpected error: {std_err}");

  // 4. Unsigned >32 MiB component (even with --allow-unsigned-wasm) stays capped at Minimal (8 MiB) and is rejected.
  let _ = std::fs::remove_file(&sidecar_path);
  let _ = std::fs::remove_file(dir.path().join("polyglot-big.wasm.sig"));
  let unsigned_err = run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&wasm_path), allow_unsigned_wasm: true, ..Default::default() }, None, None)
    .await
    .expect_err("unsigned >32 MiB component must be rejected");
  assert!(unsigned_err.contains("exceeds") || unsigned_err.contains("limit") || unsigned_err.contains("size"), "unexpected error: {unsigned_err}");
}

#[cfg(feature = "server")]
#[tokio::test]
async fn run_wasm_auto_serves_wasi_http_proxy_with_stores_and_trust() {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  let dir = TempDir::new("cordis-run-wasm-http-proxy");
  let proxy_path = dir.path().join("hello-http.wasm");
  wr(&proxy_path, crate::common::common_wat::build_wasi_http_responder_wasm(200, "hello-standalone-http", &[]));

  // 1. Strict trust enforcement rejects unsigned WASI HTTP component without --allow-unsigned-wasm.
  let strict_err = cordis_cli::run_wasm_command_with_shutdown(&RunWasmOptions { wasm_path: ps(&proxy_path), port: Some(0), ..Default::default() }, |_| {}, async {})
    .await
    .expect_err("unsigned WASI HTTP proxy must be rejected in strict mode");
  assert!(strict_err.contains("unsigned") || strict_err.contains("signature") || strict_err.contains("trust"), "unexpected error: {strict_err}");

  // 2. Auto-serve on ephemeral port 0 with WASI Cloud store bindings, send real HTTP request, then shut down cleanly.
  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<std::net::SocketAddr>();
  let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
  let kv_path = dir.path().join("kv.snapshot");
  let blob_dir = dir.path().join("blobs");
  let opts = RunWasmOptions {
    wasm_path: ps(&proxy_path),
    port: Some(0),
    allow_unsigned_wasm: true,
    variables: vec![("API_KEY".into(), "secret".into())],
    kv_store: Some(ps(&kv_path)),
    blob_store: Some(ps(&blob_dir)),
    allow_loopback_http: true,
    ..Default::default()
  };
  let server_task = tokio::spawn(async move {
    cordis_cli::run_wasm_command_with_shutdown(
      &opts,
      move |addr| {
        let _ = ready_tx.send(addr);
      },
      async move {
        let _ = shutdown_rx.await;
      },
    )
    .await
  });

  let bound_addr = tokio::time::timeout(std::time::Duration::from_secs(10), ready_rx).await.expect("timed out waiting for standalone HTTP listener").unwrap();
  let mut stream = tokio::net::TcpStream::connect(bound_addr).await.unwrap();
  stream.write_all(format!("GET /hello HTTP/1.1\r\nHost: {bound_addr}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
  let mut resp = Vec::new();
  stream.read_to_end(&mut resp).await.unwrap();
  let resp_text = String::from_utf8_lossy(&resp);
  assert!(resp_text.starts_with("HTTP/1.1 200"), "expected 200 OK, got:\n{resp_text}");
  assert!(resp_text.contains("hello-standalone-http"), "expected body hello-standalone-http, got:\n{resp_text}");

  let _ = shutdown_tx.send(());
  let out = tokio::time::timeout(std::time::Duration::from_secs(10), server_task).await.expect("timed out waiting for shutdown").unwrap().unwrap();
  assert_eq!(out.exit_code, 0);
}

fn kv_open_probe_wasi_component_wasm() -> Vec<u8> {
  let wat = format!(
    r#"
    (component
      (import "wasi:keyvalue/store@0.2.0-draft" (instance $kv
        (type $err-def (variant (case "no-such-store") (case "access-denied") (case "other" string)))
        (export "error" (type $err (eq $err-def)))
        (export "bucket" (type $bucket (sub resource)))
        (export "open" (func (param "identifier" string) (result (result (own $bucket) (error $err)))))
      ))
      (core module $mem_mod
        (memory (export "memory") 1)
        (global $bump (mut i32) (i32.const 4096))
        (func (export "realloc") (param $old i32) (param $old_sz i32) (param $align i32) (param $new_sz i32) (result i32)
          (local $ptr i32)
          (local.set $ptr (i32.and (i32.add (global.get $bump) (i32.sub (local.get $align) (i32.const 1))) (i32.xor (i32.sub (local.get $align) (i32.const 1)) (i32.const -1))))
          (global.set $bump (i32.add (local.get $ptr) (local.get $new_sz)))
          (local.get $ptr)
        )
        (data (i32.const 1024) "default")
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "realloc" (core func $realloc))
      (alias export $kv "open" (func $kv_open))
      (core func $c_open (canon lower (func $kv_open) (memory $mem) (realloc $realloc)))
      (core module $m
        (import "w" "memory" (memory 1))
        (import "w" "open" (func $open (param i32 i32 i32)))
        (func (export "run") (result i32)
          (call $open (i32.const 1024) (i32.const 7) (i32.const 2048))
          ;; result<own<bucket>, error>: tag 0 = ok, tag 1 = err
          (i32.load8_u (i32.const 2048))
        )
      )
      (core instance $i (instantiate $m (with "w" (instance
        (export "memory" (memory $mem))
        (export "open" (func $c_open))
      ))))
      {WAT_CLI_RUN_EXPORT}
    )
    "#
  );
  wat::parse_str(&wat).expect("parse kv_open_probe WAT")
}

#[tokio::test]
async fn run_wasm_sidecar_ceiling_isolation_cli_flags_and_kv_flush_errors() {
  let dir = TempDir::new("cordis-run-wasm-sec-and-kv");
  let kv_probe = dir.path().join("kv-probe.wasm");
  wr(&kv_probe, kv_open_probe_wasi_component_wasm());

  // Unverified disk sidecar requesting allowed_kv_stores: ["default"].
  let mut sidecar = cordis_package_wasm::WasmPluginManifest::new("kv-probe");
  sidecar.allowed_kv_stores.insert("default".into());
  let sidecar_path = dir.path().join("kv-probe.wasm.postcard");
  wr(&sidecar_path, postcard::to_allocvec(&sidecar).unwrap());

  // 1. Without --kv-store, the unverified disk sidecar MUST NOT widen the host capability ceiling.
  let denied_out = run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&kv_probe), allow_unsigned_wasm: true, ..Default::default() }, None, None).await.expect("run kv-probe without --kv-store");
  assert_ne!(denied_out.exit_code, 0, "unverified sidecar must not grant default KV store without --kv-store");

  // 2. With --kv-store memory, operator CLI flag IS honored even when a manifest is present.
  let allowed_out = run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&kv_probe), allow_unsigned_wasm: true, kv_store: Some("memory".into()), ..Default::default() }, None, None)
    .await
    .expect("run kv-probe with --kv-store memory");
  assert_eq!(allowed_out.exit_code, 0, "--kv-store must be honored even when a manifest is present");

  // 3. Explicit --wasm-manifest with --trust-key and missing/bad signature must NOT promote profile.
  let big_mem_path = dir.path().join("big-mem.wasm");
  wr(&big_mem_path, large_memory_wasi_component_wasm(300));
  let mut std_manifest = cordis_package_wasm::WasmPluginManifest::new("big-mem");
  std_manifest.profile = Some(cordis_package_wasm::WasmResourceProfile::Standard);
  let explicit_manifest = dir.path().join("big-mem.manifest.postcard");
  wr(&explicit_manifest, postcard::to_allocvec(&std_manifest).unwrap());
  let (sk, pk) = (dir.path().join("explicit-check.sk"), dir.path().join("explicit-check.pk"));
  keygen(&sk, &pk, true).unwrap();
  let unsigned_with_trust_err = run_wasm_command_with_io(
    &RunWasmOptions { wasm_path: ps(&big_mem_path), wasm_manifest: Some(ps(&explicit_manifest)), trust_keys: vec![ps(&pk)], allow_unsigned_wasm: true, ..Default::default() },
    None,
    None,
  )
  .await
  .expect_err("unverified explicit --wasm-manifest with --trust-key must not promote profile to Standard");
  assert!(unsigned_with_trust_err.contains("memory") || unsigned_with_trust_err.contains("limit"), "unexpected error: {unsigned_with_trust_err}");

  // 4. KV snapshot persistence error must be propagated instead of silently exiting 0.
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt as _;
    let echo_path = dir.path().join("echo.wasm");
    wr(&echo_path, build_wasi_cli_echo_wasm());
    let ro_dir = dir.path().join("ro-kv-dir");
    std::fs::create_dir_all(&ro_dir).unwrap();
    let kv_snap = ro_dir.join("kv.snapshot");
    let empty_snap = cordis_package_wasm::bridges::KvStore::new().export_snapshot().unwrap();
    wr(&kv_snap, &empty_snap);
    std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let flush_res = run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&echo_path), allow_unsigned_wasm: true, kv_store: Some(ps(&kv_snap)), ..Default::default() }, None, None).await;
    let _ = std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o755));
    let flush_err = flush_res.expect_err("KV snapshot flush failure must propagate error instead of exiting 0");
    assert!(flush_err.contains("kv store") || flush_err.contains("Permission denied") || flush_err.contains("permission"), "unexpected flush error: {flush_err}");
  }
}

#[cfg(feature = "server")]
#[tokio::test]
async fn run_wasm_http_proxy_receives_user_env_vars() {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  // Build a minimal wasi:http/proxy component that calls wasi:cli/environment.get-environment
  // and returns HTTP 200 with the first env var's value if present, or HTTP 500 if empty.
  let wasm = crate::common::common_wat::compile_wasi_http_component(
    "env-http-proxy",
    crate::common::common_wat::WasiHttpWatSpec {
      pages: 2,
      bump_start: 4096,
      data: r#"(data (i32.const 1024) "env-empty")"#,
      extra_imports: r#"(import "wasi:cli/environment@0.2.0" (instance $env (export "get-environment" (func (result (list (tuple string string)))))))"#,
      extra_aliases: r#"(alias export $env "get-environment" (func $get_env))"#,
      extra_lowers: r#"(core func $c-get-env (canon lower (func $get_env) (memory $memory) (realloc $realloc)))"#,
      extra_core_imports: r#"(import "env" "get-env" (func $get-env (param i32)))"#,
      extra_env_exports: r#"(export "get-env" (func $c-get-env))"#,
      imports: &["fields-new", "resp-new", "resp-set-status", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write", "stream-drop"],
      body: r#"
        (local $resp i32) (local $body i32) (local $stream i32) (local $env_ptr i32) (local $env_len i32)
        (call $get-env (i32.const 2048))
        (local.set $env_ptr (i32.load (i32.const 2048)))
        (local.set $env_len (i32.load (i32.const 2052)))
        (local.set $resp (call $resp-new (call $fields-new)))
        (drop (call $resp-set-status (local.get $resp) (select (i32.const 200) (i32.const 500) (i32.gt_u (local.get $env_len) (i32.const 0)))))
        (call $resp-body (local.get $resp) (i32.const 2048))
        (local.set $body (i32.load (i32.const 2052)))
        (call $body-write (local.get $body) (i32.const 2048))
        (local.set $stream (i32.load (i32.const 2052)))
        (if (i32.gt_u (local.get $env_len) (i32.const 0))
          (then
            ;; First tuple (key_ptr, key_len, val_ptr, val_len) at $env_ptr
            (call $stream-write (local.get $stream) (i32.load (i32.add (local.get $env_ptr) (i32.const 8))) (i32.load (i32.add (local.get $env_ptr) (i32.const 12))) (i32.const 2048))
          )
          (else
            (call $stream-write (local.get $stream) (i32.const 1024) (i32.const 9) (i32.const 2048))
          )
        )
        (call $stream-drop (local.get $stream))
        (call $body-finish (local.get $body) (i32.const 0) (i32.const 0) (i32.const 2048))
        (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
      "#,
      ..Default::default()
    },
  );
  let dir = TempDir::new("cordis-run-wasm-http-env");
  let proxy_path = dir.path().join("env-proxy.wasm");
  wr(&proxy_path, wasm);

  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<std::net::SocketAddr>();
  let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
  let opts = RunWasmOptions { wasm_path: ps(&proxy_path), port: Some(0), allow_unsigned_wasm: true, env: vec![("PROXY_GREETING".into(), "hello-from-wasi-env".into())], ..Default::default() };
  let server_task = tokio::spawn(async move {
    cordis_cli::run_wasm_command_with_shutdown(
      &opts,
      move |addr| {
        let _ = ready_tx.send(addr);
      },
      async move {
        let _ = shutdown_rx.await;
      },
    )
    .await
  });

  let bound_addr = tokio::time::timeout(std::time::Duration::from_secs(10), ready_rx).await.expect("timed out waiting for HTTP env proxy").unwrap();
  let mut stream = tokio::net::TcpStream::connect(bound_addr).await.unwrap();
  stream.write_all(format!("GET / HTTP/1.1\r\nHost: {bound_addr}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
  let mut resp = Vec::new();
  stream.read_to_end(&mut resp).await.unwrap();
  let resp_text = String::from_utf8_lossy(&resp);
  assert!(resp_text.starts_with("HTTP/1.1 200"), "expected 200 OK with env var, got:\n{resp_text}");
  assert!(resp_text.contains("hello-from-wasi-env"), "expected env value in body, got:\n{resp_text}");

  let _ = shutdown_tx.send(());
  let out = tokio::time::timeout(std::time::Duration::from_secs(10), server_task).await.expect("timed out waiting for shutdown").unwrap().unwrap();
  assert_eq!(out.exit_code, 0);
}

#[test]
fn parse_args_accepts_sql_db_otlp_flags_and_normalizes_ipv6_host() {
  // Standalone .wasm mode.
  let act = parse_args(
    &sv(&[
      "run", "--sql-db", "default", "--sql-db", "analytics", "--otlp-endpoint", "http://127.0.0.1:4318", "--otlp-traces-endpoint", "http://127.0.0.1:4318/v1/traces", "--otlp-metrics-endpoint",
      "http://127.0.0.1:4318/v1/metrics", "--otlp-logs-endpoint", "http://127.0.0.1:4318/v1/logs", "--otlp-header", "authorization=Bearer tok", "--otlp-service-name", "my-tool",
      "--otlp-allow-private-ips", "--host", "[::1]", "./tool.wasm",
    ]),
    WorkerConfig::default(),
  )
  .unwrap();
  match act {
    CliAction::RunWasm(o) => {
      assert_eq!(o.sql_databases, sv(&["default", "analytics"]));
      assert_eq!(o.otlp_endpoint.as_deref(), Some("http://127.0.0.1:4318"));
      assert_eq!(o.otlp_traces_endpoint.as_deref(), Some("http://127.0.0.1:4318/v1/traces"));
      assert_eq!(o.otlp_metrics_endpoint.as_deref(), Some("http://127.0.0.1:4318/v1/metrics"));
      assert_eq!(o.otlp_logs_endpoint.as_deref(), Some("http://127.0.0.1:4318/v1/logs"));
      assert_eq!(o.otlp_headers, vec![("authorization".into(), "Bearer tok".into())]);
      assert_eq!(o.otlp_service_name.as_deref(), Some("my-tool"));
      assert!(o.otlp_allow_private_ips);
      assert_eq!(o.host.as_deref(), Some("::1"));
    }
    other => panic!("expected RunWasm, got {other:?}"),
  }

  // App `run` mode.
  let app_act = parse_args(
    &sv(&[
      "run", "--sql-db", "default", "--otlp-endpoint", "http://127.0.0.1:4318", "--otlp-header", "x-key=val", "--otlp-service-name", "app-svc", "--otlp-allow-private-ips", "--host", "[::1]",
      "cordis.yml",
    ]),
    WorkerConfig::default(),
  )
  .unwrap();
  match app_act {
    CliAction::Run(r) => {
      assert_eq!(r.config.sql_databases, sv(&["default"]));
      assert_eq!(r.config.otlp_endpoint.as_deref(), Some("http://127.0.0.1:4318"));
      assert_eq!(r.config.otlp_headers, vec![("x-key".into(), "val".into())]);
      assert_eq!(r.config.otlp_service_name.as_deref(), Some("app-svc"));
      assert!(r.config.otlp_allow_private_ips);
      assert!(r.config.config_overrides.contains(&("server.host".into(), "::1".into())));
    }
    other => panic!("expected Run, got {other:?}"),
  }

  // Invalid --sql-db and --otlp-header values are rejected.
  let bad_sql = parse_args(&sv(&["run", "--sql-db", "../escape", "./tool.wasm"]), WorkerConfig::default()).unwrap_err();
  assert!(matches!(bad_sql, CliError::Syntax(_)), "expected syntax error for invalid --sql-db, got {bad_sql:?}");
  let bad_hdr = parse_args(&sv(&["run", "--otlp-header", "missing-equals", "./tool.wasm"]), WorkerConfig::default()).unwrap_err();
  assert!(matches!(bad_hdr, CliError::Syntax(_)), "expected syntax error for invalid --otlp-header, got {bad_hdr:?}");
}

#[tokio::test]
async fn run_wasm_sidecar_profile_stays_fail_closed_and_explicit_manifest_promotes() {
  let dir = TempDir::new("cordis-run-wasm-sidecar-profile");
  let wasm_path = dir.path().join("sidecar-prof.wasm");
  // 300 pages (~19.2 MiB) exceeds Minimal (16 MiB) and requires Polyglot/Standard profile.
  wr(&wasm_path, large_memory_wasi_component_wasm(300));
  let mut m = cordis_package_wasm::WasmPluginManifest::new("sidecar-prof");
  m.profile = Some(cordis_package_wasm::WasmResourceProfile::Polyglot);
  let sidecar = dir.path().join("sidecar-prof.wasm.postcard");
  wr(&sidecar, postcard::to_allocvec(&m).unwrap());

  // Without --wasm-manifest, an unsigned disk sidecar must NOT promote profile above Minimal.
  let err = run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&wasm_path), allow_unsigned_wasm: true, ..Default::default() }, None, None)
    .await
    .expect_err("unsigned sidecar manifest must not promote profile without explicit --wasm-manifest");
  assert!(err.contains("memory") || err.contains("limit"), "unexpected error: {err}");

  // With explicit --wasm-manifest and --allow-unsigned-wasm, profile promotion succeeds.
  let out = run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&wasm_path), wasm_manifest: Some(ps(&sidecar)), allow_unsigned_wasm: true, ..Default::default() }, None, None)
    .await
    .expect("explicit --wasm-manifest with --allow-unsigned-wasm must promote its profile");
  assert_eq!(out.exit_code, 0);
}

#[tokio::test]
async fn run_wasm_preserves_verified_sidecar_signature_with_signed_manifest() {
  use cordis_cli::{SignWasmOptions, load_secret_key, run_sign_wasm};
  let dir = TempDir::new("cordis-run-wasm-sidecar-sig");
  let wasm_path = dir.path().join("signed-cli.wasm");
  wr(&wasm_path, build_wasi_cli_stdio_wasm("sig-ok\n", ""));

  let sk_path = dir.path().join("key.sk");
  let pk_path = dir.path().join("key.pk");
  keygen(&sk_path, &pk_path, true).unwrap();
  let sk = load_secret_key(&sk_path).unwrap();

  // Create a manifest that embeds a valid signature AND also emit a detached .wasm.sig sidecar.
  let mut m = cordis_package_wasm::WasmPluginManifest::new("signed-cli");
  let wasm_bytes = std::fs::read(&wasm_path).unwrap();
  let embedded_env = cordis_package_wasm::sign_wasm_artifact(&sk, &wasm_bytes, Some("signed-cli".into()), Some(&m)).unwrap();
  m.signature = Some(embedded_env);
  let manifest_path = dir.path().join("signed-cli.wasm.postcard");
  wr(&manifest_path, postcard::to_allocvec(&m).unwrap());
  run_sign_wasm(&SignWasmOptions { wasm_path: ps(&wasm_path), secret_key_path: ps(&sk_path), manifest_path: Some(ps(&manifest_path)), plugin_name: Some("signed-cli".into()), ..Default::default() })
    .unwrap();

  // Standalone strict run with both embedded manifest signature and .wasm.sig sidecar must succeed.
  let out = run_wasm_command_with_io(
    &RunWasmOptions { wasm_path: ps(&wasm_path), wasm_manifest: Some(ps(&manifest_path)), trust_keys: vec![ps(&pk_path)], allow_unsigned_wasm: false, ..Default::default() },
    None,
    None,
  )
  .await
  .expect("standalone run must preserve verified sidecar signature");
  assert_eq!(out.exit_code, 0);
  assert_eq!(out.stdout, b"sig-ok\n");
}

#[cfg(feature = "server")]
#[tokio::test]
async fn run_wasm_http_proxy_on_ready_reports_real_local_addr_for_hostname_and_ipv6() {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  let wasm = crate::common::common_wat::compile_wasi_http_component(
    "addr-http-proxy",
    crate::common::common_wat::WasiHttpWatSpec {
      pages: 2,
      bump_start: 4096,
      data: r#"(data (i32.const 1024) "addr-ok")"#,
      imports: &["fields-new", "resp-new", "resp-set-status", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write", "stream-drop"],
      body: r#"
        (local $resp i32) (local $body i32) (local $stream i32)
        (local.set $resp (call $resp-new (call $fields-new)))
        (drop (call $resp-set-status (local.get $resp) (i32.const 200)))
        (call $resp-body (local.get $resp) (i32.const 2048))
        (local.set $body (i32.load (i32.const 2052)))
        (call $body-write (local.get $body) (i32.const 2048))
        (local.set $stream (i32.load (i32.const 2052)))
        (call $stream-write (local.get $stream) (i32.const 1024) (i32.const 7) (i32.const 2048))
        (call $stream-drop (local.get $stream))
        (call $body-finish (local.get $body) (i32.const 0) (i32.const 0) (i32.const 2048))
        (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
      "#,
      ..Default::default()
    },
  );
  let dir = TempDir::new("cordis-run-wasm-local-addr");
  let proxy_path = dir.path().join("addr-proxy.wasm");
  wr(&proxy_path, wasm);

  // 1. Hostname bind (`localhost:0`) reports real bound SocketAddr via server.local_addr().
  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<std::net::SocketAddr>();
  let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
  let opts_host = RunWasmOptions { wasm_path: ps(&proxy_path), listen: Some("localhost:0".into()), allow_unsigned_wasm: true, ..Default::default() };
  let server_task = tokio::spawn(async move {
    cordis_cli::run_wasm_command_with_shutdown(
      &opts_host,
      move |addr| {
        let _ = ready_tx.send(addr);
      },
      async move {
        let _ = shutdown_rx.await;
      },
    )
    .await
  });
  let host_addr = tokio::time::timeout(std::time::Duration::from_secs(10), ready_rx).await.expect("timed out waiting for localhost proxy").unwrap();
  assert!(host_addr.ip().is_loopback(), "expected loopback IP for localhost, got {host_addr}");
  assert_ne!(host_addr.port(), 0, "expected non-zero ephemeral port");
  let mut stream = tokio::net::TcpStream::connect(host_addr).await.unwrap();
  stream.write_all(format!("GET / HTTP/1.1\r\nHost: {host_addr}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
  let mut resp = Vec::new();
  stream.read_to_end(&mut resp).await.unwrap();
  assert!(String::from_utf8_lossy(&resp).contains("addr-ok"), "unexpected localhost response: {}", String::from_utf8_lossy(&resp));
  let _ = shutdown_tx.send(());
  let out = tokio::time::timeout(std::time::Duration::from_secs(10), server_task).await.expect("timed out waiting for localhost shutdown").unwrap().unwrap();
  assert_eq!(out.exit_code, 0);

  // 2. IPv6 loopback bind (`[::1]:0`) reports real IPv6 SocketAddr when IPv6 loopback is available.
  if std::net::TcpListener::bind("[::1]:0").is_ok() {
    let (ready_tx6, ready_rx6) = tokio::sync::oneshot::channel::<std::net::SocketAddr>();
    let (shutdown_tx6, shutdown_rx6) = tokio::sync::oneshot::channel::<()>();
    let opts_v6 = RunWasmOptions { wasm_path: ps(&proxy_path), listen: Some("[::1]:0".into()), allow_unsigned_wasm: true, ..Default::default() };
    let server_task6 = tokio::spawn(async move {
      cordis_cli::run_wasm_command_with_shutdown(
        &opts_v6,
        move |addr| {
          let _ = ready_tx6.send(addr);
        },
        async move {
          let _ = shutdown_rx6.await;
        },
      )
      .await
    });
    let v6_addr = tokio::time::timeout(std::time::Duration::from_secs(10), ready_rx6).await.expect("timed out waiting for IPv6 proxy").unwrap();
    assert!(v6_addr.is_ipv6(), "expected IPv6 SocketAddr from server.local_addr(), got {v6_addr}");
    assert_eq!(v6_addr.ip(), std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
    assert_ne!(v6_addr.port(), 0);
    let mut stream6 = tokio::net::TcpStream::connect(v6_addr).await.unwrap();
    stream6.write_all(format!("GET / HTTP/1.1\r\nHost: {v6_addr}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut resp6 = Vec::new();
    stream6.read_to_end(&mut resp6).await.unwrap();
    assert!(String::from_utf8_lossy(&resp6).contains("addr-ok"), "unexpected IPv6 response: {}", String::from_utf8_lossy(&resp6));
    let _ = shutdown_tx6.send(());
    let out6 = tokio::time::timeout(std::time::Duration::from_secs(10), server_task6).await.expect("timed out waiting for IPv6 shutdown").unwrap().unwrap();
    assert_eq!(out6.exit_code, 0);
  }
}

#[tokio::test]
async fn run_wasm_and_manifest_composed_dependencies_confinement_and_digest() {
  use cordis_cli::{ComponentMap, Include, IncludeConfig, SignWasmOptions, run_sign_wasm};
  use cordis_core::Context;
  use cordis_fs::{Fs, LocalFs};
  use cordis_package_wasm::{WasmManifestDependency, WasmPluginLoader, WasmPluginManifest, WasmResourceLimits, WasmTrustPolicy};
  use std::sync::Arc;

  // 1. CLI `--dep` parsing for both standalone `.wasm` and `cordis.yml` run modes.
  let act_wasm = parse_args(&sv(&["run", "--dep", "./deps/a.wasm", "--dep", "./deps/b.wasm", "./root.wasm"]), WorkerConfig::default()).unwrap();
  match act_wasm {
    CliAction::RunWasm(o) => assert_eq!(o.deps, sv(&["./deps/a.wasm", "./deps/b.wasm"])),
    other => panic!("expected RunWasm, got {other:?}"),
  }
  let act_app = parse_args(&sv(&["run", "--dep", "./deps/a.wasm", "cordis.yml"]), WorkerConfig::default()).unwrap();
  match act_app {
    CliAction::Run(r) => assert_eq!(r.config.wasm_deps, sv(&["./deps/a.wasm"])),
    other => panic!("expected Run, got {other:?}"),
  }
  let bad_dep = parse_args(&sv(&["run", "--dep", "./deps/not-wasm.txt", "./root.wasm"]), WorkerConfig::default()).unwrap_err();
  assert!(matches!(bad_dep, CliError::Syntax(_)), "expected syntax error for non-.wasm --dep, got {bad_dep:?}");

  // Build leaf dependency component exporting `acme:test/base@0.1.0` -> `base-val() -> u32 = 42`.
  let leaf_wat = r#"(component
    (core module $m
      (func (export "base-val") (result i32) (i32.const 42))
    )
    (core instance $i (instantiate $m))
    (func $base_val (result u32) (canon lift (core func $i "base-val")))
    (instance $exp (export "base-val" (func $base_val)))
    (export "acme:test/base@0.1.0" (instance $exp))
  )"#;
  let leaf_wasm = wat::parse_str(leaf_wat).expect("parse leaf dep WAT");
  let leaf_hex = cordis_integrity::blake3_hash(&leaf_wasm).to_hex();

  // Build standalone `wasi:cli/run` root component that imports `acme:test/base@0.1.0` and writes "ok\n" iff base-val() == 42.
  let cli_root_wat = format!(
    r#"(component
      {WAT_IO_ERROR}
      {WAT_STREAMS_OUT_BWF}
      {WAT_CLI_STDOUT}
      (import "acme:test/base@0.1.0" (instance $base
        (export "base-val" (func (result u32)))
      ))
      (alias export $base "base-val" (func $base_val_f))
      (core func $c_base_val (canon lower (func $base_val_f)))
      (core module $mem_mod
        (memory (export "memory") 1)
        (data (i32.const 1024) "ok\n")
        (data (i32.const 1040) "bad\n")
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias export $stdout "get-stdout" (func $get_out))
      (alias export $streams "[method]output-stream.blocking-write-and-flush" (func $write_fn))
      (core func $c_out (canon lower (func $get_out)))
      (core func $c_write (canon lower (func $write_fn) (memory $mem)))
      (core module $m
        (import "w" "memory" (memory 1))
        (import "w" "get-stdout" (func $get_stdout (result i32)))
        (import "w" "write" (func $write (param i32 i32 i32 i32)))
        (import "w" "base-val" (func $base_val (result i32)))
        (func (export "run") (result i32)
          (local $out i32)
          (local.set $out (call $get_stdout))
          (if (i32.eq (call $base_val) (i32.const 42))
            (then
              (call $write (local.get $out) (i32.const 1024) (i32.const 3) (i32.const 2048))
              (return (i32.const 0))
            )
            (else
              (call $write (local.get $out) (i32.const 1040) (i32.const 4) (i32.const 2048))
              (return (i32.const 1))
            )
          )
          (i32.const 0)
        )
      )
      (core instance $i (instantiate $m (with "w" (instance
        (export "memory" (memory $mem))
        (export "get-stdout" (func $c_out))
        (export "write" (func $c_write))
        (export "base-val" (func $c_base_val))
      ))))
      {WAT_CLI_RUN_EXPORT}
    )"#
  );
  let cli_root_wasm = wat::parse_str(&cli_root_wat).expect("parse composed CLI root WAT");

  let dir = TempDir::new("cordis-cli-deps-e2e");
  let app_dir = dir.path().join("app");
  let deps_dir = app_dir.join("deps");
  std::fs::create_dir_all(&deps_dir).unwrap();
  let root_path = app_dir.join("root.wasm");
  let leaf_path = deps_dir.join("leaf.wasm");
  let outside_leaf_path = dir.path().join("outside.wasm");
  wr(&root_path, &cli_root_wasm);
  wr(&leaf_path, &leaf_wasm);
  wr(&outside_leaf_path, &leaf_wasm);

  // 2. Composed dependency loading via CLI `--dep`.
  let dep_out = run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&root_path), deps: vec![ps(&leaf_path)], allow_unsigned_wasm: true, ..Default::default() }, None, None)
    .await
    .expect("composed --dep run must succeed");
  assert_eq!(dep_out.exit_code, 0);
  assert_eq!(dep_out.stdout, b"ok\n");

  // 3. Composed dependency loading via `manifest.dependencies` with valid `expected_blake3`.
  let good_manifest = WasmPluginManifest::new("composed-root").with_dependency(WasmManifestDependency::new("leaf", "deps/leaf.wasm").with_expected_blake3(leaf_hex.clone()));
  let good_manifest_path = app_dir.join("good.manifest.postcard");
  wr(&good_manifest_path, postcard::to_allocvec(&good_manifest).unwrap());
  let manifest_out = run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&root_path), wasm_manifest: Some(ps(&good_manifest_path)), allow_unsigned_wasm: true, ..Default::default() }, None, None)
    .await
    .expect("manifest.dependencies with valid expected_blake3 must succeed");
  assert_eq!(manifest_out.exit_code, 0);
  assert_eq!(manifest_out.stdout, b"ok\n");

  // 4. `expected_blake3` mismatch must be rejected.
  let bad_hash_manifest = WasmPluginManifest::new("composed-root").with_dependency(WasmManifestDependency::new("leaf", "deps/leaf.wasm").with_expected_blake3("0".repeat(64)));
  let bad_hash_path = app_dir.join("bad-hash.manifest.postcard");
  wr(&bad_hash_path, postcard::to_allocvec(&bad_hash_manifest).unwrap());
  let bad_hash_err = run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&root_path), wasm_manifest: Some(ps(&bad_hash_path)), allow_unsigned_wasm: true, ..Default::default() }, None, None)
    .await
    .expect_err("wrong expected_blake3 on dependency must be rejected");
  assert!(bad_hash_err.to_ascii_lowercase().contains("digest") || bad_hash_err.contains("blake3"), "unexpected digest error: {bad_hash_err}");

  // 5. Path-escape rejection: `..` traversal, absolute path, and symlink escaping manifest_dir.
  for (label, bad_path) in [("traversal", "../outside.wasm".to_owned()), ("absolute", ps(&outside_leaf_path))] {
    let esc_manifest = WasmPluginManifest::new("composed-root").with_dependency(WasmManifestDependency::new("leaf", bad_path));
    let esc_path = app_dir.join(format!("esc-{label}.manifest.postcard"));
    wr(&esc_path, postcard::to_allocvec(&esc_manifest).unwrap());
    let err = run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&root_path), wasm_manifest: Some(ps(&esc_path)), allow_unsigned_wasm: true, ..Default::default() }, None, None)
      .await
      .expect_err(&format!("manifest dependency {label} escape must be rejected"));
    assert!(err.contains("escapes") || err.contains("relative"), "unexpected {label} escape error: {err}");
  }
  #[cfg(unix)]
  {
    let link_path = deps_dir.join("escape-link.wasm");
    std::os::unix::fs::symlink(&outside_leaf_path, &link_path).unwrap();
    let sym_manifest = WasmPluginManifest::new("composed-root").with_dependency(WasmManifestDependency::new("leaf", "deps/escape-link.wasm"));
    let sym_path = app_dir.join("esc-symlink.manifest.postcard");
    wr(&sym_path, postcard::to_allocvec(&sym_manifest).unwrap());
    let err = run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&root_path), wasm_manifest: Some(ps(&sym_path)), allow_unsigned_wasm: true, ..Default::default() }, None, None)
      .await
      .expect_err("symlink dependency escaping manifest dir must be rejected");
    assert!(err.to_ascii_lowercase().contains("symlink") || err.contains("escapes"), "unexpected symlink escape error: {err}");
  }

  // 6. Strict signature verification on dependencies: unsigned dep fails, signed dep succeeds.
  let (sk, pk) = (dir.path().join("dep.sk"), dir.path().join("dep.pk"));
  keygen(&sk, &pk, true).unwrap();
  run_sign_wasm(&SignWasmOptions {
    wasm_path: ps(&root_path),
    secret_key_path: ps(&sk),
    manifest_path: Some(ps(&good_manifest_path)),
    plugin_name: Some("composed-root".into()),
    ..Default::default()
  })
  .unwrap();
  let unsigned_dep_err = run_wasm_command_with_io(
    &RunWasmOptions { wasm_path: ps(&root_path), wasm_manifest: Some(ps(&good_manifest_path)), trust_keys: vec![ps(&pk)], allow_unsigned_wasm: false, ..Default::default() },
    None,
    None,
  )
  .await
  .expect_err("strict mode must reject unsigned dependency");
  assert!(unsigned_dep_err.to_ascii_lowercase().contains("signature") || unsigned_dep_err.to_ascii_lowercase().contains("unsigned"), "unexpected strict error: {unsigned_dep_err}");

  run_sign_wasm(&SignWasmOptions { wasm_path: ps(&leaf_path), secret_key_path: ps(&sk), plugin_name: Some("leaf".into()), ..Default::default() }).unwrap();
  let signed_dep_out = run_wasm_command_with_io(
    &RunWasmOptions { wasm_path: ps(&root_path), wasm_manifest: Some(ps(&good_manifest_path)), trust_keys: vec![ps(&pk)], allow_unsigned_wasm: false, ..Default::default() },
    None,
    None,
  )
  .await
  .expect("strict mode with signed root and signed dependency must succeed");
  assert_eq!(signed_dep_out.exit_code, 0);
  assert_eq!(signed_dep_out.stdout, b"ok\n");

  // 7. `wasm_host` / `Include` loading a Cordis plugin whose sidecar manifest declares `dependencies`.
  let host_dir = dir.path().join("host-app");
  std::fs::create_dir_all(host_dir.join("deps")).unwrap();
  let host_leaf_path = host_dir.join("deps").join("leaf.wasm");
  wr(&host_leaf_path, &leaf_wasm);
  let host_plugin_wat = r#"(component
    (import "acme:test/base@0.1.0" (instance $base
      (export "base-val" (func (result u32)))
    ))
    (alias export $base "base-val" (func $base_val_f))
    (core func $c_base_val (canon lower (func $base_val_f)))
    (core module $mem_mod
      (memory (export "memory") 1)
      (global $bump (mut i32) (i32.const 4096))
      (func (export "realloc") (param i32 i32 i32 i32) (result i32)
        (local $p i32)
        (local.set $p (global.get $bump))
        (global.set $bump (i32.add (local.get $p) (local.get 3)))
        (local.get $p))
    )
    (core instance $mem_inst (instantiate $mem_mod))
    (alias core export $mem_inst "memory" (core memory $mem))
    (alias core export $mem_inst "realloc" (core func $realloc))
    (core module $guest
      (import "m" "memory" (memory 1))
      (import "m" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
      (import "b" "base-val" (func $base_val (result i32)))
      (func (export "apply") (param i32 i32) (result i32)
        (i32.store8 (i32.const 512) (i32.const 0))
        (i32.const 512))
      (func (export "on-event") (param i32 i32 i32 i32) (result i32)
        (i32.store8 (i32.const 512) (i32.const 0))
        (i32.const 512))
      (func (export "dispose"))
      (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
        (i32.store (i32.const 2048) (call $base_val))
        (i32.store8 (i32.const 512) (i32.const 0))
        (i32.store (i32.const 516) (i32.const 2048))
        (i32.store (i32.const 520) (i32.const 4))
        (i32.const 512))
    )
    (core instance $impl_inst (instantiate $guest
      (with "m" (instance (export "memory" (memory $mem)) (export "realloc" (func $realloc))))
      (with "b" (instance (export "base-val" (func $c_base_val))))
    ))
    (func $apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $impl_inst "apply") (memory $mem) (realloc $realloc)))
    (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $impl_inst "on-event") (memory $mem) (realloc $realloc)))
    (func $dispose (canon lift (core func $impl_inst "dispose")))
    (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $impl_inst "on-call") (memory $mem) (realloc $realloc)))
    (instance $lifecycle
      (export "apply" (func $apply))
      (export "on-event" (func $on_event))
      (export "dispose" (func $dispose))
      (export "on-call" (func $on_call))
    )
    (export "cordis:plugin/guest@1.0.0" (instance $lifecycle))
  )"#;
  let host_plugin_wasm = wat::parse_str(host_plugin_wat).expect("parse composed host plugin WAT");
  let host_plugin_path = host_dir.join("composed-plugin.wasm");
  wr(&host_plugin_path, &host_plugin_wasm);
  let host_sidecar = WasmPluginManifest::new("composed-plugin").with_dependency(WasmManifestDependency::new("leaf", "deps/leaf.wasm").with_expected_blake3(leaf_hex));
  wr(host_dir.join("composed-plugin.wasm.postcard"), postcard::to_allocvec(&host_sidecar).unwrap());
  wr(host_dir.join("cordis.yml"), "- id: composed-plugin\n  name: ./composed-plugin.wasm\n");

  let base_url = url::Url::from_directory_path(&host_dir).unwrap();
  let fs = Fs::with_base_url(base_url).unwrap();
  let _g = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let loader = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_module_root(host_dir.clone());
  let inc = Include::start_with_wasm_loader(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new(), loader).await.unwrap();
  inc.settle().await.unwrap();
  let active = inc.wasm_plugins().get(&host_plugin_path).expect("composed plugin must be active in WasmPluginTable");
  let handle = active.observer.latest_handle().expect("composed plugin handle");
  let res = handle.call_service("test", "val", Vec::new()).await.expect("composed host plugin call must succeed");
  assert_eq!(res, 42u32.to_le_bytes().to_vec());
  inc.dispose().await.unwrap();
}

#[tokio::test]
async fn run_wasm_explicit_manifest_ignores_adjacent_corrupt_oversized_or_symlinked_sidecars() {
  use cordis_cli::{SignWasmOptions, run_sign_wasm};
  use cordis_package_wasm::{WasmPluginManifest, WasmResourceProfile};

  let echo_wasm = build_wasi_cli_echo_wasm();
  let dir = TempDir::new("run-wasm-explicit-ignore-sidecars");
  let (sk, pk) = (dir.path().join("k.sk"), dir.path().join("k.pk"));
  keygen(&sk, &pk, true).unwrap();

  let wasm_path = dir.path().join("app.wasm");
  wr(&wasm_path, &echo_wasm);

  let explicit_dir = dir.path().join("manifests");
  std::fs::create_dir_all(&explicit_dir).unwrap();
  let explicit_manifest = explicit_dir.join("explicit.manifest.postcard");
  let mut man = WasmPluginManifest::new("app");
  man.profile = Some(WasmResourceProfile::Standard);
  man.allowed_env = ["ALLOWED_KEY".to_owned()].into_iter().collect();
  wr(&explicit_manifest, postcard::to_allocvec(&man).unwrap());

  run_sign_wasm(&SignWasmOptions { wasm_path: ps(&wasm_path), secret_key_path: ps(&sk), manifest_path: Some(ps(&explicit_manifest)), ..Default::default() }).unwrap();

  let adj_wasm_postcard = dir.path().join("app.wasm.postcard");
  let adj_manifest_postcard = dir.path().join("app.manifest.postcard");
  let clear_sidecars = || {
    let _ = std::fs::remove_file(&adj_wasm_postcard);
    let _ = std::fs::remove_file(&adj_manifest_postcard);
  };

  let outside = dir.path().join("outside.txt");
  wr(&outside, b"not-a-manifest");

  for case in ["corrupt", "oversized", "symlink"] {
    clear_sidecars();
    match case {
      "corrupt" => wr(&adj_wasm_postcard, b"\xff\xfe\xfdcorrupt-postcard"),
      "oversized" => wr(&adj_manifest_postcard, vec![0u8; cordis_cli::MAX_MANIFEST_FILE_BYTES + 1024]),
      "symlink" => {
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, &adj_wasm_postcard).unwrap();
        #[cfg(not(unix))]
        continue;
      }
      _ => unreachable!(),
    }

    // 1. Strict mode with --wasm-manifest must succeed despite corrupt/oversized/symlinked adjacent sidecar.
    let strict_out = run_wasm_command_with_io(
      &RunWasmOptions {
        wasm_path: ps(&wasm_path),
        wasm_manifest: Some(ps(&explicit_manifest)),
        trust_keys: vec![ps(&pk)],
        env: vec![("ALLOWED_KEY".into(), format!("ok-{case}"))],
        allow_unsigned_wasm: false,
        ..Default::default()
      },
      None,
      None,
    )
    .await
    .unwrap_or_else(|e| panic!("strict mode must ignore {case} adjacent sidecar: {e}"));
    assert_eq!(strict_out.exit_code, 0);

    // 2. Permissive mode (--allow-unsigned-wasm) with --trust-key must still verify .wasm.sig and keep manifest_trusted_for_ceiling.
    let perm_out = run_wasm_command_with_io(
      &RunWasmOptions {
        wasm_path: ps(&wasm_path),
        wasm_manifest: Some(ps(&explicit_manifest)),
        trust_keys: vec![ps(&pk)],
        env: vec![("ALLOWED_KEY".into(), format!("perm-{case}"))],
        allow_unsigned_wasm: true,
        ..Default::default()
      },
      None,
      None,
    )
    .await
    .unwrap_or_else(|e| panic!("allow-unsigned mode must ignore {case} adjacent sidecar: {e}"));
    assert_eq!(perm_out.exit_code, 0);
  }

  // 3. Verify profile ceiling trust is preserved under --allow-unsigned-wasm even with a corrupt adjacent sidecar:
  // a signed Standard-profile manifest allows a 32 MiB memory allocation (> 16 MiB Minimal, <= 64 MiB Standard),
  // while a tampered .wasm.sig does not promote the profile.
  let big_wasm = wat::parse_str(format!(
    r#"(component
      {WAT_IO_ERROR}
      {WAT_STREAMS_OUT_BWF}
      {WAT_CLI_STDOUT}
      (core module $mem_mod
        (memory (export "memory") 512)
        (data (i32.const 1024) "ok\n"))
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias export $stdout "get-stdout" (func $get_out))
      (alias export $streams "[method]output-stream.blocking-write-and-flush" (func $write_fn))
      (core func $c_out (canon lower (func $get_out)))
      (core func $c_write (canon lower (func $write_fn) (memory $mem)))
      (core module $m
        (import "w" "get-stdout" (func $get_out (result i32)))
        (import "w" "write" (func $write (param i32 i32 i32 i32)))
        (func (export "run") (result i32)
          (call $write (call $get_out) (i32.const 1024) (i32.const 3) (i32.const 2048))
          (i32.const 0)))
      (core instance $i (instantiate $m (with "w" (instance (export "get-stdout" (func $c_out)) (export "write" (func $c_write))))))
      {WAT_CLI_RUN_EXPORT}
    )"#
  ))
  .unwrap();
  let big_path = dir.path().join("big.wasm");
  wr(&big_path, &big_wasm);
  let big_man_path = explicit_dir.join("big.manifest.postcard");
  let mut big_man = WasmPluginManifest::new("big");
  big_man.profile = Some(WasmResourceProfile::Standard);
  wr(&big_man_path, postcard::to_allocvec(&big_man).unwrap());
  run_sign_wasm(&SignWasmOptions { wasm_path: ps(&big_path), secret_key_path: ps(&sk), manifest_path: Some(ps(&big_man_path)), ..Default::default() }).unwrap();
  wr(dir.path().join("big.wasm.postcard"), b"\xff\xfe\xfdcorrupt");

  let big_ok = run_wasm_command_with_io(
    &RunWasmOptions { wasm_path: ps(&big_path), wasm_manifest: Some(ps(&big_man_path)), trust_keys: vec![ps(&pk)], allow_unsigned_wasm: true, ..Default::default() },
    None,
    None,
  )
  .await
  .expect("signed explicit manifest with corrupt adjacent sidecar must retain Standard profile trust under --allow-unsigned-wasm");
  assert_eq!(big_ok.stdout, b"ok\n");

  // Tampering .wasm.sig must lose profile promotion trust under --allow-unsigned-wasm.
  wr(dir.path().join("big.wasm.sig"), b"\x00corrupt-sig");
  let big_untrusted_err = run_wasm_command_with_io(
    &RunWasmOptions { wasm_path: ps(&big_path), wasm_manifest: Some(ps(&big_man_path)), trust_keys: vec![ps(&pk)], allow_unsigned_wasm: true, ..Default::default() },
    None,
    None,
  )
  .await
  .expect_err("tampered .wasm.sig must not retain Standard profile trust");
  let err_lower = big_untrusted_err.to_ascii_lowercase();
  assert!(
    err_lower.contains("memory") || err_lower.contains("limit") || err_lower.contains("signature") || err_lower.contains("integrity") || err_lower.contains("trust") || err_lower.contains("profile"),
    "unexpected tampered-sig error: {big_untrusted_err}"
  );
}

#[tokio::test]
async fn run_wasm_explicit_manifest_ignores_unrelated_malformed_adjacent_sidecars() {
  let dir = TempDir::new("cordis-run-wasm-explicit-ignores-corrupt-sidecar");
  let echo_path = dir.path().join("echo.wasm");
  let explicit_manifest = dir.path().join("explicit/echo.manifest.postcard");
  std::fs::create_dir_all(explicit_manifest.parent().unwrap()).unwrap();
  wr(&echo_path, build_wasi_cli_echo_wasm());
  wr(&explicit_manifest, postcard::to_allocvec(&cordis_package_wasm::WasmPluginManifest::new("echo-explicit")).unwrap());

  // Place unrelated malformed adjacent sidecar manifests next to the wasm binary.
  wr(dir.path().join("echo.wasm.postcard"), b"\xff\xfe\xfdcorrupt-wasm-postcard");
  wr(dir.path().join("echo.manifest.postcard"), b"\xff\xfe\xfdcorrupt-stem-postcard");

  // 1. Unsigned standalone run with explicit --wasm-manifest succeeds despite corrupt adjacent sidecars.
  let unsigned_ok =
    run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&echo_path), wasm_manifest: Some(ps(&explicit_manifest)), allow_unsigned_wasm: true, ..Default::default() }, Some(b"hi".to_vec()), None)
      .await
      .expect("unsigned standalone run with explicit manifest must ignore corrupt adjacent sidecars");
  assert_eq!(unsigned_ok.exit_code, 0);
  assert!(String::from_utf8(unsigned_ok.stdout).unwrap().starts_with("stdin=hi\n"));

  // 2. Signed standalone run with explicit --wasm-manifest + --trust-key succeeds despite corrupt adjacent sidecars.
  let sk = dir.path().join("test.sk");
  let pk = dir.path().join("test.pk");
  keygen(&sk, &pk, true).unwrap();
  cordis_cli::run_sign_wasm(&cordis_cli::SignWasmOptions { wasm_path: ps(&echo_path), secret_key_path: ps(&sk), manifest_path: Some(ps(&explicit_manifest)), ..Default::default() }).unwrap();
  let signed_ok = run_wasm_command_with_io(
    &RunWasmOptions { wasm_path: ps(&echo_path), wasm_manifest: Some(ps(&explicit_manifest)), trust_keys: vec![ps(&pk)], allow_unsigned_wasm: false, ..Default::default() },
    Some(b"signed".to_vec()),
    None,
  )
  .await
  .expect("signed standalone run with explicit manifest must ignore corrupt adjacent sidecars");
  assert_eq!(signed_ok.exit_code, 0);
  assert!(String::from_utf8(signed_ok.stdout).unwrap().starts_with("stdin=signed\n"));
}
