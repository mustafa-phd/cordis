use crate::common::{TempDir, assert_err_contains, bmap, build_static_plugin_wasm, keygen, ps, sv, wr};
use cordis_cli::{CliAction, CliError, RunWasmOptions, WorkerConfig, extract_global_options, parse_args, run_wasm_command_with_io, show_command_help};
use cordis_package_wasm::{WasmWasiPreopenDir, WasmWasiPreopenMode};
#[cfg(feature = "builder")]
use std::io::Write as _;
#[cfg(feature = "builder")]
use std::process::{Command, Stdio};

const WAT_IO_ERROR: &str = r#"(import "wasi:io/error@0.2.0" (instance $io_err (export "error" (type $io_error_t (sub resource))))) (alias export $io_err "error" (type $error))"#;
const WAT_CLI_RUN_EXPORT: &str = r#"(alias core export $i "run" (core func $c_run)) (func $f_run (result (result)) (canon lift (core func $c_run))) (instance $run_inst (export "run" (func $f_run))) (export "wasi:cli/run@0.2.0" (instance $run_inst))"#;

fn echo_wasi_component_wasm() -> Vec<u8> {
  let wat = format!(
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
      (import "wasi:cli/stdin@0.2.0" (instance $stdin
        (alias outer 1 $in_stream (type $ist))
        (export "input-stream" (type $ist2 (eq $ist)))
        (export "get-stdin" (func (result (own $ist2))))
      ))
      (import "wasi:cli/stdout@0.2.0" (instance $stdout
        (alias outer 1 $out_stream (type $ost))
        (export "output-stream" (type $ost2 (eq $ost)))
        (export "get-stdout" (func (result (own $ost2))))
      ))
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

          (call $write (local.get $out) (i32.const 1024) (i32.const 6) (i32.const 4096))
          (call $read (local.get $in) (i64.const 256) (i32.const 2048))
          (if (i32.eqz (i32.load8_u (i32.const 2048)))
            (then
              (call $write (local.get $out) (i32.load (i32.const 2052)) (i32.load (i32.const 2056)) (i32.const 4096))
            )
          )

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
  wat::parse_str(&wat).expect("parse echo WASI component WAT")
}

fn stdio_wasi_component_wasm() -> Vec<u8> {
  let wat = format!(
    r#"
    (component
      {WAT_IO_ERROR}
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
      (alias export $streams "output-stream" (type $out_stream))
      (import "wasi:cli/stdout@0.2.0" (instance $stdout
        (alias outer 1 $out_stream (type $ost))
        (export "output-stream" (type $ost2 (eq $ost)))
        (export "get-stdout" (func (result (own $ost2))))
      ))
      (import "wasi:cli/stderr@0.2.0" (instance $stderr
        (alias outer 1 $out_stream (type $est))
        (export "output-stream" (type $est2 (eq $est)))
        (export "get-stderr" (func (result (own $est2))))
      ))
      (core module $mem_mod
        (memory (export "memory") 1)
        (data (i32.const 1024) "out-line\n")
        (data (i32.const 1100) "err-line\n")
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
          (call $write (call $get_stdout) (i32.const 1024) (i32.const 9) (i32.const 2048))
          (call $write (call $get_stderr) (i32.const 1100) (i32.const 9) (i32.const 2064))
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
  wat::parse_str(&wat).expect("parse stdio WASI component WAT")
}

fn exit_code_wasi_component_wasm(code: u8) -> Vec<u8> {
  let wat = format!(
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
          (call $exit (i32.const {code}))
          (i32.const 0)
        )
      )
      (core instance $i (instantiate $m (with "w" (instance (export "exit" (func $c_exit))))))
      {WAT_CLI_RUN_EXPORT}
    )
  "#
  );
  wat::parse_str(&wat).expect("parse exit-code WASI component WAT")
}

fn err_return_wasi_component_wasm() -> Vec<u8> {
  let wat = format!(
    r#"
    (component
      (core module $m
        (func (export "run") (result i32) (i32.const 1))
      )
      (core instance $i (instantiate $m))
      {WAT_CLI_RUN_EXPORT}
    )
  "#
  );
  wat::parse_str(&wat).expect("parse err-return WASI component WAT")
}

fn preopen_probe_wasi_component_wasm() -> Vec<u8> {
  let wat = format!(
    r#"
    (component
      {WAT_IO_ERROR}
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
      (alias export $streams "output-stream" (type $out_stream))
      (import "wasi:cli/stdout@0.2.0" (instance $stdout
        (alias outer 1 $out_stream (type $ost))
        (export "output-stream" (type $ost2 (eq $ost)))
        (export "get-stdout" (func (result (own $ost2))))
      ))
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
    &["run", "--port", "8080", "./tool.wasm"],
    &["run", "--host", "tool.wasm"],
    &["run", "--host", "127.0.0.1", "./tool.wasm"],
    &["run", "--listen", "127.0.0.1:8080", "./tool.wasm"],
    &["run", "--config", "server.port=8080", "./tool.wasm"],
    &["run", "--mode", "prod", "./tool.wasm"],
    &["run", "--log-file", "app.log", "./tool.wasm"],
    &["run", "--wasm", "./other.wasm", "./tool.wasm"],
  ];
  for case in app_only_cases {
    let err = parse_args(&sv(case), WorkerConfig::default()).unwrap_err();
    assert!(matches!(err, CliError::Syntax(_)), "expected syntax error for {case:?}, got {err:?}");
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
  wr(&echo_path, echo_wasi_component_wasm());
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
  wr(&echo_path, echo_wasi_component_wasm());
  wr(&stdio_path, stdio_wasi_component_wasm());
  wr(&exit42_path, exit_code_wasi_component_wasm(42));
  wr(&err1_path, err_return_wasi_component_wasm());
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
  wr(&echo_path, echo_wasi_component_wasm());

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
  assert!(unsigned_sidecar_err.contains("memory") || unsigned_sidecar_err.contains("limit") || unsigned_sidecar_err.contains("instantiate"), "unexpected error: {unsigned_sidecar_err}");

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
  assert!(tampered_unsigned_err.contains("memory") || tampered_unsigned_err.contains("limit") || tampered_unsigned_err.contains("instantiate"), "unexpected error: {tampered_unsigned_err}");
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
  assert!(clamped_err.contains("memory") || clamped_err.contains("limit") || clamped_err.contains("instantiate"), "unexpected error: {clamped_err}");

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
  wr(&echo_path, echo_wasi_component_wasm());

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
