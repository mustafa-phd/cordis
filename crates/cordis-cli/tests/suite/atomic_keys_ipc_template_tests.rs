use cordis_cli::cli::KeygenOptions;
use cordis_cli::cli::scaffold::{BuiltinTemplate, CreateArgs};
use cordis_cli::run_keygen;
use cordis_cli::runtime::config::{DaemonConfig, EXIT_CODE_FATAL, EXIT_CODE_RELOAD, SignalKind};
use cordis_cli::runtime::diagnostics::integrity::load_secret_key;
use cordis_cli::runtime::worker::supervisor::ipc::async_io::{read_frame, write_frame};
use cordis_cli::runtime::worker::supervisor::ipc::{
  DEFAULT_MAX_FRAME_SIZE, ExitDecision, FRAME_HEADER_LEN, HeartbeatPayload, IpcError, IpcMessage, SupervisorPolicy, WorkerExitStatus, decode_frame, encode_frame,
};
#[cfg(unix)]
use cordis_cli::runtime::worker::supervisor::{bind_unix_listener, create_private_socket_dir};
use cordis_cli::{ScaffoldOptions, run_scaffold_with_args};

use crate::common::TempDir;

#[test]
fn atomic_0o600_secret_key_generation_cleans_up_temp_files_and_rejects_symlinks() {
  let dir = TempDir::new("keygen");
  let sk = dir.path().join("atomic.ml-dsa-65.sk");
  let pk = dir.path().join("atomic.ml-dsa-65.pk");

  // 1. Fresh generation (force = false) creates valid key with 0o600 permissions and no leftover temp files.
  let out = run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into_owned(), out_public: pk.to_string_lossy().into_owned(), force: false }).expect("initial keygen should succeed");
  assert_eq!(out.secret_key_path, sk);
  assert_eq!(out.public_key_path, pk);
  assert!(load_secret_key(&sk).is_ok());

  let leftovers: Vec<_> = std::fs::read_dir(dir.path()).unwrap().filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().contains(".tmp.")).collect();
  assert!(leftovers.is_empty(), "unexpected leftover temp files after keygen: {leftovers:?}");

  #[cfg(unix)]
  {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let meta_initial = std::fs::symlink_metadata(&sk).unwrap();
    assert_eq!(meta_initial.permissions().mode() & 0o777, 0o600);
    let initial_ino = meta_initial.ino();

    // 2. Overwriting with force = true atomically swaps in a new 0o600 inode.
    run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into_owned(), out_public: pk.to_string_lossy().into_owned(), force: true })
      .expect("forced keygen should atomically replace existing key");
    let meta_replaced = std::fs::symlink_metadata(&sk).unwrap();
    assert_eq!(meta_replaced.permissions().mode() & 0o777, 0o600);
    assert_ne!(initial_ino, meta_replaced.ino());
    assert!(load_secret_key(&sk).is_ok());

    // 3. Reject both live and dangling symlink destinations without following or leaving temp files.
    let target_file = dir.path().join("protected.txt");
    std::fs::write(&target_file, "do-not-overwrite").unwrap();

    let live_link = dir.path().join("live-link.sk");
    std::os::unix::fs::symlink(&target_file, &live_link).unwrap();

    let dangling_target = dir.path().join("nonexistent-target.sk");
    let dangling_link = dir.path().join("dangling-link.sk");
    std::os::unix::fs::symlink(&dangling_target, &dangling_link).unwrap();

    for (label, link) in [("live", &live_link), ("dangling", &dangling_link)] {
      for force in [false, true] {
        let err = run_keygen(&KeygenOptions { out_secret: link.to_string_lossy().into_owned(), out_public: dir.path().join(format!("{label}-{force}.pk")).to_string_lossy().into_owned(), force })
          .expect_err("symlink destination must be rejected");
        assert!(err.contains("symlink"), "expected symlink error for {label} (force={force}), got: {err}");
      }
    }

    assert_eq!(std::fs::read_to_string(&target_file).unwrap(), "do-not-overwrite");
    assert!(!dangling_target.exists(), "dangling symlink target must not be created");
    let leftovers_after: Vec<_> = std::fs::read_dir(dir.path()).unwrap().filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().contains(".tmp.")).collect();
    assert!(leftovers_after.is_empty(), "unexpected leftover temp files after symlink rejection: {leftovers_after:?}");
  }
}

#[tokio::test]
async fn strict_postcard_ipc_decoding_rejects_trailing_bytes() {
  let msg = IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: 1_700_000_000_000 });
  let valid_frame = encode_frame(&msg, DEFAULT_MAX_FRAME_SIZE).expect("encode valid frame");

  // Sanity check: valid frame decodes cleanly via both sync and async paths.
  let (decoded, consumed) = decode_frame(&valid_frame, DEFAULT_MAX_FRAME_SIZE).expect("decode valid sync frame");
  assert_eq!(decoded, msg);
  assert_eq!(consumed, valid_frame.len());

  let mut async_buf = Vec::new();
  write_frame(&mut async_buf, &msg, DEFAULT_MAX_FRAME_SIZE).await.expect("write async frame");
  let mut cursor = std::io::Cursor::new(async_buf);
  let async_decoded = read_frame(&mut cursor, DEFAULT_MAX_FRAME_SIZE).await.expect("read async frame").expect("expected Some(message)");
  assert_eq!(async_decoded, msg);

  // Construct a frame whose declared payload length includes extra trailing bytes.
  let mut polluted_payload = valid_frame[FRAME_HEADER_LEN..].to_vec();
  polluted_payload.extend_from_slice(&[0xde, 0xad]);
  let mut polluted_frame = Vec::with_capacity(FRAME_HEADER_LEN + polluted_payload.len());
  polluted_frame.extend_from_slice(&(polluted_payload.len() as u32).to_be_bytes());
  polluted_frame.extend_from_slice(&polluted_payload);

  let sync_err = decode_frame(&polluted_frame, DEFAULT_MAX_FRAME_SIZE).expect_err("sync decode_frame must reject trailing bytes");
  assert!(matches!(sync_err, IpcError::Decode(_)), "expected IpcError::Decode from decode_frame, got: {sync_err:?}");

  let mut polluted_cursor = std::io::Cursor::new(polluted_frame);
  let async_err = read_frame(&mut polluted_cursor, DEFAULT_MAX_FRAME_SIZE).await.expect_err("async read_frame must reject trailing bytes");
  assert!(matches!(async_err, IpcError::Decode(_)), "expected IpcError::Decode from read_frame, got: {async_err:?}");
}

#[test]
fn rust_app_template_has_no_inline_cfg_test_and_scaffolds_tests_file() {
  let files = BuiltinTemplate::RustApp.files();

  let main_rs = files.iter().find(|f| f.path == "src/main.rs").expect("rust-app template must embed src/main.rs").contents;
  assert!(!main_rs.contains("#[cfg(test)]"), "rust-app src/main.rs must not contain inline #[cfg(test)]");

  let lib_rs = files.iter().find(|f| f.path == "src/lib.rs").expect("rust-app template must embed src/lib.rs").contents;
  assert!(!lib_rs.contains("#[cfg(test)]"), "rust-app src/lib.rs must not contain inline #[cfg(test)]");

  let test_file = files.iter().find(|f| f.path == "tests/health_tests.rs").expect("rust-app template must embed tests/health_tests.rs").contents;
  assert!(test_file.contains("#[test]"));
  assert!(test_file.contains("#[tokio::test]"));

  // Scaffold a rust-app project and verify files on disk and placeholder substitution.
  let dir = TempDir::new("scaffold-rust-app");
  let code =
    run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { template: Some("rust-app".to_string()), project: Some("my-demo-app".to_string()), yes: true, ..Default::default() }, dir.path());
  assert_eq!(code, 0, "scaffolding rust-app should succeed");

  let proj = dir.path().join("my-demo-app");
  let disk_main = std::fs::read_to_string(proj.join("src/main.rs")).unwrap();
  let disk_lib = std::fs::read_to_string(proj.join("src/lib.rs")).unwrap();
  let disk_tests = std::fs::read_to_string(proj.join("tests/health_tests.rs")).unwrap();

  assert!(!disk_main.contains("#[cfg(test)]"));
  assert!(disk_main.contains("my_demo_app::mount_routes"));
  assert!(!disk_lib.contains("#[cfg(test)]"));
  assert!(disk_lib.contains("my-demo-app"));
  assert!(disk_tests.contains("use my_demo_app::{"));
  assert!(disk_tests.contains("\"my-demo-app\""));
  assert!(!disk_tests.contains("{{crate_name}}"));
  assert!(!disk_tests.contains("{{project_name}}"));
}

#[test]
fn supervisor_policy_evaluate_exit_transitions_and_backoff_boundaries() {
  let base_cfg = DaemonConfig {
    enabled: true,
    auto_restart: true,
    max_restarts: 3,
    crash_window_ms: 10_000,
    stability_threshold_ms: 5_000,
    restart_delay_ms: 100,
    max_restart_delay_ms: 250,
    backoff_multiplier: 2.0,
    ..DaemonConfig::default()
  };

  let mut policy = SupervisorPolicy::new(base_cfg.clone());

  // 1. !started stops immediately.
  let d = policy.evaluate_exit(WorkerExitStatus { code: Some(1), signal: None, started: false, uptime_ms: None, exiting: false, heartbeat_timed_out: false }, 1_000);
  assert!(matches!(d, ExitDecision::Stop { exit_code: 1, ref reason } if reason.contains("before sending Start")), "got: {d:?}");

  // 2. exiting stops immediately.
  let d = policy.evaluate_exit(WorkerExitStatus { code: Some(0), signal: None, started: true, uptime_ms: Some(100), exiting: true, heartbeat_timed_out: false }, 1_000);
  assert!(matches!(d, ExitDecision::Stop { exit_code: 0, ref reason } if reason.contains("graceful shutdown")), "got: {d:?}");

  // 3. Clean exit code 0 stops immediately.
  let d = policy.evaluate_exit(WorkerExitStatus { code: Some(0), signal: None, started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false }, 1_000);
  assert!(matches!(d, ExitDecision::Stop { exit_code: 0, .. }), "got: {d:?}");

  // 4. EXIT_CODE_FATAL stops immediately.
  let d = policy.evaluate_exit(WorkerExitStatus { code: Some(EXIT_CODE_FATAL), signal: None, started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false }, 1_000);
  assert!(matches!(d, ExitDecision::Stop { exit_code: EXIT_CODE_FATAL, .. }), "got: {d:?}");

  // 5. Signal terminations (including fatal crash signals) stop immediately without restart.
  for sig in [SignalKind::SigTerm, SignalKind::SigAbrt, SignalKind::SigBus, SignalKind::SigFpe, SignalKind::SigIll, SignalKind::SigSegv, SignalKind::SigStop] {
    let d = policy.evaluate_exit(WorkerExitStatus { code: None, signal: Some(sig), started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false }, 1_000);
    assert!(matches!(d, ExitDecision::Stop { exit_code, .. } if exit_code == sig.exit_code()), "signal {sig} should stop: {d:?}");
  }

  // 6. EXIT_CODE_RELOAD always restarts immediately without incrementing crash count.
  let d = policy.evaluate_exit(WorkerExitStatus { code: Some(EXIT_CODE_RELOAD), signal: None, started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false }, 1_000);
  assert_eq!(d, ExitDecision::RestartImmediate);
  assert_eq!(policy.crash_count(), 0);

  // 7. Heartbeat-timeout SigKill restarts when auto_restart=true, stops when auto_restart=false.
  let d = policy.evaluate_exit(WorkerExitStatus { code: None, signal: Some(SignalKind::SigKill), started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: true }, 1_000);
  assert_eq!(d, ExitDecision::RestartAfter { delay_ms: 100 });
  assert_eq!(policy.crash_count(), 1);

  let mut no_auto = SupervisorPolicy::new(DaemonConfig { auto_restart: false, ..base_cfg.clone() });
  let d_no_auto = no_auto.evaluate_exit(WorkerExitStatus { code: None, signal: Some(SignalKind::SigKill), started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: true }, 1_000);
  assert!(matches!(d_no_auto, ExitDecision::Stop { exit_code, .. } if exit_code == SignalKind::SigKill.exit_code()), "got: {d_no_auto:?}");

  // 8. Exponential backoff clamps to max_restart_delay_ms, then exceeds max_restarts with non-zero exit code.
  let crash = WorkerExitStatus { code: Some(1), signal: None, started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false };
  assert_eq!(policy.evaluate_exit(crash, 1_500), ExitDecision::RestartAfter { delay_ms: 200 }); // 2nd crash: 100 * 2^1
  assert_eq!(policy.evaluate_exit(crash, 2_000), ExitDecision::RestartAfter { delay_ms: 250 }); // 3rd crash: 100 * 2^2 = 400 -> clamped to 250
  let limit_stop = policy.evaluate_exit(WorkerExitStatus { code: None, signal: None, started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false }, 2_500);
  assert!(matches!(limit_stop, ExitDecision::Stop { exit_code: 1, ref reason } if reason.contains("limit: 3")), "got: {limit_stop:?}");

  // 9. stability_threshold_ms resets crash window.
  let mut stable_policy = SupervisorPolicy::new(base_cfg.clone());
  assert_eq!(stable_policy.evaluate_exit(crash, 1_000), ExitDecision::RestartAfter { delay_ms: 100 });
  assert_eq!(stable_policy.evaluate_exit(crash, 2_000), ExitDecision::RestartAfter { delay_ms: 200 });
  assert_eq!(stable_policy.crash_count(), 2);
  let stable_crash = WorkerExitStatus { uptime_ms: Some(5_000), ..crash };
  assert_eq!(stable_policy.evaluate_exit(stable_crash, 7_000), ExitDecision::RestartAfter { delay_ms: 100 });
  assert_eq!(stable_policy.crash_count(), 1);

  // 10. crash_window_ms expiry evicts old crashes.
  let mut window_policy = SupervisorPolicy::new(base_cfg.clone());
  assert_eq!(window_policy.evaluate_exit(crash, 1_000), ExitDecision::RestartAfter { delay_ms: 100 });
  assert_eq!(window_policy.evaluate_exit(crash, 2_000), ExitDecision::RestartAfter { delay_ms: 200 });
  // After > 10_000ms from 2_000, both previous crashes expire.
  assert_eq!(window_policy.evaluate_exit(crash, 20_000), ExitDecision::RestartAfter { delay_ms: 100 });
  assert_eq!(window_policy.crash_count(), 1);

  // 11. Zero restart_delay_ms yields RestartImmediate.
  let mut zero_delay = SupervisorPolicy::new(DaemonConfig { restart_delay_ms: 0, max_restart_delay_ms: 0, ..base_cfg });
  assert_eq!(zero_delay.evaluate_exit(crash, 1_000), ExitDecision::RestartImmediate);
}

#[tokio::test]
async fn ipc_sync_and_async_error_boundaries() {
  let msg = IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: 42 });
  let frame = encode_frame(&msg, DEFAULT_MAX_FRAME_SIZE).expect("encode valid frame");
  let payload_len = frame.len() - FRAME_HEADER_LEN;

  // Exact max boundary succeeds; max - 1 fails with FrameTooLarge.
  let exact = encode_frame(&msg, payload_len).expect("exact payload_len max must succeed");
  assert_eq!(decode_frame(&exact, payload_len).expect("decode exact max").0, msg);
  assert!(matches!(encode_frame(&msg, payload_len - 1), Err(IpcError::FrameTooLarge { len, max }) if len == payload_len && max == payload_len - 1));
  assert!(matches!(decode_frame(&exact, payload_len - 1), Err(IpcError::FrameTooLarge { len, max }) if len == payload_len && max == payload_len - 1));

  // EmptyFrame (length prefix == 0).
  let zero_hdr = 0u32.to_be_bytes();
  assert!(matches!(decode_frame(&zero_hdr, DEFAULT_MAX_FRAME_SIZE), Err(IpcError::EmptyFrame)));
  let mut zero_cursor = std::io::Cursor::new(zero_hdr.to_vec());
  assert!(matches!(read_frame(&mut zero_cursor, DEFAULT_MAX_FRAME_SIZE).await, Err(IpcError::EmptyFrame)));

  // TruncatedFrame: short header (< 4 bytes).
  assert!(matches!(decode_frame(&[0x00, 0x01], DEFAULT_MAX_FRAME_SIZE), Err(IpcError::TruncatedFrame { expected: 4, actual: 2 })));
  let mut short_hdr_cursor = std::io::Cursor::new(vec![0x00, 0x01]);
  assert!(matches!(read_frame(&mut short_hdr_cursor, DEFAULT_MAX_FRAME_SIZE).await, Err(IpcError::TruncatedFrame { expected: 4, actual: 2 })));

  // TruncatedFrame: valid header but truncated payload.
  let truncated = &frame[..frame.len() - 1];
  assert!(matches!(decode_frame(truncated, DEFAULT_MAX_FRAME_SIZE), Err(IpcError::TruncatedFrame { .. })));
  let mut trunc_cursor = std::io::Cursor::new(truncated.to_vec());
  assert!(matches!(read_frame(&mut trunc_cursor, DEFAULT_MAX_FRAME_SIZE).await, Err(IpcError::TruncatedFrame { .. })));

  // Async FrameTooLarge.
  let mut too_large_cursor = std::io::Cursor::new(frame.clone());
  assert!(matches!(read_frame(&mut too_large_cursor, payload_len - 1).await, Err(IpcError::FrameTooLarge { .. })));

  // Async clean EOF returns Ok(None).
  let mut empty_cursor = std::io::Cursor::new(Vec::<u8>::new());
  assert_eq!(read_frame(&mut empty_cursor, DEFAULT_MAX_FRAME_SIZE).await.expect("clean EOF"), None);
}

#[cfg(unix)]
#[tokio::test]
async fn private_socket_dir_and_unix_listener_enforce_restrictive_permissions() {
  use std::os::unix::fs::PermissionsExt;

  let sock_dir = TempDir::from_existing(create_private_socket_dir().expect("create_private_socket_dir"));
  let dir_mode = std::fs::symlink_metadata(sock_dir.path()).expect("stat socket dir").permissions().mode() & 0o777;
  assert_eq!(dir_mode, 0o700, "private socket dir must have 0o700 permissions");

  let sock_path = sock_dir.path().join("supervisor.sock");
  let listener = bind_unix_listener(&sock_path).expect("bind_unix_listener");
  let sock_mode = std::fs::symlink_metadata(&sock_path).expect("stat unix socket").permissions().mode() & 0o777;
  assert_eq!(sock_mode, 0o600, "unix socket must have 0o600 permissions");

  drop(listener);
}

#[cfg(feature = "builder")]
#[test]
fn atomic_write_wasm_writes_valid_components_cleans_temp_files_and_preserves_existing_on_invalid_header() {
  use cordis_cli::builder::atomic_write_wasm;

  let dir = TempDir::new("atomic-wasm");
  let dest = dir.path().join("plugin.wasm");

  let v1 = [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0x01, 0x02];
  let v2 = [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0x03, 0x04, 0x05];

  // 1. Valid component write succeeds with no leftover temp files.
  atomic_write_wasm(&dest, &v1).expect("valid component write must succeed");
  assert_eq!(std::fs::read(&dest).unwrap(), v1);
  let leftovers = || -> Vec<_> { std::fs::read_dir(dir.path()).unwrap().filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().contains(".tmp.")).collect() };
  assert!(leftovers().is_empty(), "no leftover temp files after initial write");

  // 2. Atomic overwrite replaces content cleanly.
  atomic_write_wasm(&dest, &v2).expect("valid component overwrite must succeed");
  assert_eq!(std::fs::read(&dest).unwrap(), v2);
  assert!(leftovers().is_empty(), "no leftover temp files after overwrite");

  // 3. Invalid headers (empty, garbage, core module v1) are rejected without corrupting existing file or leaving temp files.
  let core_module = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (label, bad_bytes) in [("empty", &[][..]), ("garbage", &b"not-a-wasm-file"[..]), ("core-module", &core_module[..])] {
    let err = atomic_write_wasm(&dest, bad_bytes).expect_err(&format!("{label} header must be rejected"));
    assert!(err.to_string().contains("invalid WASM component"), "unexpected error for {label}: {err}");
    assert_eq!(std::fs::read(&dest).unwrap(), v2, "existing valid .wasm must remain intact after rejecting {label}");
    assert!(leftovers().is_empty(), "no leftover temp files after rejecting {label}");
  }
}
