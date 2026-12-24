use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use cordis_cli::WorkerConfig;
use cordis_cli::run_supervised_worker;
use cordis_cli::runtime::config::{DaemonConfig, EXIT_CODE_FATAL, EXIT_CODE_RELOAD, SignalKind};
use cordis_cli::runtime::worker::supervisor::bind_unix_listener;
use cordis_cli::runtime::worker::supervisor::ipc::async_io::{read_frame, write_frame};
use cordis_cli::runtime::worker::supervisor::ipc::{ConfigBootstrap, DEFAULT_MAX_FRAME_SIZE, ExitPayload, HeartbeatPayload, IpcMessage, SharedState, StartPayload, encode_frame};
use cordis_cli::{Supervisor, WorkerLaunchSpec};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;

use crate::common::TempDir;

/// Build a `WorkerLaunchSpec` that invokes `supervisor_worker_helper` in this test binary
/// via a POSIX wrapper script that translates `--worker-ipc <sock>` into an env var so
/// libtest's CLI parser does not reject `--worker-ipc`.
fn worker_launch_spec(dir: &Path, mode: &str) -> WorkerLaunchSpec {
  let exe = std::env::current_exe().expect("current_exe");
  let wrapper = dir.join(format!("worker-wrapper-{mode}.sh"));
  let script = format!(
    "#!/bin/sh\nif [ \"$1\" = \"--worker-ipc\" ]; then\n  export CORDIS_TEST_WORKER_IPC=\"$2\"\nfi\nexec '{}' --exact supervisor_heartbeat_signal_tests::supervisor_worker_helper --ignored --nocapture\n",
    exe.display()
  );
  std::fs::write(&wrapper, script).expect("write wrapper script");
  std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).expect("chmod wrapper script");

  WorkerLaunchSpec { program: wrapper, pre_args: Vec::new(), extra_env: vec![("CORDIS_TEST_WORKER_MODE".into(), mode.into())] }
}

#[tokio::test]
#[ignore]
async fn supervisor_worker_helper() {
  let sock_path = match std::env::var("CORDIS_TEST_WORKER_IPC") {
    Ok(p) if !p.is_empty() => PathBuf::from(p),
    _ => return,
  };
  let mode = std::env::var("CORDIS_TEST_WORKER_MODE").unwrap_or_default();

  let mut stream = UnixStream::connect(&sock_path).await.expect("connect to supervisor socket");
  let bootstrap = match read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE).await.expect("read ConfigBootstrap") {
    Some(IpcMessage::ConfigBootstrap(b)) => b,
    other => panic!("expected ConfigBootstrap, got {other:?}"),
  };

  write_frame(&mut stream, &IpcMessage::Start(StartPayload { daemon: bootstrap.config.daemon.clone() }), DEFAULT_MAX_FRAME_SIZE).await.expect("send Start");

  match mode.as_str() {
    "heartbeat_keepalive" => {
      // Heartbeat timeout is 320ms; periodic ticker sends 5 heartbeats 80ms apart (400ms > 320ms).
      let mut tick = tokio::time::interval(Duration::from_millis(80));
      tick.tick().await;
      for i in 1..=5u64 {
        tick.tick().await;
        write_frame(&mut stream, &IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: i * 80 }), DEFAULT_MAX_FRAME_SIZE).await.expect("send Heartbeat");
      }
      write_frame(&mut stream, &IpcMessage::Exit(ExitPayload { signal: None, reason: Some("keepalive complete".into()) }), DEFAULT_MAX_FRAME_SIZE).await.expect("send Exit");
    }
    "heartbeat_stall" => {
      // Never send a heartbeat; stall indefinitely until supervisor sends SIGKILL.
      std::future::pending::<()>().await;
    }
    "self_sigterm" => {
      // Unix stream FIFO guarantees Supervisor reads Start before EOF on exit.
      let pid = std::process::id().to_string();
      let _ = std::process::Command::new("kill").args(["-TERM", &pid]).status();
      std::future::pending::<()>().await;
    }
    "self_sigabrt" => {
      let pid = std::process::id().to_string();
      let _ = std::process::Command::new("kill").args(["-ABRT", &pid]).status();
      std::future::pending::<()>().await;
    }
    "exit_stall" => {
      write_frame(&mut stream, &IpcMessage::Exit(ExitPayload { signal: None, reason: Some("stalling during shutdown".into()) }), DEFAULT_MAX_FRAME_SIZE).await.expect("send Exit");
      // Refuse to exit after announcing graceful shutdown until supervisor enforces exit_timeout_ms.
      std::future::pending::<()>().await;
    }
    "ipc_truncated_crash" => {
      // Write a truncated 2-byte header, close stream, and exit with a distinct non-zero exit code.
      stream.write_all(&[0x00, 0x01]).await.expect("write truncated hdr");
      stream.flush().await.expect("flush truncated hdr");
      drop(stream);
      std::process::exit(42);
    }
    "ipc_oversized_frame" => {
      // Write an oversized frame length header (u32::MAX) and exit with code 1.
      stream.write_all(&u32::MAX.to_be_bytes()).await.expect("write oversized hdr");
      stream.flush().await.expect("flush oversized hdr");
      drop(stream);
      std::process::exit(1);
    }
    "ipc_corrupt_stall" => {
      // Write an invalid postcard payload (length 3, invalid enum discriminant 0xff) and stall forever.
      stream.write_all(&3u32.to_be_bytes()).await.expect("write corrupt hdr");
      stream.write_all(&[0xff, 0xff, 0xff]).await.expect("write corrupt body");
      stream.flush().await.expect("flush corrupt frame");
      std::future::pending::<()>().await;
    }
    "shared_reload" => {
      if bootstrap.shared.entries.get("generation").map(Vec::as_slice) == Some(b"1".as_slice()) {
        assert!(bootstrap.shared.start_time_ms > 0, "shared start_time_ms must be preserved");
        write_frame(&mut stream, &IpcMessage::Exit(ExitPayload { signal: None, reason: Some("shared state verified".into()) }), DEFAULT_MAX_FRAME_SIZE).await.expect("send Exit");
      } else {
        let mut next = bootstrap.shared.clone();
        next.entries.insert("generation".into(), b"1".to_vec());
        write_frame(&mut stream, &IpcMessage::Shared(next), DEFAULT_MAX_FRAME_SIZE).await.expect("send Shared");
        drop(stream);
        std::process::exit(EXIT_CODE_RELOAD);
      }
    }
    "fatal_exit" => {
      drop(stream);
      std::process::exit(EXIT_CODE_FATAL);
    }
    "crash_once_for_backoff" => {
      if let Ok(marker) = std::env::var("CORDIS_TEST_BACKOFF_PID_FILE") {
        std::fs::write(marker, std::process::id().to_string()).expect("write worker pid");
      }
      drop(stream);
      std::process::exit(1);
    }
    other => panic!("unknown CORDIS_TEST_WORKER_MODE: {other:?}"),
  }
}

#[tokio::test]
async fn supervisor_heartbeat_keepalive_prevents_timeout_and_allows_clean_exit() {
  let dir = TempDir::new("keepalive");
  let config = WorkerConfig {
    daemon: DaemonConfig { enabled: true, auto_restart: true, heartbeat_timeout_ms: Some(320), restart_delay_ms: 10, max_restarts: 2, ..DaemonConfig::default() },
    ..WorkerConfig::default()
  };

  let outcome = tokio::time::timeout(Duration::from_secs(10), Supervisor::new(config, worker_launch_spec(dir.path(), "heartbeat_keepalive")).run())
    .await
    .expect("supervisor timed out")
    .expect("supervisor run failed");

  assert_eq!(outcome.exit_code, 0, "outcome: {outcome:?}");
  assert_eq!(outcome.restarts, 0, "outcome: {outcome:?}");
  assert!(outcome.stop_reason.contains("graceful shutdown") || outcome.stop_reason.contains("cleanly"), "unexpected stop_reason: {}", outcome.stop_reason);
}

#[tokio::test]
async fn supervisor_heartbeat_timeout_restarts_and_hits_max_restarts_preserving_crash_history() {
  let dir = TempDir::new("timeout-restart");
  let config = WorkerConfig {
    daemon: DaemonConfig {
      enabled: true,
      auto_restart: true,
      heartbeat_timeout_ms: Some(120),
      restart_delay_ms: 10,
      max_restart_delay_ms: 20,
      max_restarts: 2,
      crash_window_ms: 60_000,
      stability_threshold_ms: 60_000,
      ..DaemonConfig::default()
    },
    ..WorkerConfig::default()
  };

  let outcome = tokio::time::timeout(Duration::from_secs(15), Supervisor::new(config, worker_launch_spec(dir.path(), "heartbeat_stall")).run())
    .await
    .expect("supervisor timed out")
    .expect("supervisor run failed");

  assert_eq!(outcome.restarts, 2, "outcome: {outcome:?}");
  assert_ne!(outcome.exit_code, 0, "outcome: {outcome:?}");
  assert!(
    outcome.stop_reason.contains("crashed 3 times") && outcome.stop_reason.contains("limit: 2"),
    "expected crash-limit stop reason proving crash history was preserved across Start, got: {}",
    outcome.stop_reason
  );
}

#[tokio::test]
async fn supervisor_heartbeat_timeout_with_auto_restart_disabled_stops_on_sigkill() {
  let dir = TempDir::new("timeout-no-restart");
  let config = WorkerConfig { daemon: DaemonConfig { enabled: true, auto_restart: false, heartbeat_timeout_ms: Some(120), max_restarts: 5, ..DaemonConfig::default() }, ..WorkerConfig::default() };

  let outcome = tokio::time::timeout(Duration::from_secs(10), Supervisor::new(config, worker_launch_spec(dir.path(), "heartbeat_stall")).run())
    .await
    .expect("supervisor timed out")
    .expect("supervisor run failed");

  assert_eq!(outcome.restarts, 0, "outcome: {outcome:?}");
  assert_eq!(outcome.exit_code, 137, "expected 128+9, got: {outcome:?}");
  assert!(outcome.stop_reason.contains("SIGKILL"), "expected SIGKILL stop reason, got: {}", outcome.stop_reason);
}

#[tokio::test]
async fn supervisor_external_sigterm_stops_cleanly_without_restarting() {
  let dir = TempDir::new("sigterm");
  let config = WorkerConfig { daemon: DaemonConfig { enabled: true, auto_restart: true, heartbeat_timeout_ms: None, max_restarts: 5, ..DaemonConfig::default() }, ..WorkerConfig::default() };

  let outcome =
    tokio::time::timeout(Duration::from_secs(10), Supervisor::new(config, worker_launch_spec(dir.path(), "self_sigterm")).run()).await.expect("supervisor timed out").expect("supervisor run failed");

  assert_eq!(outcome.restarts, 0, "outcome: {outcome:?}");
  assert_eq!(outcome.exit_code, 143, "expected 128+15, got: {outcome:?}");
  assert!(outcome.stop_reason.contains("SIGTERM"), "expected SIGTERM stop reason, got: {}", outcome.stop_reason);
}

#[tokio::test]
async fn supervisor_exit_timeout_force_kills_unresponsive_worker_without_heartbeat_timeout() {
  let dir = TempDir::new("exit-timeout");
  let config = WorkerConfig {
    daemon: DaemonConfig { enabled: true, auto_restart: true, heartbeat_timeout_ms: None, exit_timeout_ms: 150, max_restarts: 5, ..DaemonConfig::default() },
    ..WorkerConfig::default()
  };

  let outcome = tokio::time::timeout(Duration::from_secs(5), Supervisor::new(config, worker_launch_spec(dir.path(), "exit_stall")).run())
    .await
    .expect("supervisor must force-kill unresponsive child after exit_timeout_ms")
    .expect("supervisor run failed");

  assert_eq!(outcome.restarts, 0, "outcome: {outcome:?}");
  assert_eq!(outcome.exit_code, 137, "expected SIGKILL (128+9), got: {outcome:?}");
  assert!(outcome.stop_reason.contains("graceful shutdown"), "unexpected stop_reason: {}", outcome.stop_reason);
}

#[tokio::test]
async fn supervised_worker_emits_heartbeats_for_explicit_and_derived_intervals_and_none_when_disabled() {
  async fn run_case(tag: &str, heartbeat_interval_ms: Option<u64>, heartbeat_timeout_ms: Option<u64>, expect_heartbeats: usize) {
    let dir = TempDir::new(tag);
    std::fs::write(dir.path().join("cordis.yml"), "[]\n").expect("write cordis.yml");
    let sock_path = dir.path().join("worker.sock");
    let listener = bind_unix_listener(&sock_path).expect("bind socket");

    let base_url = dir.path().to_string_lossy().into_owned();
    let config = WorkerConfig {
      base_url: Some(base_url),
      path: "cordis.yml".into(),
      daemon: DaemonConfig { enabled: true, auto_restart: false, heartbeat_interval_ms, heartbeat_timeout_ms, ..DaemonConfig::default() },
      ..WorkerConfig::default()
    };

    let sock_for_worker = sock_path.clone();
    let worker_task = tokio::spawn(async move { run_supervised_worker(&sock_for_worker).await });

    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.expect("accept timeout").expect("accept failed");

    write_frame(&mut stream, &IpcMessage::ConfigBootstrap(ConfigBootstrap { config, shared: SharedState { start_time_ms: 1, entries: Default::default() } }), DEFAULT_MAX_FRAME_SIZE)
      .await
      .expect("send bootstrap");

    let start = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.expect("start timeout").expect("read start");
    assert!(matches!(start, Some(IpcMessage::Start(_))), "expected Start frame, got: {start:?}");

    if expect_heartbeats > 0 {
      let timeout = Duration::from_millis(heartbeat_timeout_ms.unwrap_or(240));
      let mut seen = 0usize;
      while seen < expect_heartbeats {
        let frame =
          tokio::time::timeout(timeout, read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.expect("worker must emit heartbeat before heartbeat_timeout_ms expires").expect("read heartbeat");
        match frame {
          Some(IpcMessage::Heartbeat(hb)) => {
            assert!(hb.timestamp_ms > 0, "heartbeat timestamp must be set");
            seen += 1;
          }
          other => panic!("expected Heartbeat frame, got: {other:?}"),
        }
      }
    } else {
      let maybe = tokio::time::timeout(Duration::from_millis(120), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await;
      assert!(maybe.is_err(), "expected no heartbeat frames when interval and timeout are unset/0, got: {maybe:?}");
    }

    write_frame(&mut stream, &IpcMessage::Exit(ExitPayload { signal: None, reason: Some("test complete".into()) }), DEFAULT_MAX_FRAME_SIZE).await.expect("send exit");

    let code = tokio::time::timeout(Duration::from_secs(5), worker_task).await.expect("worker shutdown timeout").expect("worker join").expect("worker ok");
    assert_eq!(code, 0);
  }

  // 1. Derived interval (timeout / 3) keeps worker alive past heartbeat_timeout_ms (4 ticks > 1 timeout window).
  run_case("worker-hb-derived", None, Some(180), 4).await;
  // 2. Explicit heartbeat_interval_ms emits periodic heartbeats.
  run_case("worker-hb-explicit", Some(40), Some(240), 3).await;
  // 3. Both unset / zero disables the heartbeat timer.
  run_case("worker-hb-disabled", Some(0), Some(0), 0).await;
}

#[tokio::test]
async fn supervised_worker_preserves_split_ipc_frames_across_heartbeat_ticks() {
  let dir = TempDir::new("split-frame");
  std::fs::write(dir.path().join("cordis.yml"), "[]\n").expect("write cordis.yml");
  let sock_path = dir.path().join("worker.sock");
  let listener = bind_unix_listener(&sock_path).expect("bind socket");

  let config = WorkerConfig {
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    path: "cordis.yml".into(),
    daemon: DaemonConfig { enabled: true, auto_restart: false, heartbeat_interval_ms: Some(30), heartbeat_timeout_ms: Some(300), ..DaemonConfig::default() },
    ..WorkerConfig::default()
  };

  let sock_for_worker = sock_path.clone();
  let worker_task = tokio::spawn(async move { run_supervised_worker(&sock_for_worker).await });

  let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.expect("accept timeout").expect("accept failed");
  write_frame(&mut stream, &IpcMessage::ConfigBootstrap(ConfigBootstrap { config, shared: SharedState { start_time_ms: 1, entries: Default::default() } }), DEFAULT_MAX_FRAME_SIZE)
    .await
    .expect("send bootstrap");

  let start = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.expect("start timeout").expect("read start");
  assert!(matches!(start, Some(IpcMessage::Start(_))));

  let exit_bytes = encode_frame(&IpcMessage::Exit(ExitPayload { signal: Some(SignalKind::SigTerm), reason: Some("split-frame-test".into()) }), DEFAULT_MAX_FRAME_SIZE).expect("encode exit");
  assert!(exit_bytes.len() > 6, "exit frame should be large enough to split header and payload");

  // Chunk 1: first 2 bytes of the 4-byte length header.
  stream.write_all(&exit_bytes[..2]).await.expect("write hdr part 1");
  stream.flush().await.expect("flush hdr part 1");
  let hb1 = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.expect("hb1 timeout").expect("read hb1");
  assert!(matches!(hb1, Some(IpcMessage::Heartbeat(_))), "expected Heartbeat while header is split, got: {hb1:?}");

  // Chunk 2: remaining 2 bytes of header + first 2 bytes of payload.
  stream.write_all(&exit_bytes[2..6]).await.expect("write hdr part 2 + payload part 1");
  stream.flush().await.expect("flush part 2");
  let hb2 = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.expect("hb2 timeout").expect("read hb2");
  assert!(matches!(hb2, Some(IpcMessage::Heartbeat(_))), "expected Heartbeat while payload is split, got: {hb2:?}");

  // Chunk 3: remainder of payload.
  stream.write_all(&exit_bytes[6..]).await.expect("write payload rest");
  stream.flush().await.expect("flush payload rest");

  let code = tokio::time::timeout(Duration::from_secs(5), worker_task).await.expect("worker exit timeout").expect("worker join").expect("worker ok");
  assert_eq!(code, 0, "worker must decode split Exit frame cleanly across heartbeat ticks");
}

#[tokio::test]
async fn supervisor_fatal_sigabrt_stops_immediately_with_zero_restarts() {
  let dir = TempDir::new("sigabrt");
  let config = WorkerConfig { daemon: DaemonConfig { enabled: true, auto_restart: true, heartbeat_timeout_ms: None, max_restarts: 5, ..DaemonConfig::default() }, ..WorkerConfig::default() };

  let outcome =
    tokio::time::timeout(Duration::from_secs(10), Supervisor::new(config, worker_launch_spec(dir.path(), "self_sigabrt")).run()).await.expect("supervisor timed out").expect("supervisor run failed");

  assert_eq!(outcome.restarts, 0, "fatal SIGABRT must not restart, outcome: {outcome:?}");
  assert_eq!(outcome.exit_code, 134, "expected 128+6 (SIGABRT), got: {outcome:?}");
  assert!(outcome.stop_reason.contains("SIGABRT"), "expected SIGABRT stop reason, got: {}", outcome.stop_reason);
}

#[cfg(feature = "builder")]
#[tokio::test]
async fn supervised_worker_sends_exit_ipc_on_sigterm_and_supervisor_cleans_sock_dir_on_sigterm() {
  let dir = TempDir::new("sigterm-e2e");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "[]\n").expect("write cordis.yml");

  // 1. Spawn real `cordis --worker-ipc <sock>` and send SIGTERM directly to the worker.
  let sock_path = dir.path().join("direct-worker.sock");
  let listener = bind_unix_listener(&sock_path).expect("bind socket");
  let mut worker_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_cordis")).args(["--worker-ipc", sock_path.to_str().unwrap()]).spawn().expect("spawn cordis worker");

  let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.expect("accept worker").expect("accept ok");
  let config = WorkerConfig {
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    path: "cordis.yml".into(),
    daemon: DaemonConfig { enabled: true, auto_restart: false, ..DaemonConfig::default() },
    ..WorkerConfig::default()
  };
  write_frame(&mut stream, &IpcMessage::ConfigBootstrap(ConfigBootstrap { config, shared: SharedState { start_time_ms: 1, entries: Default::default() } }), DEFAULT_MAX_FRAME_SIZE)
    .await
    .expect("send bootstrap");
  let start = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.expect("read start").expect("start ok");
  assert!(matches!(start, Some(IpcMessage::Start(_))));

  let wpid = worker_child.id().expect("worker pid").to_string();
  let status = std::process::Command::new("kill").args(["-TERM", &wpid]).status().expect("send SIGTERM to worker");
  assert!(status.success());

  let exit_frame = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.expect("read worker exit").expect("exit ok");
  assert!(matches!(exit_frame, Some(IpcMessage::Exit(ExitPayload { signal: Some(SignalKind::SigTerm), .. }))), "supervised worker must send IpcMessage::Exit(SigTerm) on SIGTERM, got: {exit_frame:?}");
  let wstatus = tokio::time::timeout(Duration::from_secs(5), worker_child.wait()).await.expect("worker exit wait").expect("wait ok");
  assert!(wstatus.success(), "worker should exit 0 cleanly on SIGTERM, got: {wstatus:?}");

  // 2. Spawn supervised `cordis run` in a private TMPDIR, send SIGTERM, verify clean exit & sock_dir cleanup.
  let tmp_dir = dir.path().join("tmp");
  std::fs::create_dir_all(&tmp_dir).unwrap();
  let mut sup_child =
    tokio::process::Command::new(env!("CARGO_BIN_EXE_cordis")).env("TMPDIR", &tmp_dir).args(["run", "--no-env", cfg_path.to_str().unwrap()]).spawn().expect("spawn supervised cordis run");

  // Wait until the supervisor child process creates its cordis-ipc-* directory in tmp_dir.
  let created = tokio::time::timeout(Duration::from_secs(5), async {
    let mut tick = tokio::time::interval(Duration::from_millis(10));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
      tick.tick().await;
      if std::fs::read_dir(&tmp_dir).is_ok_and(|rd| rd.filter_map(Result::ok).any(|e| e.file_name().to_string_lossy().starts_with("cordis-ipc-"))) {
        return true;
      }
    }
  })
  .await
  .unwrap_or(false);
  assert!(created, "supervisor must create cordis-ipc-* socket dir in TMPDIR");

  let spid = sup_child.id().expect("supervisor pid").to_string();
  let kstatus = std::process::Command::new("kill").args(["-TERM", &spid]).status().expect("send SIGTERM to supervisor");
  assert!(kstatus.success());

  let sup_status = tokio::time::timeout(Duration::from_secs(5), sup_child.wait()).await.expect("supervisor must exit on SIGTERM").expect("wait supervisor");
  assert!(sup_status.code().is_some(), "supervisor should exit cleanly instead of dying to unhandled SIGTERM: {sup_status:?}");

  let leftovers: Vec<_> = std::fs::read_dir(&tmp_dir).unwrap().filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().starts_with("cordis-ipc-")).collect();
  assert!(leftovers.is_empty(), "supervisor RAII guard must remove sock_dir on SIGTERM, leftovers: {leftovers:?}");
}

#[tokio::test]
async fn supervisor_reaps_and_preserves_exit_code_on_mid_frame_disconnect() {
  let dir = TempDir::new("ipc-truncated");
  let config = WorkerConfig { daemon: DaemonConfig { enabled: true, auto_restart: false, max_restarts: 3, ..DaemonConfig::default() }, ..WorkerConfig::default() };

  let outcome = tokio::time::timeout(Duration::from_secs(10), Supervisor::new(config, worker_launch_spec(dir.path(), "ipc_truncated_crash")).run())
    .await
    .expect("supervisor timed out")
    .expect("supervisor must handle TruncatedFrame without returning Err");

  assert_eq!(outcome.restarts, 0, "outcome: {outcome:?}");
  assert_eq!(outcome.exit_code, 42, "must preserve worker real exit code 42, got: {outcome:?}");
}

#[tokio::test]
async fn supervisor_reaps_and_applies_restart_policy_on_oversized_ipc_frame() {
  let dir = TempDir::new("ipc-oversized");
  let config = WorkerConfig {
    daemon: DaemonConfig {
      enabled: true,
      auto_restart: true,
      restart_delay_ms: 10,
      max_restart_delay_ms: 20,
      max_restarts: 2,
      crash_window_ms: 60_000,
      stability_threshold_ms: 60_000,
      ..DaemonConfig::default()
    },
    ..WorkerConfig::default()
  };

  let outcome = tokio::time::timeout(Duration::from_secs(15), Supervisor::new(config, worker_launch_spec(dir.path(), "ipc_oversized_frame")).run())
    .await
    .expect("supervisor timed out")
    .expect("supervisor must handle FrameTooLarge without returning Err");

  assert_eq!(outcome.restarts, 2, "must apply restart policy up to max_restarts, outcome: {outcome:?}");
  assert_ne!(outcome.exit_code, 0, "outcome: {outcome:?}");
  assert!(outcome.stop_reason.contains("crashed 3 times") && outcome.stop_reason.contains("limit: 2"), "unexpected stop_reason: {}", outcome.stop_reason);
}

#[tokio::test]
async fn supervisor_kills_reaps_and_restarts_stalled_worker_after_corrupt_ipc_frame() {
  let dir = TempDir::new("ipc-corrupt-stall");
  let config = WorkerConfig {
    daemon: DaemonConfig {
      enabled: true,
      auto_restart: true,
      restart_delay_ms: 10,
      max_restart_delay_ms: 20,
      max_restarts: 1,
      crash_window_ms: 60_000,
      stability_threshold_ms: 60_000,
      ..DaemonConfig::default()
    },
    ..WorkerConfig::default()
  };

  let outcome = tokio::time::timeout(Duration::from_secs(15), Supervisor::new(config, worker_launch_spec(dir.path(), "ipc_corrupt_stall")).run())
    .await
    .expect("supervisor must bound-wait, kill, and reap stalled worker")
    .expect("supervisor must handle Decode error without returning Err");

  assert_eq!(outcome.restarts, 1, "must restart stalled worker once before hitting max_restarts=1, outcome: {outcome:?}");
  assert_eq!(outcome.exit_code, 137, "expected SIGKILL exit code 137 after forced kill, outcome: {outcome:?}");
  assert!(outcome.stop_reason.contains("crashed 2 times") && outcome.stop_reason.contains("limit: 1"), "unexpected stop_reason: {}", outcome.stop_reason);
}

#[tokio::test]
async fn supervised_worker_shuts_down_runtime_cleanly_on_ipc_error() {
  let dir = TempDir::new("worker-ipc-err");
  let cfg_path = dir.path().join("cordis.yml");
  let ledger_path = dir.path().join("integrity.ledger");
  std::fs::write(&cfg_path, "[]\n").expect("write cordis.yml");
  let sock_path = dir.path().join("worker.sock");
  let listener = bind_unix_listener(&sock_path).expect("bind socket");

  let config = WorkerConfig {
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    path: "cordis.yml".into(),
    ledger_out: Some(ledger_path.to_string_lossy().into_owned()),
    daemon: DaemonConfig { enabled: true, auto_restart: false, ..DaemonConfig::default() },
    ..WorkerConfig::default()
  };

  let sock_for_worker = sock_path.clone();
  let worker_task = tokio::spawn(async move { run_supervised_worker(&sock_for_worker).await });

  let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.expect("accept timeout").expect("accept failed");
  write_frame(&mut stream, &IpcMessage::ConfigBootstrap(ConfigBootstrap { config, shared: SharedState { start_time_ms: 1, entries: Default::default() } }), DEFAULT_MAX_FRAME_SIZE)
    .await
    .expect("send bootstrap");

  let start = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)).await.expect("start timeout").expect("read start");
  assert!(matches!(start, Some(IpcMessage::Start(_))));

  // Send an oversized frame length header to trigger FrameTooLarge inside run_supervised_worker.
  stream.write_all(&u32::MAX.to_be_bytes()).await.expect("write oversized hdr");
  stream.flush().await.expect("flush oversized hdr");

  let code = tokio::time::timeout(Duration::from_secs(5), worker_task)
    .await
    .expect("worker must exit promptly on IPC error")
    .expect("worker join")
    .expect("worker must return Ok(1) after clean shutdown instead of Err(IpcError)");
  assert_eq!(code, 1, "worker must return non-zero exit code 1 on IPC error");
  assert!(ledger_path.is_file(), "rt.shutdown(None) must flush the integrity ledger to {} before exiting", ledger_path.display());
}

#[tokio::test]
async fn supervisor_persists_shared_state_across_reload_restarts_and_stops_on_fatal() {
  let dir = TempDir::new("shared-reload-fatal");

  // 1. IpcMessage::Shared persists across EXIT_CODE_RELOAD restart.
  let reload_cfg = WorkerConfig { daemon: DaemonConfig { enabled: true, auto_restart: false, max_restarts: 0, ..DaemonConfig::default() }, ..WorkerConfig::default() };
  let reload_outcome = tokio::time::timeout(Duration::from_secs(10), Supervisor::new(reload_cfg, worker_launch_spec(dir.path(), "shared_reload")).run())
    .await
    .expect("shared_reload supervisor timed out")
    .expect("shared_reload supervisor failed");
  assert_eq!(reload_outcome.exit_code, 0, "outcome: {reload_outcome:?}");
  assert_eq!(reload_outcome.restarts, 1, "expected 1 reload restart: {reload_outcome:?}");

  // 2. EXIT_CODE_FATAL stops immediately with 0 restarts even when auto_restart=true.
  let fatal_cfg = WorkerConfig { daemon: DaemonConfig { enabled: true, auto_restart: true, max_restarts: 5, restart_delay_ms: 10, ..DaemonConfig::default() }, ..WorkerConfig::default() };
  let fatal_outcome = tokio::time::timeout(Duration::from_secs(10), Supervisor::new(fatal_cfg, worker_launch_spec(dir.path(), "fatal_exit")).run())
    .await
    .expect("fatal_exit supervisor timed out")
    .expect("fatal_exit supervisor failed");
  assert_eq!(fatal_outcome.restarts, 0, "EXIT_CODE_FATAL must not restart: {fatal_outcome:?}");
  assert_eq!(fatal_outcome.exit_code, EXIT_CODE_FATAL, "outcome: {fatal_outcome:?}");
  assert!(fatal_outcome.stop_reason.contains("fatal"), "unexpected stop_reason: {}", fatal_outcome.stop_reason);
}

#[tokio::test]
#[ignore]
async fn supervisor_signal_driver_helper() {
  let Ok(phase) = std::env::var("CORDIS_TEST_SIGNAL_PHASE") else {
    return;
  };
  let work_dir = PathBuf::from(std::env::var("CORDIS_TEST_SIGNAL_DIR").expect("CORDIS_TEST_SIGNAL_DIR"));
  let outcome_file = PathBuf::from(std::env::var("CORDIS_TEST_OUTCOME_FILE").expect("CORDIS_TEST_OUTCOME_FILE"));

  let (config, spec) = match phase.as_str() {
    "startup" => {
      let marker = work_dir.join("startup.ready");
      let wrapper = work_dir.join("startup-block.sh");
      std::fs::write(&wrapper, format!("#!/bin/sh\ntouch '{}'\nexec sleep 30\n", marker.display())).expect("write startup blocker");
      std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).expect("chmod startup blocker");
      (
        WorkerConfig { daemon: DaemonConfig { enabled: true, auto_restart: true, max_restarts: 3, ..DaemonConfig::default() }, ..WorkerConfig::default() },
        WorkerLaunchSpec { program: wrapper, pre_args: Vec::new(), extra_env: Vec::new() },
      )
    }
    "backoff" => {
      let pid_file = work_dir.join("worker.pid");
      let mut spec = worker_launch_spec(&work_dir, "crash_once_for_backoff");
      spec.extra_env.push(("CORDIS_TEST_BACKOFF_PID_FILE".into(), pid_file.to_string_lossy().into_owned()));
      (
        WorkerConfig {
          daemon: DaemonConfig { enabled: true, auto_restart: true, max_restarts: 3, restart_delay_ms: 5_000, max_restart_delay_ms: 5_000, ..DaemonConfig::default() },
          ..WorkerConfig::default()
        },
        spec,
      )
    }
    other => panic!("unknown CORDIS_TEST_SIGNAL_PHASE: {other:?}"),
  };

  let outcome = Supervisor::new(config, spec).run().await.expect("supervisor driver run");
  std::fs::write(&outcome_file, format!("{}|{}|{}", outcome.exit_code, outcome.restarts, outcome.stop_reason)).expect("write outcome");
}

#[tokio::test]
async fn supervisor_handles_sigterm_sigint_sighup_during_startup_and_restart_backoff() {
  let exe = std::env::current_exe().expect("current_exe");

  for (sig_flag, sig_kind) in [("-TERM", SignalKind::SigTerm), ("-INT", SignalKind::SigInt), ("-HUP", SignalKind::SigHup)] {
    for phase in ["startup", "backoff"] {
      let dir = TempDir::new(&format!("sup-sig-{phase}-{}", sig_kind.as_str()));
      let outcome_file = dir.path().join("outcome.txt");

      let mut child = tokio::process::Command::new(&exe)
        .args(["--exact", "supervisor_heartbeat_signal_tests::supervisor_signal_driver_helper", "--ignored", "--nocapture"])
        .env("CORDIS_TEST_SIGNAL_PHASE", phase)
        .env("CORDIS_TEST_SIGNAL_DIR", dir.path())
        .env("CORDIS_TEST_OUTCOME_FILE", &outcome_file)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn supervisor signal driver");

      // Wait deterministically for the supervisor to reach the target phase.
      let ready = if phase == "startup" {
        tokio::time::timeout(Duration::from_secs(5), async {
          let mut tick = tokio::time::interval(Duration::from_millis(10));
          tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
          loop {
            tick.tick().await;
            if dir.path().join("startup.ready").is_file() {
              return true;
            }
          }
        })
        .await
        .unwrap_or(false)
      } else {
        let stderr = child.stderr.take().expect("piped stderr for backoff phase");
        tokio::time::timeout(Duration::from_secs(5), async move {
          use tokio::io::{AsyncBufReadExt, BufReader};
          let mut lines = BufReader::new(stderr).lines();
          while let Ok(Some(line)) = lines.next_line().await {
            if line.contains("restarting worker in ") {
              return true;
            }
          }
          false
        })
        .await
        .unwrap_or(false)
      };
      assert!(ready, "timed out waiting for supervisor {phase} phase ({sig_kind})");

      let spid = child.id().expect("driver pid").to_string();
      let kstatus = std::process::Command::new("kill").args([sig_flag, &spid]).status().expect("send signal");
      assert!(kstatus.success(), "kill {sig_flag} failed");

      let status = tokio::time::timeout(Duration::from_secs(5), child.wait()).await.expect("driver exit timeout").expect("driver wait");
      assert!(status.success(), "supervisor driver should exit 0 after recording outcome ({phase}/{sig_kind}): {status:?}");

      let recorded = std::fs::read_to_string(&outcome_file).expect("read recorded outcome");
      let parts: Vec<&str> = recorded.splitn(3, '|').collect();
      assert_eq!(parts.len(), 3, "malformed outcome: {recorded}");
      assert_eq!(parts[0].parse::<i32>().unwrap(), sig_kind.exit_code(), "{phase}/{sig_kind} exit_code mismatch: {recorded}");
      let expected_restarts = if phase == "startup" { 0 } else { 1 };
      assert_eq!(parts[1].parse::<usize>().unwrap(), expected_restarts, "{phase}/{sig_kind} restarts mismatch: {recorded}");
      let expected_phrase = if phase == "startup" { "during startup" } else { "during restart backoff" };
      assert!(parts[2].contains(expected_phrase) && parts[2].contains(sig_kind.as_str()), "unexpected stop_reason for {phase}/{sig_kind}: {}", parts[2]);
    }
  }
}
