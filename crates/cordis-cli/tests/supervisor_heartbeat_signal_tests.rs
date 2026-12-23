#![cfg(all(unix, feature = "runtime"))]
#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use cordis_cli::config::{DaemonConfig, WorkerConfig};
use cordis_cli::ipc::async_io::{read_frame, write_frame};
use cordis_cli::ipc::{
    DEFAULT_MAX_FRAME_SIZE, ExitPayload, HeartbeatPayload, IpcMessage, StartPayload,
};
use cordis_cli::supervisor::{Supervisor, WorkerLaunchSpec};
use tokio::net::UnixStream;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let mut rnd = [0u8; 8];
        let _ = getrandom::fill(&mut rnd);
        let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!(
            "cordis-sup-hb-{prefix}-{}-{hex}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Build a `WorkerLaunchSpec` that invokes `supervisor_worker_helper` in this test binary
/// via a POSIX wrapper script that translates `--worker-ipc <sock>` into an env var so
/// libtest's CLI parser does not reject `--worker-ipc`.
fn worker_launch_spec(dir: &Path, mode: &str) -> WorkerLaunchSpec {
    let exe = std::env::current_exe().expect("current_exe");
    let wrapper = dir.join(format!("worker-wrapper-{mode}.sh"));
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--worker-ipc\" ]; then\n  export CORDIS_TEST_WORKER_IPC=\"$2\"\nfi\nexec '{}' --exact supervisor_worker_helper --ignored --nocapture\n",
        exe.display()
    );
    std::fs::write(&wrapper, script).expect("write wrapper script");
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755))
        .expect("chmod wrapper script");

    WorkerLaunchSpec {
        program: wrapper,
        pre_args: Vec::new(),
        extra_env: vec![("CORDIS_TEST_WORKER_MODE".into(), mode.into())],
    }
}

#[tokio::test]
#[ignore]
async fn supervisor_worker_helper() {
    let sock_path = match std::env::var("CORDIS_TEST_WORKER_IPC") {
        Ok(p) if !p.is_empty() => PathBuf::from(p),
        _ => return,
    };
    let mode = std::env::var("CORDIS_TEST_WORKER_MODE").unwrap_or_default();

    let mut stream = UnixStream::connect(&sock_path)
        .await
        .expect("connect to supervisor socket");
    let bootstrap = match read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE)
        .await
        .expect("read ConfigBootstrap")
    {
        Some(IpcMessage::ConfigBootstrap(b)) => b,
        other => panic!("expected ConfigBootstrap, got {other:?}"),
    };

    write_frame(
        &mut stream,
        &IpcMessage::Start(StartPayload {
            daemon: bootstrap.config.daemon.clone(),
        }),
        DEFAULT_MAX_FRAME_SIZE,
    )
    .await
    .expect("send Start");

    match mode.as_str() {
        "heartbeat_keepalive" => {
            // Heartbeat timeout is 180ms; send 5 heartbeats 60ms apart (300ms total > 180ms).
            for i in 1..=5u64 {
                tokio::time::sleep(Duration::from_millis(60)).await;
                write_frame(
                    &mut stream,
                    &IpcMessage::Heartbeat(HeartbeatPayload {
                        timestamp_ms: i * 60,
                    }),
                    DEFAULT_MAX_FRAME_SIZE,
                )
                .await
                .expect("send Heartbeat");
            }
            write_frame(
                &mut stream,
                &IpcMessage::Exit(ExitPayload {
                    signal: None,
                    reason: Some("keepalive complete".into()),
                }),
                DEFAULT_MAX_FRAME_SIZE,
            )
            .await
            .expect("send Exit");
        }
        "heartbeat_stall" => {
            // Never send a heartbeat; wait for supervisor to SIGKILL us.
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
        "self_sigterm" => {
            // Give the supervisor a moment to process Start, then send SIGTERM to ourselves.
            tokio::time::sleep(Duration::from_millis(50)).await;
            let pid = std::process::id().to_string();
            let _ = std::process::Command::new("kill")
                .args(["-TERM", &pid])
                .status();
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
        other => panic!("unknown CORDIS_TEST_WORKER_MODE: {other:?}"),
    }
}

#[tokio::test]
async fn supervisor_heartbeat_keepalive_prevents_timeout_and_allows_clean_exit() {
    let dir = TempDir::new("keepalive");
    let config = WorkerConfig {
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: true,
            heartbeat_timeout_ms: Some(180),
            restart_delay_ms: 10,
            max_restarts: 2,
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let outcome = tokio::time::timeout(
        Duration::from_secs(10),
        Supervisor::new(
            config,
            worker_launch_spec(dir.path(), "heartbeat_keepalive"),
        )
        .run(),
    )
    .await
    .expect("supervisor timed out")
    .expect("supervisor run failed");

    assert_eq!(outcome.exit_code, 0, "outcome: {outcome:?}");
    assert_eq!(outcome.restarts, 0, "outcome: {outcome:?}");
    assert!(
        outcome.stop_reason.contains("graceful shutdown")
            || outcome.stop_reason.contains("cleanly"),
        "unexpected stop_reason: {}",
        outcome.stop_reason
    );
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

    let outcome = tokio::time::timeout(
        Duration::from_secs(15),
        Supervisor::new(config, worker_launch_spec(dir.path(), "heartbeat_stall")).run(),
    )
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
    let config = WorkerConfig {
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: false,
            heartbeat_timeout_ms: Some(120),
            max_restarts: 5,
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let outcome = tokio::time::timeout(
        Duration::from_secs(10),
        Supervisor::new(config, worker_launch_spec(dir.path(), "heartbeat_stall")).run(),
    )
    .await
    .expect("supervisor timed out")
    .expect("supervisor run failed");

    assert_eq!(outcome.restarts, 0, "outcome: {outcome:?}");
    assert_eq!(outcome.exit_code, 137, "expected 128+9, got: {outcome:?}");
    assert!(
        outcome.stop_reason.contains("SIGKILL"),
        "expected SIGKILL stop reason, got: {}",
        outcome.stop_reason
    );
}

#[tokio::test]
async fn supervisor_external_sigterm_stops_cleanly_without_restarting() {
    let dir = TempDir::new("sigterm");
    let config = WorkerConfig {
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: true,
            heartbeat_timeout_ms: None,
            max_restarts: 5,
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let outcome = tokio::time::timeout(
        Duration::from_secs(10),
        Supervisor::new(config, worker_launch_spec(dir.path(), "self_sigterm")).run(),
    )
    .await
    .expect("supervisor timed out")
    .expect("supervisor run failed");

    assert_eq!(outcome.restarts, 0, "outcome: {outcome:?}");
    assert_eq!(outcome.exit_code, 143, "expected 128+15, got: {outcome:?}");
    assert!(
        outcome.stop_reason.contains("SIGTERM"),
        "expected SIGTERM stop reason, got: {}",
        outcome.stop_reason
    );
}
