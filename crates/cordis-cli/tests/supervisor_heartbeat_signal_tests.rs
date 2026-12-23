#![cfg(all(unix, feature = "runtime"))]
#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use cordis_cli::config::{DaemonConfig, WorkerConfig};
use cordis_cli::ipc::async_io::{read_frame, write_frame};
use cordis_cli::ipc::{
    ConfigBootstrap, DEFAULT_MAX_FRAME_SIZE, ExitPayload, HeartbeatPayload, IpcMessage,
    SharedState, StartPayload,
};
use cordis_cli::supervisor::{Supervisor, WorkerLaunchSpec, bind_unix_listener};
use cordis_cli::worker::run_supervised_worker;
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
            // Heartbeat timeout is 320ms; pacing delay sends 5 heartbeats 80ms apart (400ms > 320ms).
            for i in 1..=5u64 {
                tokio::time::sleep(Duration::from_millis(80)).await;
                write_frame(
                    &mut stream,
                    &IpcMessage::Heartbeat(HeartbeatPayload {
                        timestamp_ms: i * 80,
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
            // Never send a heartbeat; stall indefinitely until supervisor sends SIGKILL.
            std::future::pending::<()>().await;
        }
        "self_sigterm" => {
            // Unix stream FIFO guarantees Supervisor reads Start before EOF on exit.
            let pid = std::process::id().to_string();
            let _ = std::process::Command::new("kill")
                .args(["-TERM", &pid])
                .status();
            std::future::pending::<()>().await;
        }
        "exit_stall" => {
            write_frame(
                &mut stream,
                &IpcMessage::Exit(ExitPayload {
                    signal: None,
                    reason: Some("stalling during shutdown".into()),
                }),
                DEFAULT_MAX_FRAME_SIZE,
            )
            .await
            .expect("send Exit");
            // Refuse to exit after announcing graceful shutdown until supervisor enforces exit_timeout_ms.
            std::future::pending::<()>().await;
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
            heartbeat_timeout_ms: Some(320),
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

#[tokio::test]
async fn supervisor_exit_timeout_force_kills_unresponsive_worker_without_heartbeat_timeout() {
    let dir = TempDir::new("exit-timeout");
    let config = WorkerConfig {
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: true,
            heartbeat_timeout_ms: None,
            exit_timeout_ms: 150,
            max_restarts: 5,
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let outcome = tokio::time::timeout(
        Duration::from_secs(5),
        Supervisor::new(config, worker_launch_spec(dir.path(), "exit_stall")).run(),
    )
    .await
    .expect("supervisor must force-kill unresponsive child after exit_timeout_ms")
    .expect("supervisor run failed");

    assert_eq!(outcome.restarts, 0, "outcome: {outcome:?}");
    assert_eq!(
        outcome.exit_code, 137,
        "expected SIGKILL (128+9), got: {outcome:?}"
    );
    assert!(
        outcome.stop_reason.contains("graceful shutdown"),
        "unexpected stop_reason: {}",
        outcome.stop_reason
    );
}

#[tokio::test]
async fn supervised_worker_emits_heartbeats_for_explicit_and_derived_intervals_and_none_when_disabled()
 {
    async fn run_case(
        tag: &str,
        heartbeat_interval_ms: Option<u64>,
        heartbeat_timeout_ms: Option<u64>,
        expect_heartbeats: usize,
    ) {
        let dir = TempDir::new(tag);
        std::fs::write(dir.path().join("cordis.yml"), "[]\n").expect("write cordis.yml");
        let sock_path = dir.path().join("worker.sock");
        let listener = bind_unix_listener(&sock_path).expect("bind socket");

        let base_url = dir.path().to_string_lossy().into_owned();
        let config = WorkerConfig {
            base_url: Some(base_url),
            path: "cordis.yml".into(),
            daemon: DaemonConfig {
                enabled: true,
                auto_restart: false,
                heartbeat_interval_ms,
                heartbeat_timeout_ms,
                ..DaemonConfig::default()
            },
            ..WorkerConfig::default()
        };

        let sock_for_worker = sock_path.clone();
        let worker_task =
            tokio::spawn(async move { run_supervised_worker(&sock_for_worker).await });

        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("accept timeout")
            .expect("accept failed");

        write_frame(
            &mut stream,
            &IpcMessage::ConfigBootstrap(ConfigBootstrap {
                config,
                shared: SharedState {
                    start_time_ms: 1,
                    entries: Default::default(),
                },
            }),
            DEFAULT_MAX_FRAME_SIZE,
        )
        .await
        .expect("send bootstrap");

        let start = tokio::time::timeout(
            Duration::from_secs(5),
            read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE),
        )
        .await
        .expect("start timeout")
        .expect("read start");
        assert!(
            matches!(start, Some(IpcMessage::Start(_))),
            "expected Start frame, got: {start:?}"
        );

        if expect_heartbeats > 0 {
            let timeout = Duration::from_millis(heartbeat_timeout_ms.unwrap_or(240));
            let mut seen = 0usize;
            while seen < expect_heartbeats {
                let frame =
                    tokio::time::timeout(timeout, read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE))
                        .await
                        .expect("worker must emit heartbeat before heartbeat_timeout_ms expires")
                        .expect("read heartbeat");
                match frame {
                    Some(IpcMessage::Heartbeat(hb)) => {
                        assert!(hb.timestamp_ms > 0, "heartbeat timestamp must be set");
                        seen += 1;
                    }
                    other => panic!("expected Heartbeat frame, got: {other:?}"),
                }
            }
        } else {
            let maybe = tokio::time::timeout(
                Duration::from_millis(120),
                read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE),
            )
            .await;
            assert!(
                maybe.is_err(),
                "expected no heartbeat frames when interval and timeout are unset/0, got: {maybe:?}"
            );
        }

        write_frame(
            &mut stream,
            &IpcMessage::Exit(ExitPayload {
                signal: None,
                reason: Some("test complete".into()),
            }),
            DEFAULT_MAX_FRAME_SIZE,
        )
        .await
        .expect("send exit");

        let code = tokio::time::timeout(Duration::from_secs(5), worker_task)
            .await
            .expect("worker shutdown timeout")
            .expect("worker join")
            .expect("worker ok");
        assert_eq!(code, 0);
    }

    // 1. Derived interval (timeout / 3) keeps worker alive past heartbeat_timeout_ms (4 ticks > 1 timeout window).
    run_case("worker-hb-derived", None, Some(180), 4).await;
    // 2. Explicit heartbeat_interval_ms emits periodic heartbeats.
    run_case("worker-hb-explicit", Some(40), Some(240), 3).await;
    // 3. Both unset / zero disables the heartbeat timer.
    run_case("worker-hb-disabled", Some(0), Some(0), 0).await;
}
