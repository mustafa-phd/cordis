use crate::harness::{self_spec, wait_for_pid_file, wait_for_process_exit};

pub(crate) async fn test_exit_51_immediate_reload_and_shared_state() {
    use cordis_cli::{DaemonConfig, Supervisor, WorkerConfig};

    let config = WorkerConfig {
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: true,
            restart_delay_ms: 5_000, // Large backoff proves 51 skips backoff!
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let outcome = Supervisor::new(config, self_spec("reload_51_then_clean"))
        .run()
        .await
        .expect("supervisor run");
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(outcome.spawns, 2);
    assert_eq!(outcome.restarts, 1);
    assert!(outcome.backoff_delays_ms.is_empty());
    assert_eq!(outcome.shared.entries.get("reload_count"), Some(&vec![2u8]));
}

pub(crate) async fn test_exit_52_fatal_stop_no_restart() {
    use cordis_cli::{DaemonConfig, EXIT_CODE_FATAL, Supervisor, WorkerConfig};

    let config = WorkerConfig {
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: true,
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let outcome = Supervisor::new(config, self_spec("fatal_52"))
        .run()
        .await
        .expect("supervisor run");
    assert_eq!(outcome.exit_code, EXIT_CODE_FATAL);
    assert_eq!(outcome.spawns, 1);
    assert_eq!(outcome.restarts, 0);
}

pub(crate) async fn test_heartbeat_timeout_sigkill() {
    use cordis_cli::{DaemonConfig, Supervisor, WorkerConfig};

    let config = WorkerConfig {
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: false,
            heartbeat_timeout_ms: Some(150),
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let outcome = Supervisor::new(config, self_spec("heartbeat_timeout"))
        .run()
        .await
        .expect("supervisor run");
    assert_eq!(outcome.heartbeat_timeouts, 1);
    assert_eq!(outcome.spawns, 1);
    assert_eq!(outcome.exit_code, 137); // 128 + SIGKILL(9)
}

pub(crate) async fn test_exponential_crash_backoff_up_to_max_restarts() {
    use cordis_cli::{DaemonConfig, Supervisor, WorkerConfig};

    let config = WorkerConfig {
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: true,
            restart_delay_ms: 20,
            max_restart_delay_ms: 70,
            backoff_multiplier: 2.0,
            max_restarts: 3,
            crash_window_ms: 10_000,
            stability_threshold_ms: 30_000,
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let outcome = Supervisor::new(config, self_spec("crash_always"))
        .run()
        .await
        .expect("supervisor run");
    assert_eq!(outcome.exit_code, 1);
    assert_eq!(outcome.spawns, 4); // initial + 3 restarts
    assert_eq!(outcome.restarts, 3);
    assert_eq!(outcome.backoff_delays_ms, vec![20, 40, 70]);
}

pub(crate) async fn test_stability_threshold_resets_crash_window() {
    use cordis_cli::{DaemonConfig, Supervisor, WorkerConfig};

    // max_restarts is only 1, yet worker crashes 3 times after staying up past stability_threshold_ms (120ms)
    // before exiting cleanly on the 4th run.
    let config = WorkerConfig {
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: true,
            restart_delay_ms: 10,
            max_restart_delay_ms: 50,
            backoff_multiplier: 2.0,
            max_restarts: 1,
            crash_window_ms: 10_000,
            stability_threshold_ms: 120,
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let outcome = Supervisor::new(config, self_spec("stability_then_crash"))
        .run()
        .await
        .expect("supervisor run");
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(outcome.spawns, 4);
    assert_eq!(outcome.restarts, 3);
    assert_eq!(outcome.backoff_delays_ms, vec![10, 10, 10]);
}

pub(crate) async fn test_signal_forwarding_sends_exit_ipc_frame() {
    use std::time::Duration;

    use cordis_cli::{DaemonConfig, SignalKind, Supervisor, WorkerConfig};
    use tokio::sync::mpsc;

    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = tx.send(SignalKind::SigTerm);
    });

    let config = WorkerConfig {
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: true,
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let outcome = Supervisor::new(config, self_spec("wait_for_exit_signal"))
        .with_signal_receiver(rx)
        .run()
        .await
        .expect("supervisor run");
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(outcome.spawns, 1);
    assert_eq!(outcome.restarts, 0);
    assert_eq!(
        outcome.shared.entries.get("received_signal"),
        Some(&b"SIGTERM".to_vec())
    );
}

pub(crate) async fn test_socket_isolation_and_rogue_peer_rejection() {
    use std::path::PathBuf;

    use cordis_cli::{DaemonConfig, Supervisor, WorkerConfig};

    let config = WorkerConfig {
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: false,
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let outcome = Supervisor::new(config, self_spec("verify_socket_isolation_and_peer_cred"))
        .run()
        .await
        .expect("supervisor run");
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(outcome.spawns, 1);
    assert_eq!(
        outcome.shared.entries.get("verified_isolation"),
        Some(&vec![1u8])
    );

    let socket_dir = String::from_utf8(
        outcome
            .shared
            .entries
            .get("socket_dir")
            .expect("worker should report socket_dir")
            .clone(),
    )
    .expect("valid utf-8 socket_dir");
    assert!(
        !PathBuf::from(&socket_dir).exists(),
        "private socket directory should be cleaned up on SocketGuard drop: {socket_dir}"
    );
}

pub(crate) async fn test_cordis_binary_version_and_supervised_worker() {
    use std::time::Duration;

    use cordis_cli::{
        CORDIS_VERSION, DaemonConfig, SignalKind, Supervisor, WorkerConfig, WorkerLaunchSpec,
    };
    use tokio::process::Command;
    use tokio::sync::mpsc;

    let bin = env!("CARGO_BIN_EXE_cordis");
    let output = Command::new(bin)
        .arg("--version")
        .output()
        .await
        .expect("cordis --version should run");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(stdout.trim(), format!("cordis {CORDIS_VERSION}"));

    // Boot the real `cordis` worker via Supervisor with heartbeats enabled, then forward SIGINT.
    let temp_dir = std::env::temp_dir().join(format!(
        "cordis-supervisor-real-worker-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("create temp config dir");
    let config_path = temp_dir.join("cordis.yml");
    std::fs::write(&config_path, "[]\n").expect("write temp cordis.yml");

    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let _ = tx.send(SignalKind::SigInt);
    });

    let config = WorkerConfig {
        base_url: Some(temp_dir.to_string_lossy().into_owned()),
        path: config_path.to_string_lossy().into_owned(),
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: true,
            heartbeat_interval_ms: Some(40),
            heartbeat_timeout_ms: Some(200),
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let outcome = Supervisor::new(config, WorkerLaunchSpec::new(bin))
        .with_signal_receiver(rx)
        .run()
        .await
        .expect("real cordis worker supervision");
    let _ = std::fs::remove_dir_all(&temp_dir);
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(outcome.spawns, 1);
    assert_eq!(outcome.heartbeat_timeouts, 0);
}

pub(crate) async fn test_shutdown_timeout_force_kills_stalled_worker() {
    use std::time::Duration;

    use cordis_cli::{DaemonConfig, SignalKind, Supervisor, WorkerConfig};
    use tokio::sync::mpsc;

    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = tx.send(SignalKind::SigTerm);
    });

    let config = WorkerConfig {
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: true,
            exit_timeout_ms: 150,
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let outcome = tokio::time::timeout(
        Duration::from_secs(5),
        Supervisor::new(config, self_spec("stall_on_exit"))
            .with_signal_receiver(rx)
            .run(),
    )
    .await
    .expect("supervisor should force-kill stalled worker instead of hanging")
    .expect("supervisor run");
    assert_eq!(outcome.spawns, 1);
    assert_eq!(outcome.restarts, 0);
    assert_eq!(outcome.heartbeat_timeouts, 0);
    assert_eq!(outcome.exit_code, 137); // 128 + SIGKILL(9)
    assert_eq!(
        outcome.stop_reason,
        "worker exited during graceful shutdown"
    );
}

pub(crate) async fn test_worker_initiated_exit_timeout_force_kills_stalled_worker() {
    use std::time::Duration;

    use cordis_cli::{DaemonConfig, Supervisor, WorkerConfig};

    let config = WorkerConfig {
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: true,
            exit_timeout_ms: 100,
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let outcome = tokio::time::timeout(
        Duration::from_secs(5),
        Supervisor::new(config, self_spec("worker_exit_then_stall")).run(),
    )
    .await
    .expect("supervisor should force-kill worker stalling after emitting Exit")
    .expect("supervisor run");
    assert_eq!(outcome.spawns, 1);
    assert_eq!(outcome.restarts, 0);
    assert_eq!(outcome.heartbeat_timeouts, 0);
    assert_eq!(outcome.exit_code, 137); // 128 + SIGKILL(9)
    assert_eq!(
        outcome.stop_reason,
        "worker exited during graceful shutdown"
    );
}

pub(crate) async fn test_oversized_bootstrap_fails_fast_without_orphan() {
    use std::time::Duration;

    use cordis_cli::{DaemonConfig, IpcError, Supervisor, WorkerConfig};

    let pid_file = std::env::temp_dir().join(format!(
        "cordis-test-oversized-bootstrap-{}.pid",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&pid_file);

    let config = WorkerConfig {
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: true,
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let spec = self_spec("oversized_bootstrap")
        .with_env("CORDIS_TEST_PID_FILE", pid_file.to_string_lossy().as_ref());

    let result = tokio::time::timeout(
        Duration::from_secs(5),
        Supervisor::new(config, spec).with_max_frame_size(32).run(),
    )
    .await
    .expect("supervisor should fail fast on oversized ConfigBootstrap");

    match result {
        Err(IpcError::FrameTooLarge { len, max }) => {
            assert_eq!(max, 32);
            assert!(len > max);
        }
        other => panic!("expected Err(IpcError::FrameTooLarge), got {other:?}"),
    }

    let worker_pid = wait_for_pid_file(&pid_file).await;
    let _ = std::fs::remove_file(&pid_file);
    assert!(
        wait_for_process_exit(worker_pid, Duration::from_secs(2)).await,
        "worker process {worker_pid} should be terminated after bootstrap failure"
    );
}

pub(crate) async fn test_dropping_supervisor_future_kills_worker() {
    use std::time::Duration;

    use cordis_cli::{DaemonConfig, Supervisor, WorkerConfig};

    let pid_file = std::env::temp_dir().join(format!(
        "cordis-test-kill-on-drop-{}.pid",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&pid_file);

    let config = WorkerConfig {
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: true,
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let spec = self_spec("hold_for_drop")
        .with_env("CORDIS_TEST_PID_FILE", pid_file.to_string_lossy().as_ref());

    let worker_pid = {
        let sup_fut = Supervisor::new(config, spec).run();
        tokio::pin!(sup_fut);
        tokio::select! {
            res = &mut sup_fut => panic!("supervisor unexpectedly completed before drop: {res:?}"),
            pid = wait_for_pid_file(&pid_file) => pid,
        }
    };

    let _ = std::fs::remove_file(&pid_file);
    assert!(
        wait_for_process_exit(worker_pid, Duration::from_secs(2)).await,
        "worker process {worker_pid} should be killed when supervisor future is dropped"
    );
}
