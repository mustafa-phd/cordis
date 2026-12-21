#![forbid(unsafe_code)]

#[cfg(target_arch = "wasm32")]
fn main() {}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime should initialize");

    // Rogue client helper spawned with a distinct PID to verify peer_cred() rejection.
    if args.len() == 2 && args[0] == "--rogue-client" {
        let socket_path = std::path::PathBuf::from(&args[1]);
        let exit_code = rt.block_on(run_rogue_client(socket_path));
        std::process::exit(exit_code);
    }

    // When spawned by `Supervisor`, the first two arguments are `--worker-ipc <socket_path>`
    // followed by the test scenario name.
    if args.len() >= 3 && args[0] == cordis_cli::WORKER_IPC_FLAG {
        let socket_path = std::path::PathBuf::from(&args[1]);
        let scenario = args[2].clone();
        let exit_code = rt.block_on(run_scripted_worker(socket_path, scenario));
        std::process::exit(exit_code);
    }

    rt.block_on(run_all_integration_tests());
}

#[cfg(not(target_arch = "wasm32"))]
async fn run_rogue_client(socket_path: std::path::PathBuf) -> i32 {
    use tokio::io::AsyncReadExt;
    use tokio::net::UnixStream;

    let mut stream = match UnixStream::connect(&socket_path).await {
        Ok(stream) => stream,
        Err(_) => return 10,
    };

    let mut buf = [0u8; 64];
    match stream.read(&mut buf).await {
        // Supervisor closed the connection immediately without sending ConfigBootstrap.
        Ok(0) => 0,
        // Connection reset by peer before any payload is also a clean rejection.
        Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset => 0,
        Ok(n) => {
            eprintln!("rogue client unexpectedly received {n} bytes from supervisor");
            11
        }
        Err(err) => {
            eprintln!("rogue client unexpected read error: {err}");
            12
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn run_scripted_worker(socket_path: std::path::PathBuf, scenario: String) -> i32 {
    use std::time::Duration;

    use cordis_cli::ipc::async_io::{read_frame, write_frame};
    use cordis_cli::{
        DEFAULT_MAX_FRAME_SIZE, EXIT_CODE_FATAL, EXIT_CODE_RELOAD, ExitPayload, HeartbeatPayload,
        IpcMessage, StartPayload,
    };
    use tokio::net::UnixStream;

    // Guardrail check: supervisor must never pass legacy JSON env vars.
    assert!(
        std::env::var_os("CORDIS_LOADER_OPTIONS").is_none(),
        "CORDIS_LOADER_OPTIONS must not be set"
    );
    assert!(
        std::env::var_os("CORDIS_SHARED").is_none(),
        "CORDIS_SHARED must not be set"
    );

    if scenario == "verify_socket_isolation_and_peer_cred" {
        assert!(
            socket_path.to_string_lossy().len() < 104,
            "socket path must fit within SUN_LEN (< 104 bytes)"
        );
        assert_eq!(
            socket_path.file_name().and_then(|n| n.to_str()),
            Some("ipc.sock"),
            "socket filename should be ipc.sock inside private dir"
        );
        let socket_dir = socket_path
            .parent()
            .expect("socket path should have a private parent directory");
        assert_ne!(
            socket_dir,
            std::env::temp_dir().as_path(),
            "socket must be isolated in a per-run subdirectory, not directly in temp_dir"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(socket_dir)
                .expect("socket dir metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "private socket dir must have mode 0o700");

            let sock_mode = std::fs::metadata(&socket_path)
                .expect("socket file metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(sock_mode, 0o600, "IPC socket file must have mode 0o600");
        }

        // Spawn a separate process (different PID) to attempt to hijack ConfigBootstrap
        // before the real worker connects.
        let rogue_status =
            tokio::process::Command::new(std::env::current_exe().expect("current_exe"))
                .arg("--rogue-client")
                .arg(&socket_path)
                .status()
                .await
                .expect("spawn rogue client");
        assert!(
            rogue_status.success(),
            "rogue client must be rejected without receiving ConfigBootstrap (status: {rogue_status:?})"
        );
    }

    if scenario == "oversized_bootstrap" {
        write_pid_file_from_env();
        let stream = UnixStream::connect(&socket_path)
            .await
            .expect("worker should connect to Unix socket");
        let (mut reader, _writer) = stream.into_split();
        // Block awaiting ConfigBootstrap (mirrors run_supervised_worker).
        let _ = read_frame(&mut reader, DEFAULT_MAX_FRAME_SIZE).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
        return 0;
    }

    let stream = UnixStream::connect(&socket_path)
        .await
        .expect("worker should connect to Unix socket");
    let (mut reader, mut writer) = stream.into_split();

    let bootstrap = match read_frame(&mut reader, DEFAULT_MAX_FRAME_SIZE)
        .await
        .expect("worker should read ConfigBootstrap")
    {
        Some(IpcMessage::ConfigBootstrap(bs)) => bs,
        other => panic!("expected ConfigBootstrap, got {other:?}"),
    };

    write_frame(
        &mut writer,
        &IpcMessage::Start(StartPayload {
            daemon: bootstrap.config.daemon.clone(),
        }),
        DEFAULT_MAX_FRAME_SIZE,
    )
    .await
    .expect("worker should send Start");

    match scenario.as_str() {
        "reload_51_then_clean" => {
            let mut shared = bootstrap.shared.clone();
            let count = shared
                .entries
                .get("reload_count")
                .and_then(|b| b.first().copied())
                .unwrap_or(0);
            if count == 0 {
                shared.entries.insert("reload_count".to_string(), vec![1]);
                write_frame(
                    &mut writer,
                    &IpcMessage::Shared(shared),
                    DEFAULT_MAX_FRAME_SIZE,
                )
                .await
                .unwrap();
                EXIT_CODE_RELOAD
            } else {
                shared
                    .entries
                    .insert("reload_count".to_string(), vec![count + 1]);
                write_frame(
                    &mut writer,
                    &IpcMessage::Shared(shared),
                    DEFAULT_MAX_FRAME_SIZE,
                )
                .await
                .unwrap();
                0
            }
        }
        "fatal_52" => EXIT_CODE_FATAL,
        "heartbeat_timeout" => {
            // Send one heartbeat, then hang silently so supervisor kills us with SIGKILL.
            write_frame(
                &mut writer,
                &IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: 1 }),
                DEFAULT_MAX_FRAME_SIZE,
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
            0
        }
        "crash_always" => 1,
        "stability_then_crash" => {
            let mut shared = bootstrap.shared.clone();
            let runs = shared
                .entries
                .get("runs")
                .and_then(|b| b.first().copied())
                .unwrap_or(0);
            shared.entries.insert("runs".to_string(), vec![runs + 1]);
            write_frame(
                &mut writer,
                &IpcMessage::Shared(shared),
                DEFAULT_MAX_FRAME_SIZE,
            )
            .await
            .unwrap();
            if runs < 3 {
                // Stay alive past stability_threshold_ms (120ms) before crashing.
                tokio::time::sleep(Duration::from_millis(160)).await;
                1
            } else {
                0
            }
        }
        "wait_for_exit_signal" => match read_frame(&mut reader, DEFAULT_MAX_FRAME_SIZE).await {
            Ok(Some(IpcMessage::Exit(payload))) => {
                let mut shared = bootstrap.shared.clone();
                let sig_name = payload
                    .signal
                    .map(|s| s.as_str().to_string())
                    .unwrap_or_default();
                shared
                    .entries
                    .insert("received_signal".to_string(), sig_name.into_bytes());
                let _ = write_frame(
                    &mut writer,
                    &IpcMessage::Shared(shared),
                    DEFAULT_MAX_FRAME_SIZE,
                )
                .await;
                0
            }
            _ => 2,
        },
        "verify_socket_isolation_and_peer_cred" => {
            let mut shared = bootstrap.shared.clone();
            shared
                .entries
                .insert("verified_isolation".to_string(), vec![1]);
            if let Some(dir) = socket_path.parent() {
                shared.entries.insert(
                    "socket_dir".to_string(),
                    dir.to_string_lossy().as_bytes().to_vec(),
                );
            }
            write_frame(
                &mut writer,
                &IpcMessage::Shared(shared),
                DEFAULT_MAX_FRAME_SIZE,
            )
            .await
            .unwrap();
            0
        }
        "stall_on_exit" => {
            // Receive IpcMessage::Exit and intentionally stall so supervisor enforces exit_timeout_ms.
            let _ = read_frame(&mut reader, DEFAULT_MAX_FRAME_SIZE).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
            0
        }
        "worker_exit_then_stall" => {
            write_frame(
                &mut writer,
                &IpcMessage::Exit(ExitPayload {
                    signal: None,
                    reason: Some("worker initiated shutdown then stalled".to_string()),
                }),
                DEFAULT_MAX_FRAME_SIZE,
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
            0
        }
        "hold_for_drop" => {
            write_pid_file_from_env();
            tokio::time::sleep(Duration::from_secs(30)).await;
            0
        }
        other => panic!("unknown test scenario: {other}"),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn write_pid_file_from_env() {
    if let Some(pid_path) = std::env::var_os("CORDIS_TEST_PID_FILE") {
        let pid_path = std::path::PathBuf::from(pid_path);
        let tmp_path = pid_path.with_extension("tmp");
        std::fs::write(&tmp_path, std::process::id().to_string())
            .expect("write temporary pid file");
        std::fs::rename(&tmp_path, &pid_path).expect("rename pid file into place");
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn wait_for_pid_file(path: &std::path::Path) -> u32 {
    for _ in 0..200 {
        if let Ok(contents) = std::fs::read_to_string(path)
            && let Ok(pid) = contents.trim().parse::<u32>()
        {
            return pid;
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    panic!("timed out waiting for worker pid file: {}", path.display());
}

#[cfg(not(target_arch = "wasm32"))]
async fn is_process_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        tokio::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await
            .map(|status| status.success())
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn wait_for_process_exit(pid: u32, timeout: std::time::Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if !is_process_alive(pid).await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn run_all_integration_tests() {
    test_exit_51_immediate_reload_and_shared_state().await;
    test_exit_52_fatal_stop_no_restart().await;
    test_heartbeat_timeout_sigkill().await;
    test_exponential_crash_backoff_up_to_max_restarts().await;
    test_stability_threshold_resets_crash_window().await;
    test_signal_forwarding_sends_exit_ipc_frame().await;
    test_socket_isolation_and_rogue_peer_rejection().await;
    test_cordis_binary_version_and_supervised_worker().await;
    test_shutdown_timeout_force_kills_stalled_worker().await;
    test_worker_initiated_exit_timeout_force_kills_stalled_worker().await;
    test_oversized_bootstrap_fails_fast_without_orphan().await;
    test_dropping_supervisor_future_kills_worker().await;
    test_fast_reload_exit_51_preserves_started_and_shared_under_stress().await;
    test_in_process_log_format_json_and_postcard_file_and_env_fallback().await;
    test_supervised_worker_ipc_log_propagation_without_rotation_conflicts().await;
    println!("all 15 supervisor_lifecycle integration tests passed");
}

#[cfg(not(target_arch = "wasm32"))]
fn self_spec(scenario: &str) -> cordis_cli::WorkerLaunchSpec {
    cordis_cli::WorkerLaunchSpec::current_exe()
        .expect("current_exe")
        .with_args([scenario])
}

#[cfg(not(target_arch = "wasm32"))]
async fn test_exit_51_immediate_reload_and_shared_state() {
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

#[cfg(not(target_arch = "wasm32"))]
async fn test_exit_52_fatal_stop_no_restart() {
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

#[cfg(not(target_arch = "wasm32"))]
async fn test_heartbeat_timeout_sigkill() {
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

#[cfg(not(target_arch = "wasm32"))]
async fn test_exponential_crash_backoff_up_to_max_restarts() {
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

#[cfg(not(target_arch = "wasm32"))]
async fn test_stability_threshold_resets_crash_window() {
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

#[cfg(not(target_arch = "wasm32"))]
async fn test_signal_forwarding_sends_exit_ipc_frame() {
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

#[cfg(not(target_arch = "wasm32"))]
async fn test_socket_isolation_and_rogue_peer_rejection() {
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

#[cfg(not(target_arch = "wasm32"))]
async fn test_cordis_binary_version_and_supervised_worker() {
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

#[cfg(not(target_arch = "wasm32"))]
async fn test_shutdown_timeout_force_kills_stalled_worker() {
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

#[cfg(not(target_arch = "wasm32"))]
async fn test_worker_initiated_exit_timeout_force_kills_stalled_worker() {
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

#[cfg(not(target_arch = "wasm32"))]
async fn test_oversized_bootstrap_fails_fast_without_orphan() {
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

#[cfg(not(target_arch = "wasm32"))]
async fn test_dropping_supervisor_future_kills_worker() {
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

#[cfg(not(target_arch = "wasm32"))]
async fn test_fast_reload_exit_51_preserves_started_and_shared_under_stress() {
    use cordis_cli::{DaemonConfig, Supervisor, WorkerConfig};

    const BATCHES: usize = 5;
    const CONCURRENCY: usize = 4;

    for batch in 0..BATCHES {
        let mut handles = Vec::with_capacity(CONCURRENCY);
        for slot in 0..CONCURRENCY {
            let config = WorkerConfig {
                daemon: DaemonConfig {
                    enabled: true,
                    auto_restart: true,
                    restart_delay_ms: 5_000,
                    ..DaemonConfig::default()
                },
                ..WorkerConfig::default()
            };
            handles.push(tokio::spawn(async move {
                let outcome = Supervisor::new(config, self_spec("reload_51_then_clean"))
                    .run()
                    .await
                    .expect("supervisor run");
                (batch * CONCURRENCY + slot, outcome)
            }));
        }

        for handle in handles {
            let (iteration, outcome) = handle.await.expect("stress task should not panic");
            assert_eq!(
                outcome.exit_code, 0,
                "iteration {iteration}: expected clean exit after reload, got {outcome:?}"
            );
            assert_eq!(
                outcome.spawns, 2,
                "iteration {iteration}: expected 2 spawns (initial + reload)"
            );
            assert_eq!(
                outcome.restarts, 1,
                "iteration {iteration}: expected 1 immediate reload restart"
            );
            assert!(
                outcome.backoff_delays_ms.is_empty(),
                "iteration {iteration}: exit code 51 must skip backoff"
            );
            assert_eq!(
                outcome.shared.entries.get("reload_count"),
                Some(&vec![2u8]),
                "iteration {iteration}: shared state must survive fast reload exit"
            );
            assert_eq!(
                outcome.stop_reason, "worker exited cleanly (0)",
                "iteration {iteration}: final worker exit must preserve started == true"
            );
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn send_sigint(pid: u32) {
    let _ = tokio::process::Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status()
        .await;
}

#[cfg(not(target_arch = "wasm32"))]
async fn test_in_process_log_format_json_and_postcard_file_and_env_fallback() {
    use std::process::Stdio;
    use std::time::Duration;

    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::process::Command;

    let bin = env!("CARGO_BIN_EXE_cordis");
    let temp_dir =
        std::env::temp_dir().join(format!("cordis-cli-log-format-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("create temp dir");
    let config_path = temp_dir.join("cordis.yml");
    std::fs::write(&config_path, "[]\n").expect("write temp cordis.yml");

    // 1. `--in-process --log-format json` emits valid single-line NDJSON to stdout.
    {
        let mut child = Command::new(bin)
            .args([
                "run",
                "--in-process",
                "--log-format",
                "json",
                config_path.to_str().unwrap(),
            ])
            .env_remove("CORDIS_LOG_FORMAT")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn cordis --in-process --log-format json");

        let pid = child.id().expect("child pid");
        let stdout = child.stdout.take().expect("piped stdout");
        let mut lines = BufReader::new(stdout).lines();

        let first_line = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
            .await
            .expect("timed out waiting for NDJSON line")
            .expect("read stdout line")
            .expect("expected non-empty NDJSON stdout");

        let parsed: serde_json::Value = serde_json::from_str(&first_line)
            .unwrap_or_else(|err| panic!("expected valid NDJSON, got {first_line:?}: {err}"));
        assert_eq!(parsed["type"], "info");
        assert_eq!(parsed["name"], "app");
        assert!(parsed["msg"].as_str().unwrap().contains("cordis"));

        send_sigint(pid).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    }

    // 2. `CORDIS_LOG_FORMAT=json` applies when `--log-format` is omitted.
    {
        let mut child = Command::new(bin)
            .args(["run", "--in-process", config_path.to_str().unwrap()])
            .env("CORDIS_LOG_FORMAT", "json")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn cordis with CORDIS_LOG_FORMAT=json");

        let pid = child.id().expect("child pid");
        let stdout = child.stdout.take().expect("piped stdout");
        let mut lines = BufReader::new(stdout).lines();

        let first_line = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
            .await
            .expect("timed out waiting for env NDJSON line")
            .expect("read stdout line")
            .expect("expected non-empty NDJSON stdout");

        let parsed: serde_json::Value = serde_json::from_str(&first_line).unwrap_or_else(|err| {
            panic!("expected valid NDJSON from env, got {first_line:?}: {err}")
        });
        assert_eq!(parsed["name"], "app");

        send_sigint(pid).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    }

    // 3. `--log-format pretty` overrides `CORDIS_LOG_FORMAT=json`.
    {
        let mut child = Command::new(bin)
            .args([
                "run",
                "--in-process",
                "--log-format",
                "pretty",
                config_path.to_str().unwrap(),
            ])
            .env("CORDIS_LOG_FORMAT", "json")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn cordis with --log-format pretty overriding env");

        let pid = child.id().expect("child pid");
        let stdout = child.stdout.take().expect("piped stdout");
        let mut lines = BufReader::new(stdout).lines();

        let first_line = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
            .await
            .expect("timed out waiting for pretty line")
            .expect("read stdout line")
            .expect("expected non-empty pretty stdout");

        assert!(
            first_line.contains("[I] app"),
            "expected pretty format overriding CORDIS_LOG_FORMAT=json, got: {first_line:?}"
        );

        send_sigint(pid).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    }

    // 4. `--in-process --log-format postcard --log-file <path>` writes decodable length-prefixed postcard frames.
    {
        let postcard_path = temp_dir.join("app.postcard");
        let mut child = Command::new(bin)
            .args([
                "run",
                "--in-process",
                "--log-format",
                "postcard",
                "--log-file",
                postcard_path.to_str().unwrap(),
                config_path.to_str().unwrap(),
            ])
            .env_remove("CORDIS_LOG_FORMAT")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn cordis --log-format postcard --log-file");

        let pid = child.id().expect("child pid");
        // Wait briefly for runtime startup log frames to be written, then send SIGINT for graceful flush.
        tokio::time::sleep(Duration::from_millis(250)).await;
        send_sigint(pid).await;
        let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("timed out waiting for postcard process exit")
            .expect("wait child");
        assert!(status.success(), "expected clean exit, got {status:?}");

        let raw = std::fs::read(&postcard_path).expect("postcard log file should exist");
        assert!(!raw.is_empty(), "postcard log file must be non-empty");
        let mut offset = 0usize;
        let mut decoded = Vec::new();
        while offset < raw.len() {
            assert!(offset + 4 <= raw.len(), "truncated postcard frame header");
            let len = u32::from_be_bytes(raw[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4;
            assert!(offset + len <= raw.len(), "truncated postcard frame body");
            let msg = cordis_logger::Message::from_postcard(&raw[offset..offset + len])
                .expect("postcard frame should decode");
            decoded.push(msg);
            offset += len;
        }
        assert!(
            decoded.iter().any(|m| m.name.as_ref() == "app"),
            "expected decoded app log message in postcard frames, got {decoded:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[cfg(not(target_arch = "wasm32"))]
async fn test_supervised_worker_ipc_log_propagation_without_rotation_conflicts() {
    use std::time::Duration;

    use cordis_cli::{DaemonConfig, SignalKind, Supervisor, WorkerConfig, WorkerLaunchSpec};
    use cordis_logger::OutputFormat;
    use tokio::sync::mpsc;

    let bin = env!("CARGO_BIN_EXE_cordis");
    let temp_dir =
        std::env::temp_dir().join(format!("cordis-supervisor-log-ipc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("create temp dir");
    let config_path = temp_dir.join("cordis.yml");
    std::fs::write(&config_path, "[]\n").expect("write temp cordis.yml");
    let log_path = temp_dir.join("supervised.ndjson");

    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let _ = tx.send(SignalKind::SigInt);
    });

    let config = WorkerConfig {
        base_url: Some(temp_dir.to_string_lossy().into_owned()),
        path: config_path.to_string_lossy().into_owned(),
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: false,
            heartbeat_interval_ms: Some(50),
            heartbeat_timeout_ms: Some(500),
            ..DaemonConfig::default()
        },
        log_format: Some(OutputFormat::Json),
        log_file: Some(log_path.to_string_lossy().into_owned()),
        log_rotate: Some("size:1mb".to_string()),
        log_max_files: Some(3),
        ..WorkerConfig::default()
    };

    let outcome = Supervisor::new(config, WorkerLaunchSpec::new(bin))
        .with_signal_receiver(rx)
        .run()
        .await
        .expect("supervised worker run with log_file");
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(outcome.spawns, 1);

    let contents = std::fs::read_to_string(&log_path).expect("worker log file should exist");
    let mut saw_worker_record = false;
    for line in contents.lines() {
        let parsed: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|err| panic!("expected valid NDJSON line, got {line:?}: {err}"));
        assert_ne!(
            parsed["name"], "daemon",
            "supervisor must not write directly to worker-owned log file"
        );
        if parsed["name"] == "worker" {
            saw_worker_record = true;
        }
    }
    assert!(
        saw_worker_record,
        "expected worker NDJSON log records in {log_path:?}, got: {contents:?}"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}
