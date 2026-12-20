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

    // When spawned by `Supervisor`, the first two arguments are `--worker-ipc <socket_path>`
    // followed by the test scenario name.
    if args.len() >= 3 && args[0] == cordis_cli_cordis::WORKER_IPC_FLAG {
        let socket_path = std::path::PathBuf::from(&args[1]);
        let scenario = args[2].clone();
        let exit_code = rt.block_on(run_scripted_worker(socket_path, scenario));
        std::process::exit(exit_code);
    }

    rt.block_on(run_all_integration_tests());
}

#[cfg(not(target_arch = "wasm32"))]
async fn run_scripted_worker(socket_path: std::path::PathBuf, scenario: String) -> i32 {
    use std::time::Duration;

    use cordis_cli_cordis::ipc::async_io::{read_frame, write_frame};
    use cordis_cli_cordis::{
        HeartbeatPayload, IpcMessage, StartPayload, DEFAULT_MAX_FRAME_SIZE, EXIT_CODE_FATAL,
        EXIT_CODE_RELOAD,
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
        other => panic!("unknown test scenario: {other}"),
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
    test_cordis_binary_version_and_supervised_worker().await;
    println!("all 7 supervisor_lifecycle integration tests passed");
}

#[cfg(not(target_arch = "wasm32"))]
fn self_spec(scenario: &str) -> cordis_cli_cordis::WorkerLaunchSpec {
    cordis_cli_cordis::WorkerLaunchSpec::current_exe()
        .expect("current_exe")
        .with_args([scenario])
}

#[cfg(not(target_arch = "wasm32"))]
async fn test_exit_51_immediate_reload_and_shared_state() {
    use cordis_cli_cordis::{DaemonConfig, Supervisor, WorkerConfig};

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
    use cordis_cli_cordis::{DaemonConfig, Supervisor, WorkerConfig, EXIT_CODE_FATAL};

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
    use cordis_cli_cordis::{DaemonConfig, Supervisor, WorkerConfig};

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
    use cordis_cli_cordis::{DaemonConfig, Supervisor, WorkerConfig};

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
    use cordis_cli_cordis::{DaemonConfig, Supervisor, WorkerConfig};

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

    use cordis_cli_cordis::{DaemonConfig, SignalKind, Supervisor, WorkerConfig};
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
async fn test_cordis_binary_version_and_supervised_worker() {
    use std::time::Duration;

    use cordis_cli_cordis::{
        DaemonConfig, SignalKind, Supervisor, WorkerConfig, WorkerLaunchSpec, CORDIS_VERSION,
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
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let _ = tx.send(SignalKind::SigInt);
    });

    let config = WorkerConfig {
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
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(outcome.spawns, 1);
    assert_eq!(outcome.heartbeat_timeouts, 0);
}
