pub(crate) async fn run_rogue_client(socket_path: std::path::PathBuf) -> i32 {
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

pub(crate) async fn run_scripted_worker(socket_path: std::path::PathBuf, scenario: String) -> i32 {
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

fn write_pid_file_from_env() {
    if let Some(pid_path) = std::env::var_os("CORDIS_TEST_PID_FILE") {
        let pid_path = std::path::PathBuf::from(pid_path);
        let tmp_path = pid_path.with_extension("tmp");
        std::fs::write(&tmp_path, std::process::id().to_string())
            .expect("write temporary pid file");
        std::fs::rename(&tmp_path, &pid_path).expect("rename pid file into place");
    }
}

pub(crate) async fn wait_for_pid_file(path: &std::path::Path) -> u32 {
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

pub(crate) async fn is_process_alive(pid: u32) -> bool {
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

pub(crate) async fn wait_for_process_exit(pid: u32, timeout: std::time::Duration) -> bool {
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

pub(crate) fn self_spec(scenario: &str) -> cordis_cli::WorkerLaunchSpec {
    cordis_cli::WorkerLaunchSpec::current_exe()
        .expect("current_exe")
        .with_args([scenario])
}

pub(crate) async fn send_sigint(pid: u32) {
    let _ = tokio::process::Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status()
        .await;
}
