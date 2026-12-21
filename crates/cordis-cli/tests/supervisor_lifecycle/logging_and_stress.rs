use crate::harness::{self_spec, send_sigint};

pub(crate) async fn test_fast_reload_exit_51_preserves_started_and_shared_under_stress() {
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

pub(crate) async fn test_in_process_log_format_json_and_postcard_file_and_env_fallback() {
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

        use sonic_rs::JsonValueTrait;
        let parsed: sonic_rs::Value = sonic_rs::from_str(&first_line)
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

        let parsed: sonic_rs::Value = sonic_rs::from_str(&first_line).unwrap_or_else(|err| {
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

pub(crate) async fn test_supervised_worker_ipc_log_propagation_without_rotation_conflicts() {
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
        let parsed: sonic_rs::Value = sonic_rs::from_str(line)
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
