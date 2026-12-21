#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use super::kill::has_process_group;
use super::stream::{Utf8StreamDecoder, push_tail};
use super::*;

#[test]
fn sanitizes_npm_and_berry_environment_variables() {
    let mut base = Env::new();
    base.insert("npm_package_name".into(), "demo".into());
    base.insert("npm_lifecycle_event".into(), "test".into());
    base.insert("npm_config_user_agent".into(), "yarn/4".into());
    base.insert("npm_execpath".into(), "/usr/bin/yarn".into());
    base.insert("npm_node_execpath".into(), "/usr/bin/node".into());
    base.insert("npm_command".into(), "run".into());
    base.insert("npm_config_registry".into(), "https://example.com".into());
    base.insert("NPM_CONFIG_CACHE".into(), "/tmp/npm-cache".into());
    base.insert("CUSTOM_ENV".into(), "keep-me".into());
    base.insert("PROJECT_CWD".into(), "/proj".into());
    base.insert("INIT_CWD".into(), "/proj".into());
    base.insert("BERRY_BIN_FOLDER".into(), "/tmp/xfs-deadbeef".into());
    base.insert("PATH".into(), "/tmp/xfs-deadbeef:/usr/bin".into());

    let env = create_env(Some(&base));
    assert!(!env.contains_key("npm_package_name"));
    assert!(!env.contains_key("npm_lifecycle_event"));
    assert!(!env.contains_key("npm_config_user_agent"));
    assert!(!env.contains_key("npm_execpath"));
    assert!(!env.contains_key("npm_node_execpath"));
    assert!(!env.contains_key("npm_command"));
    assert!(!env.contains_key("npm_config_registry"));
    assert!(!env.contains_key("NPM_CONFIG_CACHE"));
    assert_eq!(env.get("CUSTOM_ENV").map(String::as_str), Some("keep-me"));
    assert!(!env.contains_key("PROJECT_CWD"));
    assert!(!env.contains_key("INIT_CWD"));
    assert!(!env.contains_key("BERRY_BIN_FOLDER"));
    assert_eq!(env.get("PATH").map(String::as_str), Some("/usr/bin"));
    assert_eq!(
        env.get("COREPACK_ENABLE_DOWNLOAD_PROMPT")
            .map(String::as_str),
        Some("0")
    );
}

#[test]
fn push_tail_bounds_utf8_safely() {
    let mut buf = String::new();
    push_tail(&mut buf, "hello 🌍 world", 8);
    assert!(buf.len() <= 8);
    assert!(buf.ends_with("world"));
}

#[cfg(unix)]
#[tokio::test]
async fn enforces_inactivity_timeout_and_kills_process_group() {
    let env = create_env(None);
    let mut opts = RunOptions::new(std::env::temp_dir(), env);
    opts.timeout = Some(Duration::from_millis(200));
    let err = run(Path::new("/bin/sh"), &["-c", "sleep 30"], &opts)
        .await
        .unwrap_err();
    assert!(err.timed_out);
    assert!(
        err.message
            .contains("/bin/sh -c sleep 30 produced no output for 200ms"),
        "unexpected timeout message: {}",
        err.message
    );
}

#[cfg(unix)]
#[tokio::test]
async fn formats_timeout_message_without_trailing_space_when_args_empty() {
    use std::os::unix::fs::PermissionsExt;

    let dir =
        std::env::temp_dir().join(format!("cordis-pm-no-args-timeout-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("sleep-forever");
    std::fs::write(&script, "#!/bin/sh\nexec sleep 30\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let env = create_env(None);
    let mut opts = RunOptions::new(&dir, env);
    opts.timeout = Some(Duration::from_millis(150));
    let err = run(&script, &[] as &[&str], &opts).await.unwrap_err();
    assert!(err.timed_out);
    assert_eq!(
        err.message,
        format!("{} produced no output for 150ms", script.display())
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn supports_cancellation_during_execution() {
    let env = create_env(None);
    let token = CancellationToken::new();
    let token_clone = token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        token_clone.cancel("aborted by user");
    });

    let mut opts = RunOptions::new(std::env::temp_dir(), env);
    opts.cancel = Some(token);
    let err = run(Path::new("/bin/sh"), &["-c", "sleep 30"], &opts)
        .await
        .unwrap_err();
    assert!(err.cancelled);
    assert_eq!(err.message, "aborted by user");
}

#[cfg(unix)]
#[tokio::test]
async fn bounds_captured_output_tail() {
    let env = create_env(None);
    let mut opts = RunOptions::new(std::env::temp_dir(), env);
    opts.limit = 16;
    let res = run(
        Path::new("/bin/sh"),
        &["-c", "printf '0123456789abcdefghijklmnopqrstuvwxyz'"],
        &opts,
    )
    .await
    .unwrap();
    assert_eq!(res.stdout, "klmnopqrstuvwxyz");
    assert_eq!(res.output, "klmnopqrstuvwxyz");
}

#[test]
fn utf8_stream_decoder_handles_split_multibyte_invalid_bytes_and_eof_flush() {
    // Feed one byte at a time across 2-, 3-, and 4-byte UTF-8 sequences.
    let sample = "café € 🌍 日本語";
    let mut dec = Utf8StreamDecoder::default();
    let mut out = String::new();
    for b in sample.as_bytes() {
        dec.decode(&[*b], &mut out);
    }
    dec.finish(&mut out);
    assert_eq!(out, sample);

    // Invalid byte following an incomplete carried prefix, plus trailing incomplete bytes at EOF.
    let mut dec2 = Utf8StreamDecoder::default();
    let mut out2 = String::new();
    dec2.decode(&[0xE2, 0x82], &mut out2);
    assert!(out2.is_empty());
    dec2.decode(b"x", &mut out2);
    assert_eq!(out2, "\u{FFFD}x");
    dec2.decode(&[0xF0, 0x9F], &mut out2);
    assert_eq!(out2, "\u{FFFD}x");
    dec2.finish(&mut out2);
    assert_eq!(out2, "\u{FFFD}x\u{FFFD}");
}

#[cfg(unix)]
#[tokio::test]
async fn timeout_fires_after_child_closes_stdout_and_stderr_early() {
    let env = create_env(None);
    let mut opts = RunOptions::new(std::env::temp_dir(), env);
    opts.timeout = Some(Duration::from_millis(200));

    let start = Instant::now();
    let err = run(
        Path::new("/bin/sh"),
        &["-c", "exec 1>&- 2>&-; sleep 30"],
        &opts,
    )
    .await
    .unwrap_err();
    let elapsed = start.elapsed();

    assert!(err.timed_out);
    assert!(
        elapsed < Duration::from_secs(2),
        "expected prompt timeout after pipe EOF, took {elapsed:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn cancellation_returns_promptly_without_zombie_stall_and_clears_pgid() {
    let env = create_env(None);
    let token = CancellationToken::new();
    let (pid_tx, mut pid_rx) = tokio::sync::mpsc::unbounded_channel::<i32>();

    let mut opts = RunOptions::new(std::env::temp_dir(), env);
    opts.cancel = Some(token.clone());
    opts.on_output = Some(Arc::new(move |chunk: &str| {
        if let Ok(pid) = chunk.trim().parse::<i32>() {
            let _ = pid_tx.send(pid);
        }
    }));

    let cancel_handle = tokio::spawn(async move {
        let pid = pid_rx.recv().await.expect("child should report pid");
        tokio::time::sleep(Duration::from_millis(50)).await;
        token.cancel("cancelled promptly");
        pid
    });

    let start = Instant::now();
    let err = run(
        Path::new("/bin/sh"),
        &["-c", "echo $$; exec sleep 30"],
        &opts,
    )
    .await
    .unwrap_err();
    let elapsed = start.elapsed();
    let pgid = cancel_handle.await.unwrap();

    assert!(err.cancelled);
    assert_eq!(err.message, "cancelled promptly");
    assert!(
        elapsed < Duration::from_secs(2),
        "expected cancel to return in < 2s, took {elapsed:?}"
    );
    assert!(
        !has_process_group(pgid),
        "process group -{pgid} still alive after cancellation"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn dropping_run_future_terminates_child_and_descendants() {
    let env = create_env(None);
    let (pids_tx, mut pids_rx) = tokio::sync::mpsc::unbounded_channel::<(i32, i32)>();

    let collected = Arc::new(Mutex::new(String::new()));
    let collected_cb = Arc::clone(&collected);
    let mut opts = RunOptions::new(std::env::temp_dir(), env);
    opts.on_output = Some(Arc::new(move |chunk: &str| {
        let mut buf = collected_cb.lock().unwrap();
        buf.push_str(chunk);
        if let Some(line) = buf.lines().next() {
            let mut parts = line.split_whitespace();
            if let (Some(a), Some(b)) = (parts.next(), parts.next())
                && let (Ok(pgid), Ok(desc)) = (a.parse::<i32>(), b.parse::<i32>())
            {
                let _ = pids_tx.send((pgid, desc));
            }
        }
    }));

    let mut run_fut = Box::pin(run(
        Path::new("/bin/sh"),
        &["-c", "sleep 30 & echo $$ $!; wait"],
        &opts,
    ));

    let (pgid, descendant_pid) = tokio::select! {
        res = &mut run_fut => panic!("run unexpectedly completed before drop: {res:?}"),
        pids = pids_rx.recv() => pids.expect("should receive child and descendant pids"),
    };

    // Drop the in-flight future; ProcessGroupGuard should SIGKILL -pgid immediately.
    drop(run_fut);

    let deadline = Instant::now() + Duration::from_secs(2);
    while has_process_group(pgid) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        !has_process_group(pgid),
        "process group -{pgid} (descendant {descendant_pid}) still alive after future drop"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn decodes_multibyte_utf8_split_across_4096_byte_boundary_on_stdout_and_stderr() {
    let env = create_env(None);
    let captured = Arc::new(Mutex::new(String::new()));
    let captured_cb = Arc::clone(&captured);

    let mut opts = RunOptions::new(std::env::temp_dir(), env);
    opts.limit = 32_768;
    opts.on_output = Some(Arc::new(move |chunk: &str| {
        captured_cb.lock().unwrap().push_str(chunk);
    }));

    // 4095 ASCII bytes + 4-byte emoji 🌍 splits across the 4096-byte read buffer boundary
    // (1 byte at the end of chunk 1, 3 bytes at the start of chunk 2).
    // Repeat for stderr with a 3-byte € character split across byte 4096 (2 + 1 bytes).
    let stdout_expected = format!("{}🌍end-out", "a".repeat(4095));
    let stderr_expected = format!("{}€end-err", "b".repeat(4094));

    let dir = std::env::temp_dir().join(format!("cordis-pm-utf8-split-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out_file = dir.join("out.bin");
    let err_file = dir.join("err.bin");
    std::fs::write(&out_file, stdout_expected.as_bytes()).unwrap();
    std::fs::write(&err_file, stderr_expected.as_bytes()).unwrap();

    let script = format!(
        "cat '{}' && cat '{}' >&2",
        out_file.display(),
        err_file.display()
    );
    let res = run(Path::new("/bin/sh"), &["-c", &script], &opts)
        .await
        .unwrap();

    let _ = std::fs::remove_dir_all(&dir);

    assert!(!res.stdout.contains('\u{FFFD}'));
    assert!(!res.output.contains('\u{FFFD}'));
    assert_eq!(res.stdout, stdout_expected);
    assert!(res.output.contains(&stdout_expected));
    assert!(res.output.contains(&stderr_expected));

    let streamed = captured.lock().unwrap().clone();
    assert!(!streamed.contains('\u{FFFD}'));
    assert!(streamed.contains(&stdout_expected));
    assert!(streamed.contains(&stderr_expected));
}

#[cfg(unix)]
#[tokio::test]
async fn run_with_status_captures_stdout_stderr_separately_and_preserves_exit_code() {
    let env = create_env(None);
    let mut opts = RunOptions::new(std::env::temp_dir(), env);
    opts.limit = 64;

    let out = run_with_status(
        Path::new("/bin/sh"),
        &[
            "-c",
            "printf '{\"a\":1}' && printf 'warning on stderr' >&2 && exit 1",
        ],
        &opts,
    )
    .await
    .unwrap();

    assert_eq!(out.code, Some(1));
    assert_eq!(out.stdout, "{\"a\":1}");
    assert_eq!(out.stderr, "warning on stderr");
    assert!(out.output.contains("{\"a\":1}"));
    assert!(out.output.contains("warning on stderr"));
}
