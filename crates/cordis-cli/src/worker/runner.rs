use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::stream::StreamExt;
use tokio::net::UnixStream;

use super::errors::{StartupErrorKind, io_err, startup_io_err};
use super::helpers::resolve_base_url;
use super::runtime::{NativeRuntime, effective_env_options};
use super::shortcuts::{
    SHORTCUT_HELP_HINT, ShortcutCommand, clear_terminal, format_shortcut_help,
    spawn_tty_shortcut_listener,
};
use crate::config::{SignalKind, WorkerConfig};
use crate::env_loader::{format_env_parse_warning, load_cli_env_for_config};
use crate::ipc::async_io::{into_message_stream, read_frame, write_frame};
use crate::ipc::{
    DEFAULT_MAX_FRAME_SIZE, ExitPayload, HeartbeatPayload, IpcError, IpcMessage, StartPayload,
};
use crate::runtime::{build_logger, now_epoch_ms};

/// Runs a Cordis application directly in the current process (`cordis run --in-process`),
/// booting the native runtime and waiting until `SIGINT` or `SIGTERM`.
pub async fn run_in_process(config: WorkerConfig) -> Result<i32, IpcError> {
    run_in_process_with_env(config, None).await
}

/// Runs a Cordis application directly in the current process (`cordis run --in-process`)
/// with an explicit resolved environment map (avoiding process-global `std::env` mutation).
pub async fn run_in_process_with_env(
    config: WorkerConfig,
    env_map: Option<&BTreeMap<String, String>>,
) -> Result<i32, IpcError> {
    let logger_service = build_logger(&config, true)?;
    let logger = logger_service.logger("app");
    logger.info(vec![
        format!("starting cordis in-process (path: {})", config.path).into(),
    ]);

    let mut runtime = NativeRuntime::boot_with_options(&config, &logger, env_map, &[]).await?;
    let mut shortcut_rx = if config.watch {
        spawn_tty_shortcut_listener()
    } else {
        None
    };

    logger.info(vec![
        format!(
            "cordis runtime ready (config: {}, watch: {})",
            runtime.include().url(),
            config.watch
        )
        .into(),
    ]);
    if shortcut_rx.is_some() {
        logger.info(vec![SHORTCUT_HELP_HINT.into()]);
    }

    let shutdown_signal = loop {
        tokio::select! {
            sig = wait_for_termination_signal() => {
                logger.info(vec![format!("shutting down cordis in-process ({sig})").into()]);
                break Some(sig);
            }
            () = runtime.next_watch_event(&logger), if config.watch => {}
            maybe_cmd = async {
                match shortcut_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            }, if config.watch => {
                match maybe_cmd {
                    Some(ShortcutCommand::Help) => {
                        logger.info(vec![format_shortcut_help().into()]);
                    }
                    Some(ShortcutCommand::Rebuild) => {
                        runtime.reload_config(&logger).await;
                    }
                    Some(ShortcutCommand::Status) => {
                        logger.info(vec![
                            format!(
                                "cordis runtime status (config: {}, watch: {}, {} wasm plugin(s))",
                                runtime.include().url(),
                                config.watch,
                                runtime.watched_wasm_count()
                            )
                            .into(),
                        ]);
                    }
                    Some(ShortcutCommand::Clear) => {
                        clear_terminal();
                    }
                    Some(ShortcutCommand::Quit) => {
                        logger.info(vec![
                            "shutting down cordis in-process (keyboard shortcut)".into(),
                        ]);
                        break None;
                    }
                    None => {
                        shortcut_rx = None;
                    }
                }
            }
        }
    };

    runtime.shutdown(shutdown_signal).await;
    logger_service.flush();
    Ok(0)
}

/// Runs a supervised Cordis worker connected to the supervisor's Unix domain socket.
///
/// Protocol:
/// 1. Connect to `socket_path` and read `IpcMessage::ConfigBootstrap`.
/// 2. Boot the native runtime (`Context`, `LocalFs`, `WasmPluginLoader`, preloaded `--wasm`
///    plugins, `Include::start_with_wasm_loader` + `Include::settle`), failing fast before
///    emitting `IpcMessage::Start`.
/// 3. Emit `IpcMessage::Start`.
/// 4. Drive optional `--watch` hot reloads and periodic `IpcMessage::Heartbeat` frames.
/// 5. Gracefully dispose `Include` and root `Context` fibers on `IpcMessage::Exit`, parent
///    disconnect (EOF), or OS signal.
pub async fn run_supervised_worker(
    socket_path: &Path,
    max_frame_size: usize,
) -> Result<i32, IpcError> {
    let stream = UnixStream::connect(socket_path).await.map_err(|err| {
        let io_kind = err.kind();
        let detail = format!(
            "failed to connect to supervisor IPC socket {}: {err}",
            socket_path.display()
        );
        startup_io_err(
            io_kind,
            StartupErrorKind::IpcSocket {
                detail: detail.clone(),
            },
            detail,
        )
    })?;
    let (mut reader, mut writer) = stream.into_split();

    let bootstrap = match read_frame(&mut reader, max_frame_size).await? {
        Some(IpcMessage::ConfigBootstrap(bs)) => bs,
        Some(other) => {
            return Err(io_err(
                std::io::ErrorKind::InvalidData,
                format!("expected ConfigBootstrap frame, received {other:?}"),
            ));
        }
        None => {
            return Err(io_err(
                std::io::ErrorKind::UnexpectedEof,
                "supervisor closed IPC channel before sending ConfigBootstrap",
            ));
        }
    };

    let logger_service = build_logger(&bootstrap.config, true)?;
    let logger = logger_service.logger("worker");

    let env_opts = effective_env_options(&bootstrap.config);
    let initial_env_map = if !env_opts.no_env {
        let resolved_config_path = resolve_worker_config_path(&bootstrap.config);
        match load_cli_env_for_config(&resolved_config_path.to_string_lossy(), &env_opts) {
            Ok(env_res) => {
                for diag in &env_res.loaded.diagnostics {
                    logger.warn(vec![format_env_parse_warning(diag).into()]);
                }
                (!env_res.disabled).then(|| env_res.loaded.env.as_map().clone())
            }
            Err(err) => {
                return Err(io_err(
                    std::io::ErrorKind::InvalidInput,
                    format!("failed to load .env files: {err}"),
                ));
            }
        }
    } else {
        None
    };

    let mut runtime =
        NativeRuntime::boot_with_options(&bootstrap.config, &logger, initial_env_map.as_ref(), &[])
            .await?;
    logger.info(vec![
        format!(
            "worker booted (path: {}, watch: {})",
            runtime.include().url(),
            bootstrap.config.watch
        )
        .into(),
    ]);

    // Announce startup completion to the supervisor only after Include::start + settle succeeded.
    if let Err(err) = write_frame(
        &mut writer,
        &IpcMessage::Start(StartPayload {
            daemon: bootstrap.config.daemon.clone(),
        }),
        max_frame_size,
    )
    .await
    {
        runtime.shutdown(None).await;
        return Err(err);
    }

    let heartbeat_interval = bootstrap
        .config
        .daemon
        .heartbeat_interval_ms
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis);
    let mut heartbeat_timer = heartbeat_interval.map(tokio::time::interval);
    let watch_enabled = bootstrap.config.watch;

    let mut ipc_stream = Box::pin(into_message_stream(reader, max_frame_size));

    let shutdown_signal = loop {
        tokio::select! {
            maybe_msg = ipc_stream.next() => {
                match maybe_msg {
                    Some(Ok(IpcMessage::Exit(payload))) => {
                        let sig = payload.signal.unwrap_or(SignalKind::SigTerm);
                        logger.info(vec![format!("terminated by {sig}").into()]);
                        break Some(sig);
                    }
                    Some(Ok(_)) => {}
                    Some(Err(err)) => {
                        logger.warn(vec![format!("worker IPC error: {err}").into()]);
                        break None;
                    }
                    None => {
                        // Parent process disconnected; exit cleanly without requesting reload.
                        logger.info(vec!["parent process disconnected".into()]);
                        break None;
                    }
                }
            }
            _ = async {
                if let Some(interval) = heartbeat_timer.as_mut() {
                    interval.tick().await;
                }
            }, if heartbeat_timer.is_some() => {
                let hb = IpcMessage::Heartbeat(HeartbeatPayload {
                    timestamp_ms: now_epoch_ms(),
                });
                if write_frame(&mut writer, &hb, max_frame_size).await.is_err() {
                    break None;
                }
            }
            () = runtime.next_watch_event(&logger), if watch_enabled => {}
            sig = wait_for_termination_signal() => {
                let _ = write_frame(
                    &mut writer,
                    &IpcMessage::Exit(ExitPayload {
                        signal: Some(sig),
                        reason: Some(format!("worker received {sig}")),
                    }),
                    max_frame_size,
                )
                .await;
                logger.info(vec![format!("terminated by {sig}").into()]);
                break Some(sig);
            }
        }
    };

    runtime.shutdown(shutdown_signal).await;
    logger_service.flush();
    Ok(0)
}

/// Runs a supervised worker with [`DEFAULT_MAX_FRAME_SIZE`].
pub async fn run_supervised_worker_default(socket_path: &Path) -> Result<i32, IpcError> {
    run_supervised_worker(socket_path, DEFAULT_MAX_FRAME_SIZE).await
}

fn resolve_worker_config_path(config: &WorkerConfig) -> PathBuf {
    let path = Path::new(&config.path);
    if path.is_absolute() {
        return path.to_path_buf();
    }
    if let Some(base) = config.base_url.as_deref()
        && let Ok(base_url) = resolve_base_url(Some(base))
        && let Ok(base_dir) = base_url.to_file_path()
    {
        return base_dir.join(path);
    }
    path.to_path_buf()
}

pub(crate) async fn wait_for_termination_signal() -> SignalKind {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind as TokioSignalKind, signal};
        let mut sigint = signal(TokioSignalKind::interrupt()).ok();
        let mut sigterm = signal(TokioSignalKind::terminate()).ok();
        tokio::select! {
            _ = async {
                if let Some(s) = sigint.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => SignalKind::SigInt,
            _ = async {
                if let Some(s) = sigterm.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => SignalKind::SigTerm,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        SignalKind::SigInt
    }
}
