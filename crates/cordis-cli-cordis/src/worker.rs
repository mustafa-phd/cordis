use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cordis_logger::{ConsoleExporter, ExporterConfig, LoggerLevel, LoggerService};
use futures_util::StreamExt;
use tokio::net::UnixStream;

use crate::config::{SignalKind, WorkerConfig};
use crate::ipc::async_io::{into_message_stream, read_frame, write_frame};
use crate::ipc::{
    ExitPayload, HeartbeatPayload, IpcError, IpcMessage, StartPayload, DEFAULT_MAX_FRAME_SIZE,
};

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn configure_worker_logger(level: Option<u8>) -> LoggerService {
    let service = LoggerService::new();
    if let Some(console_id) = service.console_exporter_id() {
        service.remove_exporter(console_id);
    }
    let cfg = ExporterConfig::new().with_default_level(level.unwrap_or(LoggerLevel::Info.as_u8()));
    service.register_exporter(Arc::new(ConsoleExporter::with_config(cfg)));
    service
}

/// Runs a Cordis application directly in the current process (`cordis run --in-process`),
/// waiting until `SIGINT` or `SIGTERM`.
pub async fn run_in_process(config: WorkerConfig) -> Result<i32, IpcError> {
    config
        .validate_plugins()
        .map_err(|err| IpcError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, err)))?;

    let logger_service = configure_worker_logger(config.log_level);
    let logger = logger_service.logger("app");
    logger.info(vec![format!(
        "starting cordis in-process (path: {})",
        config.path
    )
    .into()]);

    wait_for_termination_signal().await;
    logger.info(vec!["shutting down cordis in-process".into()]);
    Ok(0)
}

/// Runs a supervised Cordis worker connected to the supervisor's Unix domain socket.
///
/// Protocol:
/// 1. Connect to `socket_path` and read `IpcMessage::ConfigBootstrap`.
/// 2. Validate WASM-only plugin policy and configure `ConsoleExporter`.
/// 3. Emit `IpcMessage::Start`.
/// 4. Send periodic `IpcMessage::Heartbeat` frames if `heartbeat_interval_ms` is configured.
/// 5. Gracefully shut down on `IpcMessage::Exit`, parent disconnect (EOF), or OS signal.
pub async fn run_supervised_worker(
    socket_path: &Path,
    max_frame_size: usize,
) -> Result<i32, IpcError> {
    let stream = UnixStream::connect(socket_path).await?;
    let (mut reader, mut writer) = stream.into_split();

    let bootstrap = match read_frame(&mut reader, max_frame_size).await? {
        Some(IpcMessage::ConfigBootstrap(bs)) => bs,
        Some(other) => {
            return Err(IpcError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("expected ConfigBootstrap frame, received {other:?}"),
            )));
        }
        None => {
            return Err(IpcError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "supervisor closed IPC channel before sending ConfigBootstrap",
            )));
        }
    };

    bootstrap
        .config
        .validate_plugins()
        .map_err(|err| IpcError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, err)))?;

    let logger_service = configure_worker_logger(bootstrap.config.log_level);
    let logger = logger_service.logger("worker");
    logger.info(vec![format!(
        "worker booted (path: {})",
        bootstrap.config.path
    )
    .into()]);

    // Announce startup completion to the supervisor.
    write_frame(
        &mut writer,
        &IpcMessage::Start(StartPayload {
            daemon: bootstrap.config.daemon.clone(),
        }),
        max_frame_size,
    )
    .await?;

    let heartbeat_interval = bootstrap
        .config
        .daemon
        .heartbeat_interval_ms
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis);
    let mut heartbeat_timer = heartbeat_interval.map(tokio::time::interval);

    let mut ipc_stream = Box::pin(into_message_stream(reader, max_frame_size));

    loop {
        tokio::select! {
            maybe_msg = ipc_stream.next() => {
                match maybe_msg {
                    Some(Ok(IpcMessage::Exit(payload))) => {
                        let sig = payload.signal.unwrap_or(SignalKind::SigTerm);
                        logger.info(vec![format!("terminated by {sig}").into()]);
                        return Ok(0);
                    }
                    Some(Ok(_)) => {}
                    Some(Err(err)) => {
                        logger.warn(vec![format!("worker IPC error: {err}").into()]);
                        return Ok(0);
                    }
                    None => {
                        // Parent process disconnected; exit cleanly without requesting reload.
                        logger.info(vec!["parent process disconnected".into()]);
                        return Ok(0);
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
                    return Ok(0);
                }
            }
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
                return Ok(0);
            }
        }
    }
}

/// Runs a supervised worker with [`DEFAULT_MAX_FRAME_SIZE`].
pub async fn run_supervised_worker_default(socket_path: &Path) -> Result<i32, IpcError> {
    run_supervised_worker(socket_path, DEFAULT_MAX_FRAME_SIZE).await
}

async fn wait_for_termination_signal() -> SignalKind {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind as TokioSignalKind};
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
