use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitStatus;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cordis_logger::{ConsoleExporter, ExporterConfig, LoggerLevel, LoggerService};
use futures_util::StreamExt;
use tokio::net::UnixListener;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::time::{Instant, Sleep};

use crate::config::{SignalKind, WorkerConfig};
use crate::ipc::async_io::{into_message_stream, write_frame};
use crate::ipc::{
    ConfigBootstrap, ExitPayload, IpcError, IpcMessage, SharedState, DEFAULT_MAX_FRAME_SIZE,
};
use crate::policy::{ExitDecision, SupervisorPolicy, WorkerExitStatus};

/// Internal CLI flag used by the supervisor to pass the Unix domain socket path to the worker.
/// Using a plain CLI argument avoids any JSON or IPC environment variables.
pub const WORKER_IPC_FLAG: &str = "--worker-ipc";

static SOCKET_SEQ: AtomicU64 = AtomicU64::new(0);

/// Specification for spawning a worker process.
#[derive(Debug, Clone)]
pub struct WorkerLaunchSpec {
    pub program: PathBuf,
    pub extra_args: Vec<String>,
    pub extra_env: Vec<(String, String)>,
}

impl WorkerLaunchSpec {
    /// Default launch spec spawning the current `cordis` executable.
    pub fn current_exe() -> std::io::Result<Self> {
        Ok(Self {
            program: std::env::current_exe()?,
            extra_args: Vec::new(),
            extra_env: Vec::new(),
        })
    }

    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            extra_args: Vec::new(),
            extra_env: Vec::new(),
        }
    }

    pub fn with_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.extra_args = args.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_env.push((key.into(), value.into()));
        self
    }
}

/// Summary returned when [`Supervisor::run`] completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisorOutcome {
    pub exit_code: i32,
    pub spawns: usize,
    pub restarts: usize,
    pub heartbeat_timeouts: usize,
    pub backoff_delays_ms: Vec<u64>,
    pub shared: SharedState,
    pub stop_reason: String,
}

/// RAII guard that removes the temporary Unix domain socket file on drop.
struct SocketGuard(PathBuf);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn next_socket_path() -> PathBuf {
    let pid = std::process::id();
    let seq = SOCKET_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("cordis-ipc-{pid}-{seq}.sock"))
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn extract_signal(status: &ExitStatus) -> Option<SignalKind> {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status.signal().map(|sig| match sig {
            1 => SignalKind::SigHup,
            2 => SignalKind::SigInt,
            9 => SignalKind::SigKill,
            15 => SignalKind::SigTerm,
            _ => SignalKind::SigTerm,
        })
    }
    #[cfg(not(unix))]
    {
        let _ = status;
        None
    }
}

fn build_logger(level: Option<u8>) -> LoggerService {
    let service = LoggerService::new();
    if let Some(console_id) = service.console_exporter_id() {
        service.remove_exporter(console_id);
    }
    let cfg = ExporterConfig::new().with_default_level(level.unwrap_or(LoggerLevel::Info.as_u8()));
    service.register_exporter(Arc::new(ConsoleExporter::with_config(cfg)));
    service
}

/// Async daemon process supervisor communicating with workers via length-prefixed `postcard`
/// frames over a per-worker Unix domain socket.
pub struct Supervisor {
    config: WorkerConfig,
    launch_spec: WorkerLaunchSpec,
    max_frame_size: usize,
    initial_shared: Option<SharedState>,
    external_signals: Option<mpsc::UnboundedReceiver<SignalKind>>,
}

impl Supervisor {
    pub fn new(config: WorkerConfig, launch_spec: WorkerLaunchSpec) -> Self {
        Self {
            config,
            launch_spec,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            initial_shared: None,
            external_signals: None,
        }
    }

    pub fn with_max_frame_size(mut self, max_frame_size: usize) -> Self {
        self.max_frame_size = max_frame_size;
        self
    }

    pub fn with_shared_state(mut self, shared: SharedState) -> Self {
        self.initial_shared = Some(shared);
        self
    }

    /// Injects a custom signal channel (primarily for deterministic integration tests).
    pub fn with_signal_receiver(mut self, rx: mpsc::UnboundedReceiver<SignalKind>) -> Self {
        self.external_signals = Some(rx);
        self
    }

    /// Runs the supervisor loop until the worker stops cleanly, hits exit code `52`,
    /// exceeds `max_restarts`, or is terminated by `SIGINT`/`SIGTERM`.
    pub async fn run(mut self) -> Result<SupervisorOutcome, IpcError> {
        self.config.validate_plugins().map_err(|err| {
            IpcError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, err))
        })?;

        let logger_service = build_logger(self.config.log_level);
        let logger = logger_service.logger("daemon");

        let mut policy = SupervisorPolicy::new(self.config.daemon.clone());
        let mut shared = self.initial_shared.take().unwrap_or_else(|| SharedState {
            start_time_ms: now_epoch_ms(),
            entries: Default::default(),
        });

        let mut signal_rx = match self.external_signals.take() {
            Some(rx) => rx,
            None => spawn_os_signal_forwarder(),
        };

        let mut spawns = 0usize;
        let mut restarts = 0usize;
        let mut heartbeat_timeouts = 0usize;
        let mut backoff_delays_ms = Vec::new();

        loop {
            spawns += 1;
            let run_result = self
                .spawn_and_monitor(&mut shared, &mut signal_rx, &logger)
                .await?;

            if run_result.heartbeat_timed_out {
                heartbeat_timeouts += 1;
            }

            let decision = policy.evaluate_exit(run_result, now_epoch_ms());
            match decision {
                ExitDecision::Stop { exit_code, reason } => {
                    if exit_code != 0 && reason.contains("stopping supervisor") {
                        logger.error(vec![reason.clone().into()]);
                    }
                    return Ok(SupervisorOutcome {
                        exit_code,
                        spawns,
                        restarts,
                        heartbeat_timeouts,
                        backoff_delays_ms,
                        shared,
                        stop_reason: reason,
                    });
                }
                ExitDecision::RestartImmediate => {
                    restarts += 1;
                }
                ExitDecision::RestartAfter { delay_ms } => {
                    backoff_delays_ms.push(delay_ms);
                    let sleep = tokio::time::sleep(Duration::from_millis(delay_ms));
                    tokio::pin!(sleep);
                    tokio::select! {
                        () = &mut sleep => {
                            restarts += 1;
                        }
                        maybe_sig = signal_rx.recv() => {
                            let sig = maybe_sig.unwrap_or(SignalKind::SigTerm);
                            return Ok(SupervisorOutcome {
                                exit_code: sig.exit_code(),
                                spawns,
                                restarts,
                                heartbeat_timeouts,
                                backoff_delays_ms,
                                shared,
                                stop_reason: format!("cancelled pending restart on {sig}"),
                            });
                        }
                    }
                }
            }
        }
    }

    async fn spawn_and_monitor(
        &self,
        shared: &mut SharedState,
        signal_rx: &mut mpsc::UnboundedReceiver<SignalKind>,
        logger: &cordis_logger::Logger,
    ) -> Result<WorkerExitStatus, IpcError> {
        let socket_path = next_socket_path();
        let _guard = SocketGuard(socket_path.clone());
        let listener = bind_unix_listener(&socket_path)?;

        let mut cmd = Command::new(&self.launch_spec.program);
        cmd.arg(WORKER_IPC_FLAG).arg(&socket_path);
        for arg in &self.launch_spec.extra_args {
            cmd.arg(arg);
        }
        // Explicitly remove any legacy Node JSON env vars so workers never see them.
        cmd.env_remove("CORDIS_LOADER_OPTIONS");
        cmd.env_remove("CORDIS_SHARED");
        for (k, v) in &self.launch_spec.extra_env {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn()?;

        // Wait for the worker to connect to the Unix domain socket OR exit early.
        let stream = tokio::select! {
            accept_res = listener.accept() => {
                let (stream, _) = accept_res?;
                Some(stream)
            }
            status_res = child.wait() => {
                let status = status_res?;
                return Ok(WorkerExitStatus {
                    code: status.code(),
                    signal: extract_signal(&status),
                    started: false,
                    uptime_ms: None,
                    exiting: false,
                    heartbeat_timed_out: false,
                });
            }
            maybe_sig = signal_rx.recv() => {
                let _ = child.start_kill();
                let status = child.wait().await?;
                return Ok(WorkerExitStatus {
                    code: status.code(),
                    signal: extract_signal(&status).or(maybe_sig),
                    started: false,
                    uptime_ms: None,
                    exiting: true,
                    heartbeat_timed_out: false,
                });
            }
        };

        let stream = stream.expect("stream accepted");
        let (reader, mut writer) = stream.into_split();

        // Send ConfigBootstrap frame immediately over the binary postcard channel.
        let bootstrap = IpcMessage::ConfigBootstrap(ConfigBootstrap {
            config: self.config.clone(),
            shared: shared.clone(),
        });
        let _ = write_frame(&mut writer, &bootstrap, self.max_frame_size).await;

        let mut ipc_stream = Box::pin(into_message_stream(reader, self.max_frame_size));
        let mut ipc_open = true;
        let mut started = false;
        let mut started_at: Option<Instant> = None;
        let mut exiting = false;
        let mut heartbeat_timed_out = false;
        let mut active_heartbeat_timeout_ms: Option<u64> = None;
        let mut heartbeat_sleep: Option<Pin<Box<Sleep>>> = None;

        let exit_status = loop {
            tokio::select! {
                status_res = child.wait() => {
                    break status_res?;
                }
                maybe_msg = ipc_stream.next(), if ipc_open => {
                    match maybe_msg {
                        Some(Ok(IpcMessage::Start(start_payload))) => {
                            started = true;
                            started_at.get_or_insert_with(Instant::now);
                            let timeout_ms = self
                                .config
                                .daemon
                                .heartbeat_timeout_ms
                                .or(start_payload.daemon.heartbeat_timeout_ms)
                                .filter(|&ms| ms > 0);
                            if self.config.daemon.enabled {
                                active_heartbeat_timeout_ms = timeout_ms;
                                heartbeat_sleep = timeout_ms.map(|ms| {
                                    Box::pin(tokio::time::sleep(Duration::from_millis(ms)))
                                });
                            }
                        }
                        Some(Ok(IpcMessage::Shared(next_shared))) => {
                            *shared = next_shared;
                        }
                        Some(Ok(IpcMessage::Heartbeat(_))) => {
                            if let (Some(ms), Some(sleep)) =
                                (active_heartbeat_timeout_ms, heartbeat_sleep.as_mut())
                            {
                                sleep.as_mut().reset(Instant::now() + Duration::from_millis(ms));
                            }
                        }
                        Some(Ok(IpcMessage::Exit(_))) => {
                            exiting = true;
                            heartbeat_sleep = None;
                        }
                        Some(Ok(IpcMessage::ConfigBootstrap(_))) => {
                            // Unexpected from worker; ignore safely.
                        }
                        Some(Err(err)) => {
                            logger.warn(vec![format!("daemon: IPC error: {err}").into()]);
                            ipc_open = false;
                        }
                        None => {
                            ipc_open = false;
                        }
                    }
                }
                () = async {
                    if let Some(sleep) = heartbeat_sleep.as_mut() {
                        sleep.as_mut().await;
                    }
                }, if heartbeat_sleep.is_some() => {
                    heartbeat_timed_out = true;
                    heartbeat_sleep = None;
                    logger.error(vec!["daemon: heartbeat timeout".into()]);
                    let _ = child.start_kill();
                }
                maybe_sig = signal_rx.recv() => {
                    let Some(sig) = maybe_sig else {
                        continue;
                    };
                    let already_exiting = exiting;
                    exiting = true;
                    heartbeat_sleep = None;
                    if !already_exiting && started && ipc_open {
                        let exit_msg = IpcMessage::Exit(ExitPayload {
                            signal: Some(sig),
                            reason: Some(format!("forwarded {sig} from supervisor")),
                        });
                        if write_frame(&mut writer, &exit_msg, self.max_frame_size)
                            .await
                            .is_err()
                        {
                            let _ = child.start_kill();
                        }
                    } else {
                        let _ = child.start_kill();
                    }
                }
            }
        };

        let uptime_ms = started_at.map(|t| t.elapsed().as_millis() as u64);
        Ok(WorkerExitStatus {
            code: exit_status.code(),
            signal: extract_signal(&exit_status),
            started,
            uptime_ms,
            exiting,
            heartbeat_timed_out,
        })
    }
}

fn bind_unix_listener(path: &Path) -> std::io::Result<UnixListener> {
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    UnixListener::bind(path)
}

fn spawn_os_signal_forwarder() -> mpsc::UnboundedReceiver<SignalKind> {
    let (tx, rx) = mpsc::unbounded_channel();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind as TokioSignalKind};
        let tx_int = tx.clone();
        if let Ok(mut sigint) = signal(TokioSignalKind::interrupt()) {
            tokio::spawn(async move {
                while sigint.recv().await.is_some() {
                    if tx_int.send(SignalKind::SigInt).is_err() {
                        break;
                    }
                }
            });
        }
        if let Ok(mut sigterm) = signal(TokioSignalKind::terminate()) {
            tokio::spawn(async move {
                while sigterm.recv().await.is_some() {
                    if tx.send(SignalKind::SigTerm).is_err() {
                        break;
                    }
                }
            });
        }
    }
    #[cfg(not(unix))]
    {
        tokio::spawn(async move {
            while tokio::signal::ctrl_c().await.is_ok() {
                if tx.send(SignalKind::SigInt).is_err() {
                    break;
                }
            }
        });
    }
    rx
}
