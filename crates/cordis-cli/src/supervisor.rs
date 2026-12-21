use std::collections::hash_map::RandomState;
use std::fs::DirBuilder;
use std::hash::{BuildHasher, Hash, Hasher};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitStatus;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use tokio::time::{Instant, Sleep};

use crate::config::{DaemonConfig, SignalKind, WorkerConfig};
use crate::ipc::async_io::{into_message_stream, write_frame};
use crate::ipc::{
    ConfigBootstrap, ExitPayload, IpcError, IpcMessage, SharedState, DEFAULT_MAX_FRAME_SIZE,
};
use crate::policy::{ExitDecision, SupervisorPolicy, WorkerExitStatus};
use crate::runtime::{build_logger, now_epoch_ms};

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

const SOCKET_FILENAME: &str = "ipc.sock";
const MAX_SOCKET_DIR_ATTEMPTS: usize = 32;
const POST_EXIT_IPC_DRAIN_TIMEOUT: Duration = Duration::from_millis(50);

struct MonitorIpcState {
    ipc_open: bool,
    started: bool,
    started_at: Option<Instant>,
    exiting: bool,
    active_heartbeat_timeout_ms: Option<u64>,
    heartbeat_sleep: Option<Pin<Box<Sleep>>>,
    shutdown_sleep: Option<Pin<Box<Sleep>>>,
}

impl MonitorIpcState {
    fn new() -> Self {
        Self {
            ipc_open: true,
            started: false,
            started_at: None,
            exiting: false,
            active_heartbeat_timeout_ms: None,
            heartbeat_sleep: None,
            shutdown_sleep: None,
        }
    }

    fn handle_message(
        &mut self,
        maybe_msg: Option<Result<IpcMessage, IpcError>>,
        daemon: &DaemonConfig,
        shared: &mut SharedState,
        mut child: Option<&mut Child>,
        logger: &cordis_logger::Logger,
    ) {
        match maybe_msg {
            Some(Ok(IpcMessage::Start(start_payload))) => {
                self.started = true;
                self.started_at.get_or_insert_with(Instant::now);
                if child.is_some() && daemon.enabled {
                    let timeout_ms = daemon
                        .heartbeat_timeout_ms
                        .or(start_payload.daemon.heartbeat_timeout_ms)
                        .filter(|&ms| ms > 0);
                    self.active_heartbeat_timeout_ms = timeout_ms;
                    self.heartbeat_sleep = timeout_ms
                        .map(|ms| Box::pin(tokio::time::sleep(Duration::from_millis(ms))));
                }
            }
            Some(Ok(IpcMessage::Shared(next_shared))) => {
                *shared = next_shared;
            }
            Some(Ok(IpcMessage::Heartbeat(_))) => {
                if child.is_some() {
                    if let (Some(ms), Some(sleep)) = (
                        self.active_heartbeat_timeout_ms,
                        self.heartbeat_sleep.as_mut(),
                    ) {
                        sleep
                            .as_mut()
                            .reset(Instant::now() + Duration::from_millis(ms));
                    }
                }
            }
            Some(Ok(IpcMessage::Exit(_))) => {
                let already_exiting = self.exiting;
                self.exiting = true;
                self.heartbeat_sleep = None;
                if !already_exiting {
                    if let Some(child) = child.as_mut() {
                        if daemon.exit_timeout_ms == 0 {
                            let _ = child.start_kill();
                        } else {
                            self.shutdown_sleep = Some(Box::pin(tokio::time::sleep(
                                Duration::from_millis(daemon.exit_timeout_ms),
                            )));
                        }
                    }
                }
            }
            Some(Ok(IpcMessage::ConfigBootstrap(_))) => {
                // Unexpected from worker; ignore safely.
            }
            Some(Err(err)) => {
                logger.warn(vec![format!("daemon: IPC error: {err}").into()]);
                self.ipc_open = false;
            }
            None => {
                self.ipc_open = false;
            }
        }
    }
}

/// RAII guard that removes the temporary Unix domain socket file and its private directory on drop.
struct SocketGuard {
    dir: PathBuf,
    socket_path: PathBuf,
}

impl SocketGuard {
    fn dir(&self) -> &Path {
        &self.dir
    }

    fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket_path);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

fn random_dir_suffix() -> u64 {
    let mut bytes = [0u8; 8];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .is_ok()
    {
        return u64::from_ne_bytes(bytes);
    }

    let mut hasher = RandomState::new().build_hasher();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    nanos.hash(&mut hasher);
    std::process::id().hash(&mut hasher);
    SOCKET_SEQ.fetch_add(1, Ordering::Relaxed).hash(&mut hasher);
    hasher.finish()
}

fn create_private_socket_dir() -> std::io::Result<SocketGuard> {
    let base = std::env::temp_dir();
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }

    for _ in 0..MAX_SOCKET_DIR_ATTEMPTS {
        let dir = base.join(format!("cordis-{:016x}", random_dir_suffix()));
        match builder.create(&dir) {
            Ok(()) => {
                let socket_path = dir.join(SOCKET_FILENAME);
                return Ok(SocketGuard { dir, socket_path });
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "failed to create unique private IPC socket directory",
    ))
}

fn current_effective_uid(owned_dir: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(owned_dir).ok().map(|meta| meta.uid())
    }
    #[cfg(not(unix))]
    {
        let _ = owned_dir;
        None
    }
}

fn verify_peer_cred(
    stream: &UnixStream,
    expected_pid: u32,
    expected_uid: Option<u32>,
) -> Result<(), String> {
    let cred = stream
        .peer_cred()
        .map_err(|err| format!("failed to read peer credentials: {err}"))?;
    if let Some(uid) = expected_uid {
        if cred.uid() != uid {
            return Err(format!(
                "peer UID {} does not match expected UID {uid}",
                cred.uid()
            ));
        }
    }
    match cred.pid() {
        Some(pid) if pid >= 0 && u32::try_from(pid).ok() == Some(expected_pid) => Ok(()),
        Some(pid) => Err(format!(
            "peer PID {pid} does not match expected worker PID {expected_pid}"
        )),
        None => Err("peer PID unavailable from peer_cred()".to_string()),
    }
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

        let logger_service = build_logger(self.config.log_level.as_deref());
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
        let guard = create_private_socket_dir()?;
        let listener = bind_unix_listener(guard.socket_path())?;
        let expected_uid = current_effective_uid(guard.dir());

        let mut cmd = Command::new(&self.launch_spec.program);
        cmd.kill_on_drop(true);
        cmd.arg(WORKER_IPC_FLAG).arg(guard.socket_path());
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
        let expected_pid = child
            .id()
            .ok_or_else(|| std::io::Error::other("spawned worker process has no PID"))?;

        // Wait for the authenticated worker to connect to the Unix domain socket OR exit early.
        let stream = loop {
            tokio::select! {
                accept_res = listener.accept() => {
                    let (stream, _) = accept_res?;
                    match verify_peer_cred(&stream, expected_pid, expected_uid) {
                        Ok(()) => break stream,
                        Err(reason) => {
                            logger.warn(vec![format!(
                                "daemon: rejected unauthorized IPC peer: {reason}"
                            )
                            .into()]);
                            drop(stream);
                        }
                    }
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
            }
        };

        // Stop accepting further connections once the authenticated worker is connected.
        drop(listener);
        let (reader, mut writer) = stream.into_split();

        // Send ConfigBootstrap frame immediately over the binary postcard channel.
        let bootstrap = IpcMessage::ConfigBootstrap(ConfigBootstrap {
            config: self.config.clone(),
            shared: shared.clone(),
        });
        if let Err(err) = write_frame(&mut writer, &bootstrap, self.max_frame_size).await {
            drop(writer);
            let _ = child.start_kill();
            let _ = child.wait().await;
            logger.error(vec![format!(
                "daemon: failed to send ConfigBootstrap: {err}"
            )
            .into()]);
            return Err(err);
        }

        let mut ipc_stream = Box::pin(into_message_stream(reader, self.max_frame_size));
        let mut ipc_state = MonitorIpcState::new();
        let mut signals_open = true;
        let mut heartbeat_timed_out = false;

        let exit_status = loop {
            tokio::select! {
                status_res = child.wait() => {
                    break status_res?;
                }
                maybe_msg = ipc_stream.next(), if ipc_state.ipc_open => {
                    ipc_state.handle_message(
                        maybe_msg,
                        &self.config.daemon,
                        shared,
                        Some(&mut child),
                        logger,
                    );
                }
                () = async {
                    if let Some(sleep) = ipc_state.heartbeat_sleep.as_mut() {
                        sleep.as_mut().await;
                    }
                }, if ipc_state.heartbeat_sleep.is_some() => {
                    heartbeat_timed_out = true;
                    ipc_state.heartbeat_sleep = None;
                    logger.error(vec!["daemon: heartbeat timeout".into()]);
                    let _ = child.start_kill();
                }
                () = async {
                    if let Some(sleep) = ipc_state.shutdown_sleep.as_mut() {
                        sleep.as_mut().await;
                    }
                }, if ipc_state.shutdown_sleep.is_some() => {
                    ipc_state.shutdown_sleep = None;
                    logger.warn(vec![format!(
                        "daemon: worker shutdown timed out after {}ms, sending SIGKILL",
                        self.config.daemon.exit_timeout_ms
                    )
                    .into()]);
                    let _ = child.start_kill();
                }
                maybe_sig = signal_rx.recv(), if signals_open => {
                    let Some(sig) = maybe_sig else {
                        signals_open = false;
                        continue;
                    };
                    let already_exiting = ipc_state.exiting;
                    ipc_state.exiting = true;
                    ipc_state.heartbeat_sleep = None;
                    if !already_exiting && ipc_state.started && ipc_state.ipc_open {
                        let exit_msg = IpcMessage::Exit(ExitPayload {
                            signal: Some(sig),
                            reason: Some(format!("forwarded {sig} from supervisor")),
                        });
                        if write_frame(&mut writer, &exit_msg, self.max_frame_size)
                            .await
                            .is_err()
                            || self.config.daemon.exit_timeout_ms == 0
                        {
                            let _ = child.start_kill();
                        } else {
                            ipc_state.shutdown_sleep = Some(Box::pin(tokio::time::sleep(
                                Duration::from_millis(self.config.daemon.exit_timeout_ms),
                            )));
                        }
                    } else {
                        ipc_state.shutdown_sleep = None;
                        let _ = child.start_kill();
                    }
                }
            }
        };

        // Drain any remaining buffered IPC frames written by the worker before exit.
        // Bounded by a short total deadline in case a detached grandchild inherited the socket fd.
        if ipc_state.ipc_open {
            let drain_deadline = Instant::now() + POST_EXIT_IPC_DRAIN_TIMEOUT;
            while ipc_state.ipc_open {
                match tokio::time::timeout_at(drain_deadline, ipc_stream.next()).await {
                    Ok(maybe_msg) => ipc_state.handle_message(
                        maybe_msg,
                        &self.config.daemon,
                        shared,
                        None,
                        logger,
                    ),
                    Err(_) => break,
                }
            }
        }

        let uptime_ms = ipc_state.started_at.map(|t| t.elapsed().as_millis() as u64);
        Ok(WorkerExitStatus {
            code: exit_status.code(),
            signal: extract_signal(&exit_status),
            started: ipc_state.started,
            uptime_ms,
            exiting: ipc_state.exiting,
            heartbeat_timed_out,
        })
    }
}

fn bind_unix_listener(path: &Path) -> std::io::Result<UnixListener> {
    let listener = UnixListener::bind(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(listener)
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

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[tokio::test]
    async fn private_socket_dir_and_listener_modes_and_cleanup() {
        let guard = create_private_socket_dir().expect("private socket dir");
        let dir = guard.dir().to_path_buf();
        let sock = guard.socket_path().to_path_buf();

        assert!(sock.to_string_lossy().len() < 104);
        let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);

        let listener = bind_unix_listener(&sock).expect("bind unix listener");
        let sock_mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(sock_mode, 0o600);

        drop(listener);
        drop(guard);
        assert!(!sock.exists());
        assert!(!dir.exists());
    }
}
