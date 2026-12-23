//! Native Unix-socket supervisor spawning and monitoring supervised Cordis worker processes.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use tokio::net::UnixListener;
use tokio::process::Command;

use crate::config::{SignalKind, WorkerConfig};
use crate::ipc::{
    ConfigBootstrap, DEFAULT_MAX_FRAME_SIZE, ExitDecision, ExitPayload, IpcError, IpcMessage,
    SharedState, SupervisorPolicy, WorkerExitStatus,
    async_io::{read_frame, write_frame},
};
use crate::worker::now_epoch_ms;

pub const WORKER_IPC_FLAG: &str = "--worker-ipc";

#[derive(Debug, Clone)]
pub struct WorkerLaunchSpec {
    pub program: PathBuf,
    pub pre_args: Vec<String>,
    pub extra_env: Vec<(String, String)>,
}
impl WorkerLaunchSpec {
    pub fn current_exe() -> std::io::Result<Self> {
        Ok(Self {
            program: std::env::current_exe()?,
            pre_args: Vec::new(),
            extra_env: Vec::new(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisorOutcome {
    pub exit_code: i32,
    pub restarts: usize,
    pub stop_reason: String,
}

pub fn create_private_socket_dir() -> std::io::Result<PathBuf> {
    let mut rnd = [0u8; 8];
    let _ = getrandom::fill(&mut rnd);
    let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("cordis-ipc-{}-{hex}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    Ok(dir)
}

pub fn bind_unix_listener(socket_path: &Path) -> std::io::Result<UnixListener> {
    let _ = std::fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path)?;
    #[cfg(unix)]
    std::fs::set_permissions(
        socket_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )?;
    Ok(listener)
}

fn exit_status_signal(status: &std::process::ExitStatus) -> Option<SignalKind> {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        match status.signal() {
            Some(1) => Some(SignalKind::SigHup),
            Some(2) => Some(SignalKind::SigInt),
            Some(9) => Some(SignalKind::SigKill),
            Some(15) => Some(SignalKind::SigTerm),
            _ => None,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = status;
        None
    }
}

pub struct Supervisor {
    config: WorkerConfig,
    launch_spec: WorkerLaunchSpec,
    max_frame_size: usize,
}
impl Supervisor {
    pub fn new(config: WorkerConfig, launch_spec: WorkerLaunchSpec) -> Self {
        Self {
            config,
            launch_spec,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
        }
    }

    pub async fn run(self) -> Result<SupervisorOutcome, IpcError> {
        let sock_dir = create_private_socket_dir()?;
        let sock_path = sock_dir.join("worker.sock");
        let mut policy = SupervisorPolicy::new(self.config.daemon.clone());
        let mut shared = SharedState {
            start_time_ms: now_epoch_ms(),
            entries: Default::default(),
        };
        let mut restarts = 0usize;

        let outcome = loop {
            let listener = bind_unix_listener(&sock_path)?;
            let mut cmd = Command::new(&self.launch_spec.program);
            cmd.args(&self.launch_spec.pre_args)
                .arg(WORKER_IPC_FLAG)
                .arg(&sock_path)
                .stdin(Stdio::null());
            for (k, v) in &self.launch_spec.extra_env {
                if crate::env_loader::is_dangerous_env_key(k) {
                    eprintln!("cordis warning: supervisor skipping dangerous env key `{k}`");
                    continue;
                }
                cmd.env(k, v);
            }
            let mut child = cmd.spawn()?;
            let (mut started, mut started_at, mut exiting) = (false, None::<Instant>, false);
            let mut exit_timeout_ms = self.config.daemon.exit_timeout_ms;
            let (mut heartbeat_timeout, mut heartbeat_deadline, mut heartbeat_timed_out) =
                (None::<Duration>, None::<tokio::time::Instant>, false);

            let accepted = tokio::select! {
                res = listener.accept() => Some(res?),
                _ = child.wait() => None,
            };
            if let Some((mut stream, _)) = accepted {
                write_frame(
                    &mut stream,
                    &IpcMessage::ConfigBootstrap(ConfigBootstrap {
                        config: self.config.clone(),
                        shared: shared.clone(),
                    }),
                    self.max_frame_size,
                )
                .await?;
                loop {
                    tokio::select! {
                        frame = read_frame(&mut stream, self.max_frame_size) => match frame? {
                            Some(IpcMessage::Start(s)) => {
                                started = true;
                                started_at = Some(Instant::now());
                                heartbeat_timeout = s
                                    .daemon
                                    .heartbeat_timeout_ms
                                    .filter(|&ms| ms > 0)
                                    .map(Duration::from_millis);
                                heartbeat_deadline =
                                    heartbeat_timeout.map(|d| tokio::time::Instant::now() + d);
                                exit_timeout_ms = s.daemon.exit_timeout_ms;
                                policy.set_config(s.daemon);
                            }
                            Some(IpcMessage::Shared(st)) => shared = st,
                            Some(IpcMessage::Heartbeat(_)) => {
                                if let Some(d) = heartbeat_timeout {
                                    heartbeat_deadline = Some(tokio::time::Instant::now() + d);
                                }
                            }
                            Some(IpcMessage::Exit(_)) => { exiting = true; break; }
                            Some(IpcMessage::ConfigBootstrap(_)) | None => break,
                        },
                        _ = async {
                            match heartbeat_deadline {
                                Some(deadline) => tokio::time::sleep_until(deadline).await,
                                None => std::future::pending::<()>().await,
                            }
                        } => {
                            heartbeat_timed_out = true;
                            let _ = child.start_kill();
                            break;
                        }
                        _ = tokio::signal::ctrl_c() => {
                            exiting = true;
                            let _ = write_frame(&mut stream, &IpcMessage::Exit(ExitPayload { signal: Some(SignalKind::SigInt), reason: None }), self.max_frame_size).await;
                            break;
                        }
                    }
                }
            }
            let status = if exiting && exit_timeout_ms > 0 {
                match tokio::time::timeout(Duration::from_millis(exit_timeout_ms), child.wait())
                    .await
                {
                    Ok(res) => res?,
                    Err(_) => {
                        let _ = child.start_kill();
                        child.wait().await?
                    }
                }
            } else {
                child.wait().await?
            };
            let exit_status = WorkerExitStatus {
                code: status.code(),
                signal: exit_status_signal(&status),
                started,
                uptime_ms: started_at.map(|t| t.elapsed().as_millis() as u64),
                exiting,
                heartbeat_timed_out,
            };
            match policy.evaluate_exit(exit_status, now_epoch_ms()) {
                ExitDecision::Stop { exit_code, reason } => {
                    break SupervisorOutcome {
                        exit_code,
                        restarts,
                        stop_reason: reason,
                    };
                }
                ExitDecision::RestartImmediate => restarts += 1,
                ExitDecision::RestartAfter { delay_ms } => {
                    restarts += 1;
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }
        };
        let _ = std::fs::remove_dir_all(&sock_dir);
        Ok(outcome)
    }
}
