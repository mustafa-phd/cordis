//! Length-prefixed binary `postcard` IPC framing, deterministic supervisor restart policy,
//! and native Unix-socket supervisor spawning and monitoring supervised Cordis worker processes.

pub mod ipc {
  use std::collections::{BTreeMap, VecDeque};
  use std::fmt;

  use cordis_integrity::codec::{decode_postcard, encode_postcard};
  use serde::{Deserialize, Serialize};

  use crate::config::{DaemonConfig, EXIT_CODE_FATAL, EXIT_CODE_RELOAD, SignalKind, WorkerConfig};

  pub const DEFAULT_MAX_FRAME_SIZE: usize = 1024 * 1024;
  pub const FRAME_HEADER_LEN: usize = 4;

  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct SharedState {
    pub start_time_ms: u64,
    pub entries: BTreeMap<String, Vec<u8>>,
  }

  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub struct ConfigBootstrap {
    pub config: WorkerConfig,
    pub shared: SharedState,
  }

  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub struct StartPayload {
    pub daemon: DaemonConfig,
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct HeartbeatPayload {
    pub timestamp_ms: u64,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ExitPayload {
    pub signal: Option<SignalKind>,
    pub reason: Option<String>,
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct WorkerExitStatus {
    pub code: Option<i32>,
    pub signal: Option<SignalKind>,
    pub started: bool,
    pub uptime_ms: Option<u64>,
    pub exiting: bool,
    pub heartbeat_timed_out: bool,
  }

  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  #[allow(clippy::large_enum_variant)]
  pub enum IpcMessage {
    ConfigBootstrap(ConfigBootstrap),
    Start(StartPayload),
    Shared(SharedState),
    Heartbeat(HeartbeatPayload),
    Exit(ExitPayload),
  }

  #[derive(Debug)]
  pub enum IpcError {
    EmptyFrame,
    FrameTooLarge { len: usize, max: usize },
    TruncatedFrame { expected: usize, actual: usize },
    Encode(postcard::Error),
    Decode(postcard::Error),
    Io(std::io::Error),
  }
  impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::EmptyFrame => f.write_str("IPC frame length must be non-zero"),
        Self::FrameTooLarge { len, max } => write!(f, "IPC frame {len} exceeds max {max}"),
        Self::TruncatedFrame { expected, actual } => write!(f, "IPC frame truncated: {actual}/{expected}"),
        Self::Encode(e) => write!(f, "postcard encode: {e}"),
        Self::Decode(e) => write!(f, "postcard decode: {e}"),
        Self::Io(e) => write!(f, "IPC I/O: {e}"),
      }
    }
  }
  impl std::error::Error for IpcError {}
  impl From<std::io::Error> for IpcError {
    fn from(err: std::io::Error) -> Self {
      Self::Io(err)
    }
  }

  fn check_len(len: usize, max: usize) -> Result<(), IpcError> {
    if len == 0 {
      Err(IpcError::EmptyFrame)
    } else if len > max {
      Err(IpcError::FrameTooLarge { len, max })
    } else {
      Ok(())
    }
  }

  pub fn encode_frame(message: &IpcMessage, max: usize) -> Result<Vec<u8>, IpcError> {
    let payload = encode_postcard(message).map_err(IpcError::Encode)?;
    check_len(payload.len(), max)?;
    let n = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge { len: payload.len(), max })?;
    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    frame.extend_from_slice(&n.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
  }

  pub fn decode_frame(bytes: &[u8], max: usize) -> Result<(IpcMessage, usize), IpcError> {
    if bytes.len() < FRAME_HEADER_LEN {
      return Err(IpcError::TruncatedFrame { expected: FRAME_HEADER_LEN, actual: bytes.len() });
    }
    let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    check_len(len, max)?;
    let total = FRAME_HEADER_LEN.saturating_add(len);
    if bytes.len() < total {
      return Err(IpcError::TruncatedFrame { expected: total, actual: bytes.len() });
    }
    Ok((decode_postcard(&bytes[FRAME_HEADER_LEN..total]).map_err(IpcError::Decode)?, total))
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub mod async_io {
    use cordis_integrity::codec::decode_postcard;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    use super::{FRAME_HEADER_LEN, IpcError, IpcMessage, check_len, encode_frame};

    pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, msg: &IpcMessage, max: usize) -> Result<(), IpcError> {
      w.write_all(&encode_frame(msg, max)?).await?;
      w.flush().await?;
      Ok(())
    }

    pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<Option<IpcMessage>, IpcError> {
      let (mut hdr, mut filled) = ([0u8; FRAME_HEADER_LEN], 0);
      while filled < FRAME_HEADER_LEN {
        let n = r.read(&mut hdr[filled..]).await?;
        if n == 0 {
          return if filled == 0 { Ok(None) } else { Err(IpcError::TruncatedFrame { expected: FRAME_HEADER_LEN, actual: filled }) };
        }
        filled += n;
      }
      let len = u32::from_be_bytes(hdr) as usize;
      check_len(len, max)?;
      let mut payload = vec![0u8; len];
      r.read_exact(&mut payload).await.map_err(|e| if e.kind() == std::io::ErrorKind::UnexpectedEof { IpcError::TruncatedFrame { expected: len, actual: 0 } } else { IpcError::Io(e) })?;
      Ok(Some(decode_postcard(&payload).map_err(IpcError::Decode)?))
    }
  }

  impl WorkerExitStatus {
    pub fn resolved_exit_code(&self, ensure_non_zero: bool) -> i32 {
      let c = self.code.or_else(|| self.signal.map(SignalKind::exit_code)).unwrap_or(1);
      if ensure_non_zero && c == 0 { 1 } else { c }
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum ExitDecision {
    Stop { exit_code: i32, reason: String },
    RestartImmediate,
    RestartAfter { delay_ms: u64 },
  }

  #[derive(Debug, Clone)]
  pub struct SupervisorPolicy {
    config: DaemonConfig,
    crash_timestamps: VecDeque<u64>,
  }
  impl SupervisorPolicy {
    pub fn new(config: DaemonConfig) -> Self {
      Self { config, crash_timestamps: VecDeque::new() }
    }
    pub fn set_config(&mut self, config: DaemonConfig) {
      self.config = config;
    }
    pub fn crash_count(&self) -> usize {
      self.crash_timestamps.len()
    }

    pub fn evaluate_exit(&mut self, s: WorkerExitStatus, now_ms: u64) -> ExitDecision {
      let auto = self.config.enabled && self.config.auto_restart;
      let stop_reason = if !s.started {
        Some("worker exited before sending Start".into())
      } else if s.exiting {
        Some("worker exited during graceful shutdown".into())
      } else if s.code == Some(0) {
        Some("worker exited cleanly (0)".into())
      } else if s.code == Some(EXIT_CODE_FATAL) {
        Some("worker requested fatal stop (52)".into())
      } else if (!s.heartbeat_timed_out && s.signal.is_some()) || (s.heartbeat_timed_out && s.signal == Some(SignalKind::SigKill) && !auto) {
        Some(format!("worker terminated by {}", s.signal.unwrap()))
      } else if s.code != Some(EXIT_CODE_RELOAD) && !auto {
        Some(format!("worker exited with code {}", s.code.unwrap_or(1)))
      } else {
        None
      };
      if let Some(reason) = stop_reason {
        return ExitDecision::Stop { exit_code: s.resolved_exit_code(false), reason };
      }
      if s.uptime_ms.is_some_and(|u| u >= self.config.stability_threshold_ms) {
        self.crash_timestamps.clear();
      }
      if s.code == Some(EXIT_CODE_RELOAD) {
        return ExitDecision::RestartImmediate;
      }
      let win = self.config.crash_window_ms;
      while self.crash_timestamps.front().is_some_and(|&t| now_ms.saturating_sub(t) > win) {
        self.crash_timestamps.pop_front();
      }
      self.crash_timestamps.push_back(now_ms);
      let n = self.crash_timestamps.len();
      if n > self.config.max_restarts {
        let reason = format!("daemon: crashed {n} times within {win}ms (limit: {})", self.config.max_restarts);
        return ExitDecision::Stop { exit_code: s.resolved_exit_code(true), reason };
      }
      let max_d = self.config.max_restart_delay_ms.max(self.config.restart_delay_ms) as f64;
      let mult = self.config.backoff_multiplier.max(1.0).powi(n.saturating_sub(1) as i32);
      let raw = (self.config.restart_delay_ms as f64) * mult;
      let delay_ms = if !raw.is_finite() || raw >= max_d { max_d as u64 } else { raw.max(0.0).round() as u64 };
      if delay_ms == 0 { ExitDecision::RestartImmediate } else { ExitDecision::RestartAfter { delay_ms } }
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use std::path::{Path, PathBuf};
  use std::process::Stdio;
  use std::time::{Duration, Instant};

  use tokio::net::UnixListener;
  use tokio::process::Command;

  use super::ipc::{
    ConfigBootstrap, DEFAULT_MAX_FRAME_SIZE, ExitDecision, ExitPayload, IpcError, IpcMessage, SharedState, SupervisorPolicy, WorkerExitStatus,
    async_io::{read_frame, write_frame},
  };
  use crate::config::{SignalKind, WorkerConfig};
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
      Ok(Self { program: std::env::current_exe()?, pre_args: Vec::new(), extra_env: Vec::new() })
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct SupervisorOutcome {
    pub exit_code: i32,
    pub restarts: usize,
    pub stop_reason: String,
  }

  pub struct ShutdownSignals {
    #[cfg(unix)]
    sigint: tokio::signal::unix::Signal,
    #[cfg(unix)]
    sigterm: tokio::signal::unix::Signal,
    #[cfg(unix)]
    sighup: tokio::signal::unix::Signal,
  }

  impl ShutdownSignals {
    pub fn new() -> std::io::Result<Self> {
      #[cfg(unix)]
      {
        use tokio::signal::unix::{SignalKind as TokioSignalKind, signal};
        Ok(Self { sigint: signal(TokioSignalKind::interrupt())?, sigterm: signal(TokioSignalKind::terminate())?, sighup: signal(TokioSignalKind::hangup())? })
      }
      #[cfg(not(unix))]
      {
        Ok(Self {})
      }
    }

    pub async fn recv(&mut self) -> SignalKind {
      #[cfg(unix)]
      {
        tokio::select! {
          _ = self.sigint.recv() => SignalKind::SigInt,
          _ = self.sigterm.recv() => SignalKind::SigTerm,
          _ = self.sighup.recv() => SignalKind::SigHup,
        }
      }
      #[cfg(not(unix))]
      {
        let _ = tokio::signal::ctrl_c().await;
        SignalKind::SigInt
      }
    }
  }

  struct SocketDirGuard(PathBuf);

  impl Drop for SocketDirGuard {
    fn drop(&mut self) {
      let _ = std::fs::remove_dir_all(&self.0);
    }
  }

  pub fn create_private_socket_dir() -> std::io::Result<PathBuf> {
    const MAX_ATTEMPTS: usize = 16;
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..MAX_ATTEMPTS {
      let mut rnd = [0u8; 8];
      getrandom::fill(&mut rnd).map_err(|e| std::io::Error::other(format!("getrandom failed: {e}")))?;
      let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
      let dir = base.join(format!("cordis-ipc-{pid}-{hex}"));
      let mut builder = std::fs::DirBuilder::new();
      #[cfg(unix)]
      std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
      match builder.create(&dir) {
        Ok(()) => return Ok(dir),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
        Err(e) => return Err(e),
      }
    }
    Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "failed to create unique private socket directory"))
  }

  pub fn bind_unix_listener(socket_path: &Path) -> std::io::Result<UnixListener> {
    let _ = std::fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path)?;
    #[cfg(unix)]
    std::fs::set_permissions(socket_path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    Ok(listener)
  }

  fn exit_status_signal(status: &std::process::ExitStatus) -> Option<SignalKind> {
    #[cfg(unix)]
    {
      use std::os::unix::process::ExitStatusExt;
      #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
      const SIGBUS_NUM: i32 = 10;
      #[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")))]
      const SIGBUS_NUM: i32 = 7;
      #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
      const SIGSTOP_NUM: i32 = 17;
      #[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")))]
      const SIGSTOP_NUM: i32 = 19;

      match status.signal() {
        Some(1) => Some(SignalKind::SigHup),
        Some(2) => Some(SignalKind::SigInt),
        Some(4) => Some(SignalKind::SigIll),
        Some(6) => Some(SignalKind::SigAbrt),
        Some(n) if n == SIGBUS_NUM => Some(SignalKind::SigBus),
        Some(8) => Some(SignalKind::SigFpe),
        Some(9) => Some(SignalKind::SigKill),
        Some(11) => Some(SignalKind::SigSegv),
        Some(15) => Some(SignalKind::SigTerm),
        Some(n) if n == SIGSTOP_NUM => Some(SignalKind::SigStop),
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
      Self { config, launch_spec, max_frame_size: DEFAULT_MAX_FRAME_SIZE }
    }

    pub async fn run(self) -> Result<SupervisorOutcome, IpcError> {
      let mut signals = ShutdownSignals::new()?;
      let sock_dir_guard = SocketDirGuard(create_private_socket_dir()?);
      let sock_path = sock_dir_guard.0.join("worker.sock");
      let mut policy = SupervisorPolicy::new(self.config.daemon.clone());
      let mut shared = SharedState { start_time_ms: now_epoch_ms(), entries: Default::default() };
      let mut restarts = 0usize;

      let outcome = loop {
        let listener = bind_unix_listener(&sock_path)?;
        let mut cmd = Command::new(&self.launch_spec.program);
        cmd.args(&self.launch_spec.pre_args).arg(WORKER_IPC_FLAG).arg(&sock_path).stdin(Stdio::null());
        for (k, v) in &self.launch_spec.extra_env {
          if crate::env::loader::is_dangerous_env_key(k) {
            eprintln!("cordis warning: supervisor skipping dangerous env key `{k}`");
            continue;
          }
          cmd.env(k, v);
        }
        let mut child = cmd.spawn()?;
        let (mut started, mut started_at, mut exiting) = (false, None::<Instant>, false);
        let mut exit_timeout_ms = self.config.daemon.exit_timeout_ms;
        let (mut heartbeat_timeout, mut heartbeat_deadline, mut heartbeat_timed_out) = (None::<Duration>, None::<tokio::time::Instant>, false);
        let mut startup_signal = None::<SignalKind>;
        let mut ipc_error = false;

        let accepted = tokio::select! {
            res = listener.accept() => Some(res?),
            _ = child.wait() => None,
            sig = signals.recv() => {
                exiting = true;
                startup_signal = Some(sig);
                let _ = child.start_kill();
                None
            }
        };
        if let Some((mut stream, _)) = accepted {
          if let Err(err) = write_frame(&mut stream, &IpcMessage::ConfigBootstrap(ConfigBootstrap { config: self.config.clone(), shared: shared.clone() }), self.max_frame_size).await {
            eprintln!("cordis supervisor ipc error: {err}");
            ipc_error = true;
          } else {
            loop {
              tokio::select! {
                  frame = read_frame(&mut stream, self.max_frame_size) => match frame {
                      Ok(Some(IpcMessage::Start(s))) => {
                          started = true;
                          started_at = Some(Instant::now());
                          heartbeat_timeout = s.daemon.heartbeat_timeout_ms.filter(|&ms| ms > 0).map(Duration::from_millis);
                          heartbeat_deadline = heartbeat_timeout.map(|d| tokio::time::Instant::now() + d);
                          exit_timeout_ms = s.daemon.exit_timeout_ms;
                          policy.set_config(s.daemon);
                      }
                      Ok(Some(IpcMessage::Shared(st))) => shared = st,
                      Ok(Some(IpcMessage::Heartbeat(_))) => {
                          if let Some(d) = heartbeat_timeout {
                              heartbeat_deadline = Some(tokio::time::Instant::now() + d);
                          }
                      }
                      Ok(Some(IpcMessage::Exit(_))) => { exiting = true; break; }
                      Ok(Some(IpcMessage::ConfigBootstrap(_)) | None) => break,
                      Err(err) => {
                          eprintln!("cordis supervisor ipc error: {err}");
                          ipc_error = true;
                          break;
                      }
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
                  sig = signals.recv() => {
                      exiting = true;
                      let _ = write_frame(&mut stream, &IpcMessage::Exit(ExitPayload { signal: Some(sig), reason: None }), self.max_frame_size).await;
                      break;
                  }
              }
            }
          }
        }
        const IPC_ERROR_REAP_TIMEOUT: Duration = Duration::from_millis(250);
        let mut ipc_killed = false;
        let status = if exiting && exit_timeout_ms > 0 {
          match tokio::time::timeout(Duration::from_millis(exit_timeout_ms), child.wait()).await {
            Ok(res) => res?,
            Err(_) => {
              let _ = child.start_kill();
              child.wait().await?
            }
          }
        } else if ipc_error {
          match tokio::time::timeout(IPC_ERROR_REAP_TIMEOUT, child.wait()).await {
            Ok(res) => res?,
            Err(_) => {
              ipc_killed = true;
              let _ = child.start_kill();
              child.wait().await?
            }
          }
        } else {
          child.wait().await?
        };
        if let Some(sig) = startup_signal {
          break SupervisorOutcome { exit_code: sig.exit_code(), restarts, stop_reason: format!("supervisor received {sig} during startup") };
        }
        let code = if ipc_error && status.code() == Some(0) { Some(1) } else { status.code() };
        let exit_status = WorkerExitStatus {
          code,
          signal: exit_status_signal(&status),
          started,
          uptime_ms: started_at.map(|t| t.elapsed().as_millis() as u64),
          exiting,
          heartbeat_timed_out: heartbeat_timed_out || ipc_killed,
        };
        match policy.evaluate_exit(exit_status, now_epoch_ms()) {
          ExitDecision::Stop { exit_code, reason } => {
            break SupervisorOutcome { exit_code, restarts, stop_reason: reason };
          }
          ExitDecision::RestartImmediate => restarts += 1,
          ExitDecision::RestartAfter { delay_ms } => {
            restarts += 1;
            tokio::select! {
              _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
              sig = signals.recv() => {
                break SupervisorOutcome { exit_code: sig.exit_code(), restarts, stop_reason: format!("supervisor received {sig} during restart backoff") };
              }
            }
          }
        }
      };
      drop(sock_dir_guard);
      Ok(outcome)
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{ShutdownSignals, Supervisor, SupervisorOutcome, WORKER_IPC_FLAG, WorkerLaunchSpec, bind_unix_listener, create_private_socket_dir};
