use crate::config::WorkerConfig;
use crate::env::is_dangerous_env_key;
use crate::{DEFAULT_MAX_FRAME_SIZE, EXIT_CODE_FATAL, EXIT_CODE_RELOAD, FRAME_HEADER_LEN, WORKER_IPC_FLAG, decode_postcard, encode_postcard, ensure, now_epoch_ms};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::process::Command;

macro_rules! signal_kind {
  ($($v:ident => ($s:literal, $c:literal)),* $(,)?) => {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "UPPERCASE")]
    pub enum SignalKind { $($v),* }
    impl SignalKind {
      pub const fn as_str(self) -> &'static str { match self { $(Self::$v => $s),* } }
      pub const fn exit_code(self) -> i32 { match self { $(Self::$v => $c),* } }
    }
    impl fmt::Display for SignalKind { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) } }
  };
}
signal_kind!(
  SigInt => ("SIGINT", 130), SigTerm => ("SIGTERM", 143), SigHup => ("SIGHUP", 129), SigKill => ("SIGKILL", 137), SigAbrt => ("SIGABRT", 134),
  SigBus => ("SIGBUS", 135), SigFpe => ("SIGFPE", 136), SigIll => ("SIGILL", 132), SigSegv => ("SIGSEGV", 139), SigStop => ("SIGSTOP", 147),
);
pub_structs! {
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub struct DaemonConfig {
    enabled: bool, auto_restart: bool, heartbeat_interval_ms: Option<u64>, heartbeat_timeout_ms: Option<u64>,
    exit_timeout_ms: u64, restart_delay_ms: u64, max_restart_delay_ms: u64, backoff_multiplier: f64,
    max_restarts: usize, crash_window_ms: u64, stability_threshold_ms: u64,
  }
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct SharedState { start_time_ms: u64, entries: BTreeMap<String, Vec<u8>> }
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub struct ConfigBootstrap { config: WorkerConfig, shared: SharedState }
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub struct StartPayload { daemon: DaemonConfig }
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct HeartbeatPayload { timestamp_ms: u64 }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ExitPayload { signal: Option<SignalKind>, reason: Option<String> }
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct WorkerExitStatus { code: Option<i32>, signal: Option<SignalKind>, started: bool, uptime_ms: Option<u64>, exiting: bool, heartbeat_timed_out: bool }
  #[derive(Debug, Clone)] pub struct WorkerLaunchSpec { program: PathBuf, pre_args: Vec<String>, extra_env: Vec<(String, String)> }
  #[derive(Debug, Clone, PartialEq, Eq)] pub struct SupervisorOutcome { exit_code: i32, restarts: usize, stop_reason: String }
}
impl Default for DaemonConfig {
  fn default() -> Self {
    Self {
      enabled: false,
      auto_restart: true,
      heartbeat_interval_ms: None,
      heartbeat_timeout_ms: None,
      exit_timeout_ms: 10_000,
      restart_delay_ms: 1_000,
      max_restart_delay_ms: 30_000,
      backoff_multiplier: 2.0,
      max_restarts: 5,
      crash_window_ms: 60_000,
      stability_threshold_ms: 30_000,
    }
  }
}
priv_structs! {
  #[derive(Debug, Clone)] pub struct SupervisorPolicy { config: DaemonConfig, crash_timestamps: VecDeque<u64> }
  pub struct ShutdownSignals { #[cfg(unix)] sigint: tokio::signal::unix::Signal, #[cfg(unix)] sigterm: tokio::signal::unix::Signal, #[cfg(unix)] sighup: tokio::signal::unix::Signal }
  pub struct Supervisor { config: WorkerConfig, launch_spec: WorkerLaunchSpec, max_frame_size: usize, startup_timeout: Duration, ipc_write_timeout: Duration }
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
  Encode(String),
  Decode(String),
  Io(std::io::Error),
}
impl_err!(IpcError, |s, f| match s {
  Self::EmptyFrame => f.write_str("IPC frame length must be non-zero"),
  Self::FrameTooLarge { len, max } => write!(f, "IPC frame {len} exceeds max {max}"),
  Self::TruncatedFrame { expected, actual } => write!(f, "IPC frame truncated: {actual}/{expected}"),
  Self::Encode(e) => write!(f, "postcard encode: {e}"),
  Self::Decode(e) => write!(f, "postcard decode: {e}"),
  Self::Io(e) => write!(f, "IPC I/O: {e}"),
});
impl_from_err!(IpcError; std::io::Error => Io);
pub fn encode_frame(message: &IpcMessage, max: usize) -> Result<Vec<u8>, IpcError> {
  let payload = encode_postcard(message).map_err(|e| IpcError::Encode(e.to_string()))?;
  let len = payload.len();
  check_len(len, max)?;
  let n = u32::try_from(len).map_err(|_| IpcError::FrameTooLarge { len, max })?;
  let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + len);
  frame.extend_from_slice(&n.to_be_bytes());
  frame.extend_from_slice(&payload);
  Ok(frame)
}
pub fn decode_frame(bytes: &[u8], max: usize) -> Result<(IpcMessage, usize), IpcError> {
  ensure(!(bytes.len() < FRAME_HEADER_LEN), || IpcError::TruncatedFrame { expected: FRAME_HEADER_LEN, actual: bytes.len() })?;
  let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
  check_len(len, max)?;
  let total = FRAME_HEADER_LEN.saturating_add(len);
  ensure(!(bytes.len() < total), || IpcError::TruncatedFrame { expected: total, actual: bytes.len() })?;
  Ok((decode_postcard(&bytes[FRAME_HEADER_LEN..total]).map_err(|e| IpcError::Decode(e.to_string()))?, total))
}
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, msg: &IpcMessage, max: usize) -> Result<(), IpcError> {
  let payload = encode_postcard(msg).map_err(|e| IpcError::Encode(e.to_string()))?;
  let len = payload.len();
  check_len(len, max)?;
  let n = u32::try_from(len).map_err(|_| IpcError::FrameTooLarge { len, max })?;
  let hdr = n.to_be_bytes();
  if len <= 508 {
    let mut stack = [0u8; 512];
    stack[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
    stack[FRAME_HEADER_LEN..FRAME_HEADER_LEN + len].copy_from_slice(&payload);
    w.write_all(&stack[..FRAME_HEADER_LEN + len]).await?;
  } else {
    w.write_all(&hdr).await?;
    w.write_all(&payload).await?;
  }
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
  Ok(Some(decode_postcard(&payload).map_err(|e| IpcError::Decode(e.to_string()))?))
}
impl WorkerExitStatus {
  fn resolved_exit_code(&self, ensure_non_zero: bool) -> i32 {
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
impl SupervisorPolicy {
  pub fn new(config: DaemonConfig) -> Self {
    Self { config, crash_timestamps: VecDeque::new() }
  }
  fn set_config(&mut self, config: DaemonConfig) {
    self.config = config;
  }
  ref_getters! { crash_count -> usize : |s| s.crash_timestamps.len(); }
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
    } else if let Some(sig) = s.signal.filter(|&sig| !s.heartbeat_timed_out || (sig == SignalKind::SigKill && !auto)) {
      Some(format!("worker terminated by {sig}"))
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
impl WorkerLaunchSpec {
  pub fn current_exe() -> std::io::Result<Self> {
    Ok(Self { program: std::env::current_exe()?, pre_args: Vec::new(), extra_env: Vec::new() })
  }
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
struct SocketDirGuard(Option<PathBuf>);
impl SocketDirGuard {
  fn path(&self) -> &Path {
    self.0.as_deref().unwrap_or_else(|| Path::new(""))
  }
  async fn cleanup_async(mut self) {
    if let Some(dir) = self.0.take() {
      let _ = tokio::task::spawn_blocking(move || {
        let _ = std::fs::remove_dir_all(&dir);
      })
      .await;
    }
  }
}
impl Drop for SocketDirGuard {
  fn drop(&mut self) {
    if let Some(dir) = self.0.take() {
      let _ = std::fs::remove_dir_all(&dir);
    }
  }
}
pub fn create_private_socket_dir() -> std::io::Result<PathBuf> {
  const MAX_ATTEMPTS: usize = 16;
  let base = std::env::temp_dir();
  let pid = std::process::id();
  for _ in 0..MAX_ATTEMPTS {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| std::io::Error::other(format!("getrandom failed: {e}")))?;
    let hex = cordis_integrity::codec::encode_hex_lower(&rnd);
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
impl Supervisor {
  pub fn new(config: WorkerConfig, launch_spec: WorkerLaunchSpec) -> Self {
    Self { config, launch_spec, max_frame_size: DEFAULT_MAX_FRAME_SIZE, startup_timeout: Duration::from_secs(30), ipc_write_timeout: Duration::from_secs(10) }
  }
  pub fn with_startup_timeout(mut self, timeout: Duration) -> Self {
    self.startup_timeout = timeout.max(Duration::from_millis(1));
    self
  }
  pub fn with_ipc_write_timeout(mut self, timeout: Duration) -> Self {
    self.ipc_write_timeout = timeout.max(Duration::from_millis(1));
    self
  }
  async fn write_ipc(&self, stream: &mut tokio::net::UnixStream, msg: &IpcMessage) -> Result<(), IpcError> {
    tokio::time::timeout(self.ipc_write_timeout, write_frame(stream, msg, self.max_frame_size))
      .await
      .map_err(|_| IpcError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "IPC write timed out")))?
  }
  pub async fn run(self) -> Result<SupervisorOutcome, IpcError> {
    let mut signals = ShutdownSignals::new()?;
    let (sock_dir, expected_uid) = tokio::task::spawn_blocking(|| -> std::io::Result<(PathBuf, u32)> {
      let dir = create_private_socket_dir()?;
      #[cfg(unix)]
      let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&dir)?);
      #[cfg(not(unix))]
      let uid = 0u32;
      Ok((dir, uid))
    })
    .await
    .map_err(|e| IpcError::Io(std::io::Error::other(format!("socket dir task failed: {e}"))))??;
    let sock_dir_guard = SocketDirGuard(Some(sock_dir));
    #[cfg(not(unix))]
    let _ = expected_uid;
    let sock_path = sock_dir_guard.path().join("worker.sock");
    let mut policy = SupervisorPolicy::new(self.config.daemon.clone());
    let mut shared = SharedState { start_time_ms: now_epoch_ms(), entries: Default::default() };
    let mut restarts = 0usize;
    let outcome = loop {
      let rm_path = sock_path.clone();
      let _ = tokio::task::spawn_blocking(move || {
        let _ = std::fs::remove_file(&rm_path);
      })
      .await;
      let listener = UnixListener::bind(&sock_path)?;
      #[cfg(unix)]
      {
        let perm_path = sock_path.clone();
        tokio::task::spawn_blocking(move || std::fs::set_permissions(&perm_path, std::os::unix::fs::PermissionsExt::from_mode(0o600)))
          .await
          .map_err(|e| IpcError::Io(std::io::Error::other(format!("socket chmod task failed: {e}"))))??;
      }
      let mut cmd = Command::new(&self.launch_spec.program);
      cmd.args(&self.launch_spec.pre_args).arg(WORKER_IPC_FLAG).arg(&sock_path).stdin(Stdio::null());
      for (k, v) in &self.launch_spec.extra_env {
        if is_dangerous_env_key(k) {
          eprintln!("cordis warning: supervisor skipping dangerous env key `{k}`");
        } else {
          cmd.env(k, v);
        }
      }
      let mut child = cmd.spawn()?;
      let (mut started, mut started_at, mut exiting) = (false, None::<Instant>, false);
      let mut exit_timeout_ms = self.config.daemon.exit_timeout_ms;
      let initial_hb = self.config.daemon.heartbeat_timeout_ms.filter(|&ms| ms > 0).map(Duration::from_millis);
      let initial_deadline = tokio::time::Instant::now() + initial_hb.map_or(self.startup_timeout, |hb| hb.min(self.startup_timeout));
      let (mut heartbeat_timeout, mut heartbeat_deadline, mut heartbeat_timed_out) = (initial_hb, Some(initial_deadline), false);
      let (mut startup_signal, mut ipc_error) = (None::<SignalKind>, false);
      let accepted = tokio::select! {
        res = listener.accept() => Some(res?),
        _ = tokio::time::sleep(self.startup_timeout) => {
          eprintln!("cordis supervisor ipc error: worker did not connect within {}ms", self.startup_timeout.as_millis());
          ipc_error = true;
          let _ = child.start_kill();
          None
        }
        _ = child.wait() => None,
        sig = signals.recv() => { (exiting, startup_signal) = (true, Some(sig)); let _ = child.start_kill(); None }
      };
      drop(listener);
      if let Some((mut stream, _)) = accepted {
        #[cfg(unix)]
        let peer_err = match stream.peer_cred() {
          Ok(cred) if cred.uid() != expected_uid => Some(format!("rejecting worker connection from unexpected uid {} (expected {expected_uid})", cred.uid())),
          Ok(cred) if child.id().map(|id| id as _) != cred.pid() || child.id().is_none() => {
            Some(format!("rejecting worker connection from unexpected pid {:?} (expected {:?})", cred.pid(), child.id()))
          }
          Ok(_) => None,
          Err(err) => Some(format!("failed to inspect peer credentials: {err}")),
        };
        #[cfg(not(unix))]
        let peer_err: Option<String> = None;
        let init_err = peer_err.map_or(Ok(()), Err);
        let boot_res = match init_err {
          Err(msg) => Err(msg),
          Ok(()) => self.write_ipc(&mut stream, &IpcMessage::ConfigBootstrap(ConfigBootstrap { config: self.config.clone(), shared: shared.clone() })).await.map_err(|e| e.to_string()),
        };
        if let Err(msg) = boot_res {
          eprintln!("cordis supervisor ipc error: {msg}");
          ipc_error = true;
          let _ = child.start_kill();
        } else {
          loop {
            tokio::select! {
              frame = read_frame(&mut stream, self.max_frame_size) => match frame {
                Ok(Some(IpcMessage::Start(s))) => {
                  (started, started_at, exit_timeout_ms) = (true, Some(Instant::now()), s.daemon.exit_timeout_ms);
                  heartbeat_timeout = s.daemon.heartbeat_timeout_ms.filter(|&ms| ms > 0).map(Duration::from_millis);
                  heartbeat_deadline = heartbeat_timeout.map(|d| tokio::time::Instant::now() + d);
                  policy.set_config(s.daemon);
                }
                Ok(Some(IpcMessage::Shared(st))) => shared = st,
                Ok(Some(IpcMessage::Heartbeat(_))) => if let Some(d) = heartbeat_timeout { heartbeat_deadline = Some(tokio::time::Instant::now() + d); },
                Ok(Some(IpcMessage::Exit(_))) => { exiting = true; break; }
                Ok(Some(IpcMessage::ConfigBootstrap(_)) | None) => break,
                Err(err) => { eprintln!("cordis supervisor ipc error: {err}"); ipc_error = true; break; }
              },
              _ = async { match heartbeat_deadline { Some(d) => tokio::time::sleep_until(d).await, None => std::future::pending::<()>().await } } => {
                heartbeat_timed_out = true;
                let _ = child.start_kill();
                break;
              }
              sig = signals.recv() => {
                exiting = true;
                let _ = self.write_ipc(&mut stream, &IpcMessage::Exit(ExitPayload { signal: Some(sig), reason: None })).await;
                break;
              }
            }
          }
        }
      }
      let mut ipc_killed = false;
      let reap = (exiting && exit_timeout_ms > 0).then(|| (Duration::from_millis(exit_timeout_ms), false)).or_else(|| ipc_error.then_some((Duration::from_millis(250), true)));
      let status = match reap {
        Some((dur, mark_ipc)) => match tokio::time::timeout(dur, child.wait()).await {
          Ok(res) => res?,
          Err(_) => {
            ipc_killed |= mark_ipc;
            let _ = child.start_kill();
            child.wait().await?
          }
        },
        None => child.wait().await?,
      };
      if let Some(sig) = startup_signal {
        break SupervisorOutcome { exit_code: sig.exit_code(), restarts, stop_reason: format!("supervisor received {sig} during startup") };
      }
      let exit_status = WorkerExitStatus {
        code: if ipc_error && status.code() == Some(0) { Some(1) } else { status.code() },
        signal: exit_status_signal(&status),
        started,
        uptime_ms: started_at.map(|t| t.elapsed().as_millis() as u64),
        exiting,
        heartbeat_timed_out: heartbeat_timed_out || ipc_killed,
      };
      match policy.evaluate_exit(exit_status, now_epoch_ms()) {
        ExitDecision::Stop { exit_code, reason } => break SupervisorOutcome { exit_code, restarts, stop_reason: reason },
        ExitDecision::RestartImmediate => restarts += 1,
        ExitDecision::RestartAfter { delay_ms } => {
          restarts += 1;
          eprintln!("cordis supervisor: restarting worker in {delay_ms}ms (attempt {restarts})");
          tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
            sig = signals.recv() => break SupervisorOutcome { exit_code: sig.exit_code(), restarts, stop_reason: format!("supervisor received {sig} during restart backoff") },
          }
        }
      }
    };
    sock_dir_guard.cleanup_async().await;
    Ok(outcome)
  }
}

fn check_len(len: usize, max: usize) -> Result<(), IpcError> {
  match len {
    0 => Err(IpcError::EmptyFrame),
    n if n > max => Err(IpcError::FrameTooLarge { len: n, max }),
    _ => Ok(()),
  }
}

fn exit_status_signal(status: &std::process::ExitStatus) -> Option<SignalKind> {
  #[cfg(unix)]
  {
    use SignalKind::*;
    use std::os::unix::process::ExitStatusExt;
    const IS_BSD: bool = cfg!(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"));
    const SIG_BUS: i32 = if IS_BSD { 10 } else { 7 };
    const SIG_STOP: i32 = if IS_BSD { 17 } else { 19 };
    status.signal().and_then(|n| match n {
      1 => Some(SigHup),
      2 => Some(SigInt),
      4 => Some(SigIll),
      6 => Some(SigAbrt),
      8 => Some(SigFpe),
      9 => Some(SigKill),
      11 => Some(SigSegv),
      15 => Some(SigTerm),
      SIG_BUS => Some(SigBus),
      SIG_STOP => Some(SigStop),
      _ => None,
    })
  }
  #[cfg(not(unix))]
  {
    let _ = status;
    None
  }
}
