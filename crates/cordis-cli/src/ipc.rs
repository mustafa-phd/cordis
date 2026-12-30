use crate::{
  DEFAULT_MAX_FRAME_SIZE, EXIT_CODE_FATAL, EXIT_CODE_RELOAD, FRAME_HEADER_LEN, WORKER_IPC_FLAG, config::WorkerConfig, decode_postcard, encode_postcard, ensure, env::is_dangerous_env_key, now_epoch_ms,
};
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum SignalKind {
  SigInt,
  SigTerm,
  SigHup,
  SigKill,
  SigAbrt,
  SigBus,
  SigFpe,
  SigIll,
  SigSegv,
  SigStop,
}
impl SignalKind {
  const META: [(&'static str, i32); 10] =
    [("SIGINT", 130), ("SIGTERM", 143), ("SIGHUP", 129), ("SIGKILL", 137), ("SIGABRT", 134), ("SIGBUS", 135), ("SIGFPE", 136), ("SIGILL", 132), ("SIGSEGV", 139), ("SIGSTOP", 147)];
  pub const fn as_str(self) -> &'static str {
    Self::META[self as usize].0
  }
  pub const fn exit_code(self) -> i32 {
    Self::META[self as usize].1
  }
}
impl fmt::Display for SignalKind {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.as_str())
  }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DaemonConfig {
  pub enabled: bool,
  pub auto_restart: bool,
  pub heartbeat_interval_ms: Option<u64>,
  pub heartbeat_timeout_ms: Option<u64>,
  pub exit_timeout_ms: u64,
  pub restart_delay_ms: u64,
  pub max_restart_delay_ms: u64,
  pub backoff_multiplier: f64,
  pub max_restarts: usize,
  pub crash_window_ms: u64,
  pub stability_threshold_ms: u64,
}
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
#[derive(Debug, Clone)]
pub struct WorkerLaunchSpec {
  pub program: PathBuf,
  pub pre_args: Vec<String>,
  pub extra_env: Vec<(String, String)>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisorOutcome {
  pub exit_code: i32,
  pub restarts: usize,
  pub stop_reason: String,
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
#[derive(Debug, Clone)]
pub struct SupervisorPolicy {
  config: DaemonConfig,
  crash_timestamps: VecDeque<u64>,
}
pub struct ShutdownSignals {
  #[cfg(unix)]
  sigint: tokio::signal::unix::Signal,
  #[cfg(unix)]
  sigterm: tokio::signal::unix::Signal,
  #[cfg(unix)]
  sighup: tokio::signal::unix::Signal,
}
pub struct Supervisor {
  config: WorkerConfig,
  launch_spec: WorkerLaunchSpec,
  max_frame_size: usize,
  startup_timeout: Duration,
  ipc_write_timeout: Duration,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitDecision {
  Stop { exit_code: i32, reason: String },
  RestartImmediate,
  RestartAfter { delay_ms: u64 },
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
fn encode_payload(message: &IpcMessage, max: usize) -> Result<([u8; FRAME_HEADER_LEN], Vec<u8>), IpcError> {
  let payload = encode_postcard(message).map_err(|e| IpcError::Encode(e.to_string()))?;
  let len = payload.len();
  check_len(len, max)?;
  Ok((u32::try_from(len).map_err(|_| IpcError::FrameTooLarge { len, max })?.to_be_bytes(), payload))
}
fn check_len(len: usize, max: usize) -> Result<(), IpcError> {
  ensure(len > 0, || IpcError::EmptyFrame)?;
  ensure(len <= max, || IpcError::FrameTooLarge { len, max })
}
#[cfg(unix)]
struct IpcSocketCleanup {
  #[cfg(any(feature = "server", feature = "hmr"))]
  inner: cordis_server::server::unix_socket::UnixSocketCleanup,
  #[cfg(not(any(feature = "server", feature = "hmr")))]
  inner: Option<(PathBuf, u64, u64)>,
}
#[cfg(unix)]
impl IpcSocketCleanup {
  fn disarm(&mut self) {
    #[cfg(any(feature = "server", feature = "hmr"))]
    self.inner.disarm();
    #[cfg(not(any(feature = "server", feature = "hmr")))]
    {
      self.inner = None;
    }
  }
}
#[cfg(all(unix, not(any(feature = "server", feature = "hmr"))))]
impl Drop for IpcSocketCleanup {
  fn drop(&mut self) {
    use std::os::unix::fs::MetadataExt;
    if let Some((path, dev, ino)) = self.inner.take()
      && let Ok(meta) = std::fs::symlink_metadata(&path)
      && meta.dev() == dev
      && meta.ino() == ino
    {
      let _ = std::fs::remove_file(&path);
    }
  }
}
#[cfg(all(unix, not(any(feature = "server", feature = "hmr"))))]
fn bind_unix_listener_fallback(socket_path: &Path) -> std::io::Result<(std::os::unix::net::UnixListener, IpcSocketCleanup)> {
  use std::io::ErrorKind;
  use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
  use std::sync::atomic::{AtomicU64, Ordering};
  fn verify_target(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
      Ok(meta) => {
        if !meta.file_type().is_socket() {
          return Err(std::io::Error::new(ErrorKind::AlreadyExists, format!("bind unix socket {}: path already exists and is not a socket", path.display())));
        }
        match std::os::unix::net::UnixStream::connect(path) {
          Ok(_) => Err(std::io::Error::new(ErrorKind::AddrInUse, format!("bind unix socket {}: socket is already in use", path.display()))),
          Err(e) if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => Ok(()),
          Err(e) => Err(e),
        }
      }
      Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
      Err(e) => Err(e),
    }
  }
  struct StageGuard {
    dir: PathBuf,
    sock: Option<PathBuf>,
  }
  impl Drop for StageGuard {
    fn drop(&mut self) {
      if let Some(s) = self.sock.take() {
        let _ = std::fs::remove_file(s);
      }
      let _ = std::fs::remove_dir(&self.dir);
    }
  }
  static NEXT_STAGE_ID: AtomicU64 = AtomicU64::new(0);
  if socket_path.file_name().is_none() {
    return Err(std::io::Error::new(ErrorKind::InvalidInput, format!("bind unix socket {}: invalid socket path", socket_path.display())));
  }
  verify_target(socket_path)?;
  let parent = socket_path.parent().filter(|p| !p.as_os_str().is_empty());
  let pid = std::process::id();
  let mut stage_dir = None;
  for _ in 0..64 {
    let seq = NEXT_STAGE_ID.fetch_add(1, Ordering::Relaxed);
    let name = format!(".c{pid:x}-{seq:x}");
    let dir = parent.map_or_else(|| PathBuf::from(&name), |p| p.join(&name));
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
      Ok(()) => {
        stage_dir = Some(dir);
        break;
      }
      Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
      Err(e) => return Err(e),
    }
  }
  let stage_dir = stage_dir.ok_or_else(|| std::io::Error::new(ErrorKind::AlreadyExists, "failed to create unix socket staging directory"))?;
  let staged_sock = stage_dir.join("s");
  let mut guard = StageGuard { dir: stage_dir, sock: Some(staged_sock.clone()) };
  let listener = std::os::unix::net::UnixListener::bind(&staged_sock)?;
  let meta = std::fs::symlink_metadata(&staged_sock)?;
  let (dev, ino) = (meta.dev(), meta.ino());
  std::fs::set_permissions(&staged_sock, std::fs::Permissions::from_mode(0o600))?;
  verify_target(socket_path)?;
  std::fs::rename(&staged_sock, socket_path)?;
  guard.sock = None;
  drop(guard);
  Ok((listener, IpcSocketCleanup { inner: Some((socket_path.to_path_buf(), dev, ino)) }))
}
#[cfg(unix)]
fn bind_unix_listener_guarded(socket_path: &Path) -> std::io::Result<(UnixListener, IpcSocketCleanup)> {
  #[cfg(any(feature = "server", feature = "hmr"))]
  let (std_listener, cleanup) = {
    let path_str = socket_path.to_str().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "unix socket path must be valid UTF-8"))?;
    let (l, c) = cordis_server::server::unix_socket::bind_unix_listener(path_str, Some(0o600)).map_err(|e| std::io::Error::other(e.to_string()))?;
    (l, IpcSocketCleanup { inner: c })
  };
  #[cfg(not(any(feature = "server", feature = "hmr")))]
  let (std_listener, cleanup) = bind_unix_listener_fallback(socket_path)?;
  std_listener.set_nonblocking(true)?;
  let listener = UnixListener::from_std(std_listener)?;
  Ok((listener, cleanup))
}
#[cfg(unix)]
pub fn bind_unix_listener(socket_path: &Path) -> std::io::Result<UnixListener> {
  let (listener, mut cleanup) = bind_unix_listener_guarded(socket_path)?;
  cleanup.disarm();
  Ok(listener)
}
pub fn encode_frame(message: &IpcMessage, max: usize) -> Result<Vec<u8>, IpcError> {
  let (hdr, payload) = encode_payload(message, max)?;
  Ok([hdr.as_slice(), &payload].concat())
}
impl WorkerLaunchSpec {
  pub fn current_exe() -> std::io::Result<Self> {
    Ok(Self { program: std::env::current_exe()?, pre_args: Vec::new(), extra_env: Vec::new() })
  }
}
struct SocketDirGuard(Option<PathBuf>);
impl Drop for SocketDirGuard {
  fn drop(&mut self) {
    self.0.take().map(|dir| std::fs::remove_dir_all(&dir));
  }
}
pub fn decode_frame(bytes: &[u8], max: usize) -> Result<(IpcMessage, usize), IpcError> {
  ensure(bytes.len() >= FRAME_HEADER_LEN, || IpcError::TruncatedFrame { expected: FRAME_HEADER_LEN, actual: bytes.len() })?;
  let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
  check_len(len, max)?;
  let total = FRAME_HEADER_LEN.saturating_add(len);
  ensure(bytes.len() >= total, || IpcError::TruncatedFrame { expected: total, actual: bytes.len() })?;
  Ok((decode_postcard(&bytes[FRAME_HEADER_LEN..total]).map_err(|e| IpcError::Decode(e.to_string()))?, total))
}
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, msg: &IpcMessage, max: usize) -> Result<(), IpcError> {
  let (hdr, payload) = encode_payload(msg, max)?;
  if payload.len() <= 508 {
    let mut stack = [0u8; 512];
    _ = (stack[..FRAME_HEADER_LEN].copy_from_slice(&hdr), stack[FRAME_HEADER_LEN..FRAME_HEADER_LEN + payload.len()].copy_from_slice(&payload));
    w.write_all(&stack[..FRAME_HEADER_LEN + payload.len()]).await?;
  } else {
    _ = (w.write_all(&hdr).await?, w.write_all(&payload).await?);
  }
  Ok(w.flush().await?)
}
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<Option<IpcMessage>, IpcError> {
  let (mut hdr, mut filled) = ([0u8; FRAME_HEADER_LEN], 0);
  while filled < FRAME_HEADER_LEN {
    let n = r.read(&mut hdr[filled..]).await?;
    let false = n == 0 else { return if filled == 0 { Ok(None) } else { Err(IpcError::TruncatedFrame { expected: FRAME_HEADER_LEN, actual: filled }) } };
    filled += n;
  }
  let len = u32::from_be_bytes(hdr) as usize;
  check_len(len, max)?;
  let mut payload = vec![0u8; len];
  r.read_exact(&mut payload).await.map_err(|e| if e.kind() == std::io::ErrorKind::UnexpectedEof { IpcError::TruncatedFrame { expected: len, actual: 0 } } else { IpcError::Io(e) })?;
  Ok(Some(decode_postcard(&payload).map_err(|e| IpcError::Decode(e.to_string()))?))
}
impl SupervisorPolicy {
  pub fn new(config: DaemonConfig) -> Self {
    Self { config, crash_timestamps: VecDeque::new() }
  }
  pub fn crash_count(&self) -> usize {
    self.crash_timestamps.len()
  }
  pub fn evaluate_exit(&mut self, s: WorkerExitStatus, now_ms: u64) -> ExitDecision {
    let auto = self.config.enabled && self.config.auto_restart;
    let code_or = |nz: bool| match s.code.or_else(|| s.signal.map(SignalKind::exit_code)).unwrap_or(1) {
      0 if nz => 1,
      c => c,
    };
    let stop_reason = match () {
      _ if !s.started => Some("worker exited before sending Start".into()),
      _ if s.exiting => Some("worker exited during graceful shutdown".into()),
      _ if s.code == Some(0) => Some("worker exited cleanly (0)".into()),
      _ if s.code == Some(EXIT_CODE_FATAL) => Some("worker requested fatal stop (52)".into()),
      _ if s.signal.is_some_and(|sig| !s.heartbeat_timed_out || (sig == SignalKind::SigKill && !auto)) => s.signal.map(|sig| format!("worker terminated by {sig}")),
      _ if s.code != Some(EXIT_CODE_RELOAD) && !auto => Some(format!("worker exited with code {}", s.code.unwrap_or(1))),
      _ => None,
    };
    let None = stop_reason else { return ExitDecision::Stop { exit_code: code_or(false), reason: stop_reason.unwrap_or_default() } };
    s.uptime_ms.is_some_and(|u| u >= self.config.stability_threshold_ms).then(|| self.crash_timestamps.clear());
    let false = s.code == Some(EXIT_CODE_RELOAD) else { return ExitDecision::RestartImmediate };
    let win = self.config.crash_window_ms;
    while self.crash_timestamps.front().is_some_and(|&t| now_ms.saturating_sub(t) > win) {
      self.crash_timestamps.pop_front();
    }
    self.crash_timestamps.push_back(now_ms);
    let n = self.crash_timestamps.len();
    let false = n > self.config.max_restarts else {
      return ExitDecision::Stop { exit_code: code_or(true), reason: format!("daemon: crashed {n} times within {win}ms (limit: {})", self.config.max_restarts) };
    };
    let max_d = self.config.max_restart_delay_ms.max(self.config.restart_delay_ms) as f64;
    let raw = (self.config.restart_delay_ms as f64) * self.config.backoff_multiplier.max(1.0).powi(n.saturating_sub(1) as i32);
    let delay_ms = if !raw.is_finite() || raw >= max_d { max_d as u64 } else { raw.max(0.0).round() as u64 };
    if delay_ms == 0 { ExitDecision::RestartImmediate } else { ExitDecision::RestartAfter { delay_ms } }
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
pub fn create_private_socket_dir() -> std::io::Result<PathBuf> {
  let (base, pid) = (std::env::temp_dir(), std::process::id());
  for _ in 0..16 {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| std::io::Error::other(format!("getrandom failed: {e}")))?;
    let dir = base.join(format!("cordis-ipc-{pid}-{}", cordis_integrity::codec::encode_hex_lower(&rnd)));
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    match b.create(&dir) {
      Ok(()) => return Ok(dir),
      Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
      Err(e) => return Err(e),
    }
  }
  Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "failed to create unique private socket directory"))
}
impl Supervisor {
  pub fn new(config: WorkerConfig, launch_spec: WorkerLaunchSpec) -> Self {
    Self { config, launch_spec, max_frame_size: DEFAULT_MAX_FRAME_SIZE, startup_timeout: Duration::from_secs(30), ipc_write_timeout: Duration::from_secs(10) }
  }
  pub fn with_startup_timeout(mut self, timeout: Duration) -> Self {
    (self.startup_timeout = timeout.max(Duration::from_millis(1)), self).1
  }
  pub fn with_ipc_write_timeout(mut self, timeout: Duration) -> Self {
    (self.ipc_write_timeout = timeout.max(Duration::from_millis(1)), self).1
  }
  async fn write_ipc(&self, stream: &mut tokio::net::UnixStream, msg: &IpcMessage) -> Result<(), IpcError> {
    tokio::time::timeout(self.ipc_write_timeout, write_frame(stream, msg, self.max_frame_size))
      .await
      .map_err(|_| IpcError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "IPC write timed out")))?
  }
  pub async fn run(self) -> Result<SupervisorOutcome, IpcError> {
    let mut signals = ShutdownSignals::new()?;
    let (sock_dir, expected_uid) = crate::blocking(
      || -> Result<(PathBuf, u32), IpcError> {
        let dir = create_private_socket_dir()?;
        #[cfg(unix)]
        let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&dir)?);
        #[cfg(not(unix))]
        let uid = 0u32;
        Ok((dir, uid))
      },
      |e| IpcError::Io(std::io::Error::other(format!("socket dir task failed: {e}"))),
    )
    .await?;
    let (sock_path, mut sock_dir_guard) = (sock_dir.join("worker.sock"), SocketDirGuard(Some(sock_dir)));
    #[cfg(not(unix))]
    let _ = expected_uid;
    let (mut policy, mut shared, mut restarts) = (SupervisorPolicy::new(self.config.daemon.clone()), SharedState { start_time_ms: now_epoch_ms(), entries: Default::default() }, 0usize);
    let outcome = loop {
      let (listener, sock_cleanup) = bind_unix_listener_guarded(&sock_path)?;
      let mut cmd = Command::new(&self.launch_spec.program);
      cmd.args(&self.launch_spec.pre_args).arg(WORKER_IPC_FLAG).arg(&sock_path).stdin(Stdio::null());
      self.launch_spec.extra_env.iter().for_each(|(k, v)| if is_dangerous_env_key(k) { eprintln!("cordis warning: supervisor skipping dangerous env key `{k}`") } else { _ = cmd.env(k, v) });
      let mut child = cmd.spawn()?;
      let (mut started, mut started_at, mut exiting, mut exit_timeout_ms) = (false, None::<Instant>, false, self.config.daemon.exit_timeout_ms);
      let initial_hb = self.config.daemon.heartbeat_timeout_ms.filter(|&ms| ms > 0).map(Duration::from_millis);
      let (mut heartbeat_timeout, mut heartbeat_deadline, mut heartbeat_timed_out) =
        (initial_hb, Some(tokio::time::Instant::now() + initial_hb.map_or(self.startup_timeout, |hb| hb.min(self.startup_timeout))), false);
      let (mut startup_signal, mut ipc_error) = (None::<SignalKind>, false);
      let accepted = tokio::select! {
        res = listener.accept() => Some(res?),
        _ = tokio::time::sleep(self.startup_timeout) => {
          eprintln!("cordis supervisor ipc error: worker did not connect within {}ms", self.startup_timeout.as_millis());
          (ipc_error = true, _ = child.start_kill(), None).2
        }
        _ = child.wait() => None,
        sig = signals.recv() => { (exiting, startup_signal) = (true, Some(sig)); _ = child.start_kill(); None }
      };
      drop(listener);
      drop(sock_cleanup);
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
        let boot_res = match peer_err {
          Some(msg) => Err(msg),
          None => self.write_ipc(&mut stream, &IpcMessage::ConfigBootstrap(ConfigBootstrap { config: self.config.clone(), shared: shared.clone() })).await.map_err(|e| e.to_string()),
        };
        if let Err(msg) = boot_res {
          eprintln!("cordis supervisor ipc error: {msg}");
          _ = (ipc_error = true, _ = child.start_kill());
        } else {
          loop {
            tokio::select! {
              frame = read_frame(&mut stream, self.max_frame_size) => match frame {
                Ok(Some(IpcMessage::Start(s))) => {
                  (started, started_at, exit_timeout_ms) = (true, Some(Instant::now()), s.daemon.exit_timeout_ms);
                  heartbeat_timeout = s.daemon.heartbeat_timeout_ms.filter(|&ms| ms > 0).map(Duration::from_millis);
                  (heartbeat_deadline, policy.config) = (heartbeat_timeout.map(|d| tokio::time::Instant::now() + d), s.daemon);
                }
                Ok(Some(IpcMessage::Shared(st))) => shared = st,
                Ok(Some(IpcMessage::Heartbeat(_))) => if let Some(d) = heartbeat_timeout { heartbeat_deadline = Some(tokio::time::Instant::now() + d); },
                Ok(Some(IpcMessage::Exit(_))) => { exiting = true; break; }
                Ok(Some(IpcMessage::ConfigBootstrap(_)) | None) => break,
                Err(err) => { eprintln!("cordis supervisor ipc error: {err}"); ipc_error = true; break; }
              },
              _ = async { match heartbeat_deadline { Some(d) => tokio::time::sleep_until(d).await, None => std::future::pending::<()>().await } } => {
                _ = (heartbeat_timed_out = true, _ = child.start_kill());
                break;
              }
              sig = signals.recv() => {
                exiting = true;
                _ = self.write_ipc(&mut stream, &IpcMessage::Exit(ExitPayload { signal: Some(sig), reason: None })).await;
                break;
              }
            }
          }
        }
      }
      let mut ipc_killed = false;
      let reap = (exiting && exit_timeout_ms > 0).then(|| (Duration::from_millis(exit_timeout_ms), false)).or_else(|| ipc_error.then_some((Duration::from_millis(250), true)));
      let status = if let Some((dur, _)) = reap
        && let Ok(res) = tokio::time::timeout(dur, child.wait()).await
      {
        res?
      } else {
        reap.into_iter().for_each(|(_, mark_ipc)| _ = (ipc_killed |= mark_ipc, _ = child.start_kill()));
        child.wait().await?
      };
      if let Some(sig) = startup_signal {
        break SupervisorOutcome { exit_code: sig.exit_code(), restarts, stop_reason: format!("supervisor received {sig} during startup") };
      }
      let exit_status = WorkerExitStatus {
        code: if ipc_error && status.code() == Some(0) { Some(1) } else { status.code() },
        signal: exit_status_signal(status),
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
    if let Some(dir) = sock_dir_guard.0.take() {
      _ = tokio::task::spawn_blocking(move || _ = std::fs::remove_dir_all(&dir)).await;
    }
    Ok(outcome)
  }
}
#[cfg(unix)]
fn exit_status_signal(status: std::process::ExitStatus) -> Option<SignalKind> {
  use {SignalKind::*, std::os::unix::process::ExitStatusExt};
  const IS_BSD: bool = cfg!(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"));
  const MAP: &[(i32, SignalKind)] =
    &[(1, SigHup), (2, SigInt), (4, SigIll), (6, SigAbrt), (8, SigFpe), (9, SigKill), (11, SigSegv), (15, SigTerm), (if IS_BSD { 10 } else { 7 }, SigBus), (if IS_BSD { 17 } else { 19 }, SigStop)];
  status.signal().and_then(|n| MAP.iter().find_map(|&(k, v)| (k == n).then_some(v)))
}
#[cfg(not(unix))]
fn exit_status_signal(_status: std::process::ExitStatus) -> Option<SignalKind> {
  None
}
