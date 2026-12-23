//! Unified debounced watch coordinator, native built-in `@cordisjs/*` service registry,
//! Cordis worker runtime, length-prefixed postcard IPC, and supervised daemon loop.

pub(crate) mod supervisor {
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
  pub use native::{ShutdownSignals, Supervisor, WORKER_IPC_FLAG, WorkerLaunchSpec, bind_unix_listener, create_private_socket_dir};
}

#[cfg(not(target_arch = "wasm32"))]
mod runtime_worker {
  //! Unified debounced watch coordinator, native built-in `@cordisjs/*` service registry,
  //! Cordis worker runtime, and supervised IPC worker loop.

  pub mod debouncer {
    //! Bounded O(1) debounced watch coordinator with `max_wait` cap, overflow tracking,
    //! and shared `tokio::select!` channel loop.

    use std::collections::HashSet;
    use std::future::Future;
    use std::hash::Hash;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    pub const DEFAULT_WATCH_MAX_PENDING: usize = 256;

    /// Result of draining a ready batch from [`WatchDebouncer`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct WatchBatch<T> {
      pub items: Vec<T>,
      pub overflowed: bool,
    }

    /// Generic bounded debounced watch coordinator shared by `cordis dev`,
    /// worker env hot-reload, and `WasmHmr`.
    #[derive(Debug)]
    pub struct WatchDebouncer<T: Eq + Hash> {
      window: Duration,
      max_wait: Duration,
      max_pending: usize,
      pending: HashSet<T>,
      first_event_at: Option<Instant>,
      deadline: Option<Instant>,
      overflowed: bool,
    }

    impl<T: Eq + Hash> WatchDebouncer<T> {
      pub fn new(window: Duration) -> Self {
        Self::with_limits(window, window.saturating_mul(4), DEFAULT_WATCH_MAX_PENDING)
      }

      pub fn with_limits(window: Duration, max_wait: Duration, max_pending: usize) -> Self {
        Self { window, max_wait: max_wait.max(window), max_pending, pending: HashSet::new(), first_event_at: None, deadline: None, overflowed: false }
      }

      pub fn push(&mut self, item: T, now: Instant) {
        let first = *self.first_event_at.get_or_insert(now);
        if !self.pending.contains(&item) {
          if self.pending.len() >= self.max_pending {
            self.overflowed = true;
          } else {
            self.pending.insert(item);
          }
        }
        self.update_deadline(first, now);
      }

      pub fn mark_overflow(&mut self, now: Instant) {
        let first = *self.first_event_at.get_or_insert(now);
        self.overflowed = true;
        self.update_deadline(first, now);
      }

      pub fn deadline(&self) -> Option<Instant> {
        self.deadline
      }

      pub fn pending_len(&self) -> usize {
        self.pending.len()
      }

      pub fn is_overflowed(&self) -> bool {
        self.overflowed
      }

      pub fn drain_ready(&mut self, now: Instant) -> Option<WatchBatch<T>> {
        if now < self.deadline? {
          return None;
        }
        self.deadline = None;
        self.first_event_at = None;
        let overflowed = std::mem::take(&mut self.overflowed);
        Some(WatchBatch { items: self.pending.drain().collect(), overflowed })
      }

      fn update_deadline(&mut self, first: Instant, now: Instant) {
        let sliding = now + self.window;
        let capped = first + self.max_wait;
        self.deadline = Some(sliding.min(capped));
      }
    }

    /// Shared debounced `tokio::select!` watch loop used by `builder`, `worker`, and `hmr`.
    ///
    /// Invokes `on_batch` for each debounced [`WatchBatch`]. Returning `false` from `on_batch`
    /// or closing `rx` exits the loop cleanly.
    pub async fn run_debounced_channel_loop<T, F, Fut>(mut rx: tokio::sync::mpsc::Receiver<T>, overflow: Arc<AtomicBool>, mut deb: WatchDebouncer<T>, mut on_batch: F)
    where
      T: Eq + Hash,
      F: FnMut(WatchBatch<T>) -> Fut,
      Fut: Future<Output = bool>,
    {
      loop {
        tokio::select! {
          biased;
          _ = async {
            if let Some(dl) = deb.deadline() {
              tokio::time::sleep_until(dl.into()).await;
            } else {
              std::future::pending::<()>().await;
            }
          } => {
            let now = Instant::now();
            if overflow.swap(false, Ordering::AcqRel) {
              deb.mark_overflow(now);
            }
            if let Some(mut batch) = deb.drain_ready(now) {
              if overflow.swap(false, Ordering::AcqRel) {
                batch.overflowed = true;
              }
              if !on_batch(batch).await {
                break;
              }
            }
          }
          maybe_item = rx.recv() => {
            match maybe_item {
              Some(item) => {
                let now = Instant::now();
                deb.push(item, now);
                if overflow.swap(false, Ordering::AcqRel) {
                  deb.mark_overflow(now);
                }
              }
              None => break,
            }
          }
        }
      }
    }
  }

  #[cfg(feature = "builder")]
  pub use debouncer::WatchDebouncer;

  #[cfg(feature = "runtime")]
  pub mod builtin_registry {
    //! Native built-in `@cordisjs/*` service registry, unified `serde::Deserialize` config
    //! decoding over `cordis_spec::ConfigValue` (`snake_case` + `camelCase`), and WASM RPC bridges.

    use std::collections::{BTreeMap, HashMap, HashSet};
    #[cfg(feature = "server")]
    use std::future::Future;
    #[cfg(feature = "server")]
    use std::path::Path;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, RwLock};

    use crate::env::{EnvConfig, FsFileReader, load_env_with_config};
    use crate::include::ComponentMap;
    use crate::wasm_bridges;
    #[cfg(feature = "http")]
    use cordis_core::lock::write;
    use cordis_core::lock::{lock, read};
    use cordis_core::{Component, Context, CoreError, Disposable, EffectOutput, FiberState};
    use cordis_fs::Fs;
    use cordis_logger::{LogValue, Logger};
    use cordis_package_wasm as wasm;
    use cordis_spec::ConfigValue;
    #[cfg(feature = "template")]
    use serde::Deserialize;

    #[cfg(feature = "http")]
    use cordis_http::{Http, HttpConfig};

    #[cfg(feature = "server")]
    pub const WASM_HTTP_BRIDGE_SERVICE: &str = "std:wasm-http-bridge";
    #[cfg(feature = "ssr")]
    pub const SSR_BRIDGE_SERVICE: &str = "std:ssr-bridge";
    pub type LiveEnvMap = Arc<RwLock<Arc<BTreeMap<String, String>>>>;

    struct EnvReloadEntry {
      ctx: Context,
      config: EnvConfig,
      reader_dir: PathBuf,
      process_env: BTreeMap<String, String>,
      disposable: Option<Disposable>,
    }

    /// Tracks active `@cordisjs/env` fibers so watch-mode `.env` hot reloads can refresh `std:env`.
    #[derive(Clone, Default)]
    pub struct EnvReloadRegistry {
      entries: Arc<Mutex<HashMap<u64, EnvReloadEntry>>>,
      next_id: Arc<AtomicU64>,
    }

    impl EnvReloadRegistry {
      pub fn new() -> Self {
        Self { entries: Arc::new(Mutex::new(HashMap::new())), next_id: Arc::new(AtomicU64::new(1)) }
      }

      pub fn register(&self, ctx: Context, config: EnvConfig, reader_dir: PathBuf, process_env: BTreeMap<String, String>, disposable: Disposable) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut entries = lock(&self.entries);
        entries.insert(id, EnvReloadEntry { ctx, config, reader_dir, process_env, disposable: Some(disposable) });
        id
      }

      pub fn unregister(&self, id: u64) {
        let mut entries = lock(&self.entries);
        entries.remove(&id);
      }

      /// Reloads all active `@cordisjs/env` fibers, replacing each fiber's `std:env` registration.
      pub async fn reload_all(&self) {
        struct ReloadSnapshot {
          id: u64,
          ctx: Context,
          config: EnvConfig,
          reader_dir: PathBuf,
          process_env: BTreeMap<String, String>,
        }
        let snapshot: Vec<ReloadSnapshot> = {
          let mut entries = lock(&self.entries);
          entries.retain(|_, e| !matches!(e.ctx.fiber().state(), FiberState::Disposed | FiberState::Unloading | FiberState::Failed));
          entries.iter().map(|(&id, e)| ReloadSnapshot { id, ctx: e.ctx.clone(), config: e.config.clone(), reader_dir: e.reader_dir.clone(), process_env: e.process_env.clone() }).collect()
        };

        for item in snapshot {
          let ReloadSnapshot { id, ctx, config, reader_dir, process_env } = item;
          if matches!(ctx.fiber().state(), FiberState::Disposed | FiberState::Unloading | FiberState::Failed) {
            self.unregister(id);
            continue;
          }
          let reader = FsFileReader::new(reader_dir);
          let Ok(loaded) = load_env_with_config(&reader, &process_env, &config) else {
            continue;
          };
          let prior = {
            let mut entries = lock(&self.entries);
            let Some(entry) = entries.get_mut(&id) else {
              continue;
            };
            entry.disposable.take()
          };
          if let Some(old) = prior {
            let _ = old.dispose().await;
          }
          if let Ok(new_disp) = ctx.provide_named("std:env", Arc::new(loaded)) {
            let orphaned = {
              let mut entries = lock(&self.entries);
              if let Some(entry) = entries.get_mut(&id) {
                entry.disposable = Some(new_disp);
                None
              } else {
                Some(new_disp)
              }
            };
            if let Some(d) = orphaned {
              let _ = d.dispose().await;
            }
          }
        }
      }
    }

    fn ce(ctx: &str, e: impl std::fmt::Display) -> CoreError {
      CoreError::custom(format!("{ctx}: {e}"))
    }
    fn pn<T: Send + Sync + 'static>(ctx: &Context, k: &str, v: T) -> Result<(), CoreError> {
      ctx.provide_named(k, Arc::new(v)).map(|_| ())
    }
    fn decode_cv<T: Default + serde::de::DeserializeOwned>(v: &ConfigValue) -> Result<T, String> {
      if matches!(v, ConfigValue::Null) { Ok(T::default()) } else { crate::config::extract_config::<T>(v).map_err(|e| e.to_string()) }
    }

    #[cfg(feature = "server")]
    pub fn parse_server_config_value(v: &ConfigValue, _: Option<&Path>) -> Result<cordis_server::ServerConfig, String> {
      decode_cv(v)
    }
    #[cfg(feature = "http")]
    pub fn parse_http_config_value(v: &ConfigValue) -> Result<HttpConfig, String> {
      decode_cv(v)
    }
    pub fn parse_env_config_value(v: &ConfigValue) -> Result<EnvConfig, String> {
      decode_cv(v)
    }
    #[cfg(feature = "template")]
    pub fn parse_template_config_value(v: &ConfigValue) -> Result<cordis_template::TemplateConfig, String> {
      #[derive(Default, Deserialize)]
      #[serde(default)]
      struct Dto {
        max_fuel: Option<u64>,
        max_depth: Option<usize>,
        max_loop_iterations: Option<usize>,
        max_allocations: Option<usize>,
        max_artifacts: Option<usize>,
      }
      let d: Dto = decode_cv(v)?;
      let mut cfg = cordis_template::TemplateConfig::default();
      let l = &mut cfg.limits;
      l.max_fuel = d.max_fuel.unwrap_or(l.max_fuel);
      l.max_depth = d.max_depth.unwrap_or(l.max_depth);
      l.max_loop_iterations = d.max_loop_iterations.unwrap_or(l.max_loop_iterations);
      l.max_allocations = d.max_allocations.unwrap_or(l.max_allocations);
      cfg.max_artifacts = d.max_artifacts.unwrap_or(cfg.max_artifacts);
      Ok(cfg)
    }

    pub fn validate_builtin_service_config(name: &str, cfg: &ConfigValue) -> Result<(), String> {
      if let Some(cap) = crate::config::builtin_service_feature(name)
        && !cap.enabled
      {
        return Err(format!("feature_disabled: built-in service `{name}` is not enabled in this build; rebuild with `--features {}` or `--features full-services`", cap.feature));
      }
      match name {
        "@cordisjs/env" => parse_env_config_value(cfg).map(|_| ()),
        #[cfg(feature = "server")]
        "@cordisjs/server" => parse_server_config_value(cfg, None).map(|_| ()),
        #[cfg(feature = "http")]
        "@cordisjs/http" => parse_http_config_value(cfg).map(|_| ()),
        #[cfg(feature = "template")]
        "@cordisjs/template" => parse_template_config_value(cfg).map(|_| ()),
        _ => Ok(()),
      }
    }

    #[cfg(feature = "http")]
    type BridgeSlot = (Option<(u64, Arc<wasm::WasmRpcService>)>, Option<Arc<wasm::WasmRpcService>>);

    #[cfg(feature = "http")]
    #[derive(Clone, Default)]
    pub struct LateBindingHttpBridge {
      inner: Arc<RwLock<BridgeSlot>>,
      next_id: Arc<AtomicU64>,
    }

    #[cfg(feature = "http")]
    impl LateBindingHttpBridge {
      pub fn new() -> Self {
        Self { inner: Arc::default(), next_id: Arc::new(AtomicU64::new(1)) }
      }
      fn w(&self) -> std::sync::RwLockWriteGuard<'_, BridgeSlot> {
        write(&self.inner)
      }
      pub fn set_fallback(&self, s: Arc<wasm::WasmRpcService>) {
        self.w().1 = Some(s);
      }
      pub fn set_active(&self, s: Arc<wasm::WasmRpcService>) -> u64 {
        let g = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.w().0 = Some((g, s));
        g
      }
      pub fn clear_active_if(&self, id: u64) -> bool {
        let mut g = self.w();
        let hit = g.0.as_ref().is_some_and(|(x, _)| *x == id);
        if hit {
          g.0 = None;
        }
        hit
      }
      pub fn clear_all(&self) {
        *self.w() = (None, None);
      }
      pub fn as_rpc_service(&self) -> wasm::WasmRpcService {
        let inner = Arc::clone(&self.inner);
        wasm::WasmRpcService::new_with_context(wasm::SERVICE_HTTP, move |caller, method, payload| {
          let target = {
            let g = read(&inner);
            g.0.as_ref().map(|(_, s)| Arc::clone(s)).or_else(|| g.1.clone())
          };
          let (caller, method) = (caller.clone(), method.to_owned());
          Box::pin(async move {
            match target {
              Some(s) => s.call_with_context(&caller, &method, payload).await,
              None => Err("http service is not currently active".into()),
            }
          })
        })
      }
    }

    pub struct RegisteredWasmBridges {
      pub live_env: LiveEnvMap,
      pub kv: wasm_bridges::KvStore,
      pub variables: wasm_bridges::VariablesStore,
      pub route_registry: wasm_bridges::ServerRouteRegistry,
      #[cfg(feature = "http")]
      pub http_bridge: LateBindingHttpBridge,
    }
    impl RegisteredWasmBridges {
      pub fn dispose(&self) {
        #[cfg(feature = "server")]
        self.route_registry.detach_http_bridge();
        #[cfg(feature = "http")]
        self.http_bridge.clear_all();
      }
    }

    pub fn register_wasm_rpc_bridges(
      ctx: &Context, logger: &Logger, env_allow: &[String], initial_env: Option<Arc<BTreeMap<String, String>>>, allow_loopback_http: bool,
    ) -> Result<RegisteredWasmBridges, CoreError> {
      let allow: HashSet<String> = env_allow.iter().map(|k| k.trim()).filter(|k| !k.is_empty()).map(ToOwned::to_owned).collect();
      let var_allow = allow.clone();
      let live_env: LiveEnvMap = Arc::new(RwLock::new(initial_env.unwrap_or_else(|| Arc::new(std::env::vars().collect()))));
      let (kv, ev, route_registry) = (wasm_bridges::KvStore::new(), Arc::clone(&live_env), wasm_bridges::ServerRouteRegistry::new());
      let variables = wasm_bridges::VariablesStore::new().with_provider(move |_, k| var_allow.contains(k).then(|| read(&ev).get(k).cloned()).flatten());

      let lt = logger.clone();
      pn(
        ctx,
        wasm::SERVICE_LOGGER,
        wasm_bridges::logger_rpc_service_with_sink(move |e| {
          let mut ch = if e.fields.is_empty() { lt.clone() } else { lt.child(e.fields.into_iter().map(|(k, v)| (k, LogValue::String(v)))) };
          if !e.target.trim().is_empty() {
            ch.name = e.target.trim().to_owned();
          }
          let args = vec![e.message.into()];
          match e.level {
            wasm::LogRpcLevel::Error => ch.error(args),
            wasm::LogRpcLevel::Warn => ch.warn(args),
            wasm::LogRpcLevel::Info => ch.info(args),
            wasm::LogRpcLevel::Debug => ch.debug(args),
          }
        }),
      )?;
      let er = Arc::clone(&live_env);
      let env_svc = wasm_bridges::env_rpc_service_with_keys(allow, move |k| read(&er).get(k).cloned());
      pn(ctx, wasm::SERVICE_ENV, env_svc)?;
      pn(ctx, wasm::SERVICE_KV, wasm_bridges::kv_rpc_service(kv.clone()))?;
      pn(ctx, wasm::SERVICE_VARIABLES, wasm_bridges::variables_rpc_service(variables.clone()))?;
      #[cfg(feature = "server")]
      pn(ctx, wasm::SERVICE_SERVER, wasm_bridges::server_rpc_service(route_registry.clone()))?;
      #[cfg(feature = "timer")]
      pn(ctx, wasm::SERVICE_TIMER, wasm_bridges::timer_rpc_service(ctx.clone()))?;
      #[cfg(feature = "http")]
      let http_bridge = {
        let bridge = LateBindingHttpBridge::new();
        if let Ok(fb) = Http::register(ctx, HttpConfig::default()) {
          let pol = wasm_bridges::WasmHttpPolicy::default().with_allow_loopback(allow_loopback_http);
          bridge.set_fallback(Arc::new(wasm_bridges::http_client_rpc_service_with_policy(Arc::new(fb), pol)));
        }
        pn(ctx, wasm::SERVICE_HTTP, bridge.as_rpc_service())?;
        bridge
      };
      #[cfg(not(feature = "http"))]
      let _ = allow_loopback_http;

      Ok(RegisteredWasmBridges {
        live_env,
        kv,
        variables,
        route_registry,
        #[cfg(feature = "http")]
        http_bridge,
      })
    }

    fn reg_sync<F>(map: &ComponentMap, name: &'static str, f: F)
    where
      F: Fn(Context, Arc<ConfigValue>) -> Result<EffectOutput, CoreError> + Send + Sync + 'static,
    {
      map.register(name, Component::with_config::<ConfigValue, _>(f).with_name(name));
    }

    #[cfg(feature = "server")]
    fn reg_async<F, Fut>(map: &ComponentMap, name: &'static str, f: F)
    where
      F: Fn(Context, Arc<ConfigValue>) -> Fut + Send + Sync + 'static,
      Fut: Future<Output = Result<EffectOutput, CoreError>> + Send + 'static,
    {
      let f = Arc::new(f);
      map.register(
        name,
        Component::from_executor(Arc::new(move |ctx, raw| {
          let f = Arc::clone(&f);
          Box::pin(async move {
            let d = raw.downcast::<ConfigValue>().map_err(|_| CoreError::custom(format!("{name} config mismatch")))?;
            f(ctx, d).await
          })
        }))
        .with_name(name),
      );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_builtin_components(
      map: &ComponentMap, fs: Fs, logger: Logger, base_dir: Option<PathBuf>, env_map: Option<Arc<BTreeMap<String, String>>>, route_registry: wasm_bridges::ServerRouteRegistry,
      allow_loopback_http: bool, #[cfg(feature = "http")] http_bridge: Option<LateBindingHttpBridge>,
    ) {
      register_builtin_components_with_wasm_loader(
        map, fs, logger, base_dir, env_map, route_registry, allow_loopback_http, None, None, #[cfg(feature = "http")]
        http_bridge,
      );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_builtin_components_with_wasm_loader(
      map: &ComponentMap, fs: Fs, logger: Logger, base_dir: Option<PathBuf>, env_map: Option<Arc<BTreeMap<String, String>>>, route_registry: wasm_bridges::ServerRouteRegistry,
      allow_loopback_http: bool, wasm_loader: Option<wasm::WasmPluginLoader>, env_reload: Option<EnvReloadRegistry>, #[cfg(feature = "http")] http_bridge: Option<LateBindingHttpBridge>,
    ) {
      let (bd, em) = (base_dir.clone(), env_map.clone());
      reg_sync(map, "@cordisjs/env", move |ctx, decl| {
        let cfg = parse_env_config_value(&decl).map_err(|e| ce("@cordisjs/env config", e))?;
        let reader_dir = bd.clone().unwrap_or_else(|| PathBuf::from("."));
        let reader = FsFileReader::new(reader_dir.clone());
        let penv = em.as_ref().map_or_else(|| std::env::vars().collect(), |m| (**m).clone());
        let loaded = load_env_with_config(&reader, &penv, &cfg).map_err(|e| ce("@cordisjs/env", e))?;
        let disp = ctx.provide_named("std:env", Arc::new(loaded))?;
        if let Some(ref reg) = env_reload {
          let id = reg.register(ctx.clone(), cfg, reader_dir, penv, disp);
          let reg_c = reg.clone();
          return Ok(EffectOutput::sync(move || {
            reg_c.unregister(id);
            Ok(())
          }));
        }
        Ok(EffectOutput::None)
      });
      reg_sync(map, "@cordisjs/fs", move |ctx, _| {
        ctx.provide(Arc::new(fs.clone()))?;
        Ok(EffectOutput::None)
      });
      reg_sync(map, "@cordisjs/logger", move |ctx, _| {
        pn(&ctx, "std:logger", logger.clone())?;
        Ok(EffectOutput::None)
      });

      #[cfg(feature = "server")]
      {
        let (bd, rr) = (base_dir.clone(), route_registry);
        reg_async(map, "@cordisjs/server", move |ctx, decl| {
          let (bd, rr) = (bd.clone(), rr.clone());
          async move {
            let cfg = parse_server_config_value(&decl, bd.as_deref()).map_err(|e| ce("@cordisjs/server config", e))?;
            let srv = cordis_server::Server::start(&ctx, cfg).await.map_err(|e| ce("@cordisjs/server", e))?;
            let br = Arc::new(wasm_bridges::WasmHttpBridge::new(srv));
            ctx.provide_named(WASM_HTTP_BRIDGE_SERVICE, Arc::clone(&br))?;
            let id = rr.attach_http_bridge((*br).clone()).map_err(|e| ce("@cordisjs/server attach", e))?;
            Ok(EffectOutput::sync(move || {
              rr.detach_http_bridge_if(id);
              Ok(())
            }))
          }
        });
      }
      #[cfg(not(feature = "server"))]
      let _ = route_registry;

      #[cfg(feature = "http")]
      reg_sync(map, "@cordisjs/http", move |ctx, decl| {
        let cfg = parse_http_config_value(&decl).map_err(|e| ce("@cordisjs/http config", e))?;
        let http = Http::register(&ctx, cfg)?;
        if let Some(ref bridge) = http_bridge {
          let pol = wasm_bridges::WasmHttpPolicy::default().with_allow_loopback(allow_loopback_http);
          let rpc = Arc::new(wasm_bridges::http_client_rpc_service_with_policy(Arc::new(http), pol));
          let (gid, b) = (bridge.set_active(rpc), bridge.clone());
          return Ok(EffectOutput::sync(move || {
            b.clear_active_if(gid);
            Ok(())
          }));
        }
        Ok(EffectOutput::None)
      });
      #[cfg(not(feature = "http"))]
      let _ = allow_loopback_http;

      #[cfg(feature = "timer")]
      reg_sync(map, "@cordisjs/timer", |ctx, _| {
        ctx.provide(Arc::new(cordis_timer::TimerService::for_context(&ctx)))?;
        Ok(EffectOutput::None)
      });

      #[cfg(feature = "ssr")]
      reg_sync(map, "@cordisjs/ssr", |ctx, _| {
        let br = wasm_bridges::SsrBridge::new();
        let mut head = cordis_ssr::RenderHead::new();
        let hook_br = br.clone();
        head.register_async_fn(move |info| {
          let br = hook_br.clone();
          let (path, title) = (info.path.clone(), info.title.clone());
          async move { br.collect_head_elements(&path, &title).await.into_iter().map(cordis_ssr::IntoHtml::into_html).collect() }
        });
        pn(&ctx, "std:ssr", head)?;
        pn(&ctx, SSR_BRIDGE_SERVICE, br.clone())?;
        pn(&ctx, wasm::SERVICE_SSR, wasm_bridges::ssr_rpc_service(br))?;
        Ok(EffectOutput::None)
      });

      #[cfg(feature = "template")]
      reg_sync(map, "@cordisjs/template", |ctx, decl| {
        let cfg = parse_template_config_value(&decl).map_err(|e| ce("@cordisjs/template config", e))?;
        ctx.provide(Arc::new(cordis_template::TemplateService::with_config(cfg)))?;
        Ok(EffectOutput::None)
      });

      #[cfg(feature = "hmr")]
      {
        let hmr_loader = wasm_loader;
        reg_sync(map, "@cordisjs/hmr", move |ctx, _| {
          let loader = match &hmr_loader {
            Some(l) => l.clone(),
            None => wasm::WasmPluginLoader::new(wasm::WasmResourceLimits::default()).map_err(|e| ce("@cordisjs/hmr", e))?,
          };
          let hmr = crate::builder::hmr::WasmHmr::new(ctx.clone(), loader, crate::builder::hmr::HmrConfig::default());
          let h = hmr.clone();
          pn(&ctx, "std:hmr", hmr)?;
          Ok(EffectOutput::sync(move || {
            h.dispose();
            Ok(())
          }))
        });
      }
      #[cfg(not(feature = "hmr"))]
      let _ = wasm_loader;
    }
  }

  #[cfg(feature = "runtime")]
  mod runtime {
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::fmt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use cordis_core::Context;
    use cordis_fs::{Fs, LocalFs, MountGuard, WatchFilter, WatchOptions, Watcher};
    use cordis_integrity::{IntegrityLedger, MlDsa65PublicKey};
    use cordis_logger::{ConsoleExporter, ExporterConfig, FileExporter, FileExporterConfig, Logger, LoggerService, RotationPolicy};
    use cordis_package_wasm::{WasmPluginLoader, WasmPluginManifest, WasmResourceLimits, WasmTrustPolicy, WasmTrustStore};
    use cordis_spec::ConfigValue;
    use tokio::net::UnixStream;
    use tokio::sync::mpsc;
    use tokio::task::JoinHandle;
    use url::Url;

    use super::builtin_registry::{EnvReloadRegistry, LiveEnvMap, RegisteredWasmBridges, register_builtin_components_with_wasm_loader, register_wasm_rpc_bridges};
    use super::debouncer::{WatchDebouncer, run_debounced_channel_loop};
    use crate::config::{EnvLoadOptions, SignalKind, WorkerConfig, load_wasm_manifest_file};
    use crate::diagnostics::load_trust_store_from_paths;
    use crate::env::io::write_file_atomic;
    use crate::env::loader::{load_cli_env_for_config_with_process_env, resolve_cli_env_files};
    use crate::env::{ConfineError, canonicalize_under_canon_root, has_traversal_or_abs};
    use crate::include::{ComponentMap, Include, IncludeConfig, PatchOptions};
    use crate::worker::supervisor::ShutdownSignals;
    use crate::worker::supervisor::ipc::{
      DEFAULT_MAX_FRAME_SIZE, ExitPayload, HeartbeatPayload, IpcError, IpcMessage, StartPayload,
      async_io::{read_frame, write_frame},
    };

    pub fn now_epoch_ms() -> u64 {
      SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
    }

    pub fn build_logger(config: &WorkerConfig) -> Result<Arc<LoggerService>, StartupError> {
      let svc = LoggerService::new();
      if let Some(ref lvl) = config.log_level {
        svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| lvl.clone()));
      }
      let exp_cfg = config.log_format.map_or_else(ExporterConfig::default, |f| ExporterConfig::default().with_format(f));
      if config.log_format.is_some() {
        if let Some(id) = svc.console_exporter_id() {
          svc.remove_exporter(id);
        }
        svc.register_exporter(Arc::new(ConsoleExporter::with_config(exp_cfg.clone())));
      }
      let rotation = match config.log_rotate.as_deref() {
        Some(spec) => spec.parse::<RotationPolicy>().map_err(StartupError::boot)?,
        None => RotationPolicy::None,
      };
      if config.log_max_files == Some(0) {
        return Err(StartupError::boot("`--log-max-files` must be greater than zero"));
      }
      if config.log_file.as_deref().is_none_or(|f| f.trim().is_empty()) && (config.log_rotate.is_some() || config.log_max_files.is_some()) {
        return Err(StartupError::boot("`--log-rotate` and `--log-max-files` require `--log-file`"));
      }
      if let Some(ref path) = config.log_file {
        let fcfg = FileExporterConfig::new(path).with_exporter_config(exp_cfg).with_rotation(rotation).with_max_files(config.log_max_files);
        let exp = FileExporter::new(fcfg).map_err(|e| StartupError::boot(format!("failed to open log file `{path}`: {e}")))?;
        svc.register_exporter(Arc::new(exp));
      }
      Ok(Arc::new(svc))
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum StartupErrorKind {
      MissingConfig { path: String },
      BootFailed { message: String },
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct StartupError {
      pub kind: StartupErrorKind,
    }
    impl StartupError {
      fn boot(e: impl fmt::Display) -> Self {
        Self { kind: StartupErrorKind::BootFailed { message: e.to_string() } }
      }
    }
    impl fmt::Display for StartupError {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
          StartupErrorKind::MissingConfig { path } => write!(f, "config file not found: {path}"),
          StartupErrorKind::BootFailed { message } => f.write_str(message),
        }
      }
    }
    impl std::error::Error for StartupError {}

    pub fn format_startup_error(prefix: &str, err: &dyn fmt::Display, path: Option<&str>) -> String {
      path.map_or_else(|| format!("{prefix}: {err}"), |p| format!("{prefix} ({p}): {err}"))
    }

    /// Resolves all `.env` file paths that dev/watch mode should monitor, using `resolve_cli_env_files`
    /// so absolute `--env-file` paths are never dropped.
    pub fn resolve_watched_env_paths(config_file_path: &Path, env_options: &EnvLoadOptions, process_env: &BTreeMap<String, String>) -> Vec<PathBuf> {
      if env_options.no_env {
        return Vec::new();
      }
      let Ok(candidates) = resolve_cli_env_files(env_options, process_env) else {
        return Vec::new();
      };
      let dir = config_file_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
      candidates
        .into_iter()
        .map(|c| {
          let p = Path::new(&c);
          if p.is_absolute() { p.to_path_buf() } else { dir.join(p) }
        })
        .collect()
    }

    fn build_cli_wasm_patches(config: &WorkerConfig, base_dir: &Path, cfg_dir: &Path) -> Result<(Vec<PatchOptions>, HashMap<String, WasmPluginManifest>), StartupError> {
      let mut manifests = Vec::with_capacity(config.wasm_manifests.len());
      let mut manifests_by_name: HashMap<String, usize> = HashMap::with_capacity(config.wasm_manifests.len());
      for raw in &config.wasm_manifests {
        let p = Path::new(raw);
        let resolved = if p.is_absolute() { p.to_path_buf() } else { base_dir.join(p) };
        let manifest = load_wasm_manifest_file(&resolved).map_err(StartupError::boot)?;
        if !manifest.name.is_empty() && manifests_by_name.insert(manifest.name.clone(), manifests.len()).is_some() {
          return Err(StartupError::boot(format!("duplicate --wasm-manifest name {:?}", manifest.name)));
        }
        manifests.push(manifest);
      }
      if config.wasm_plugins.is_empty() {
        return Ok((Vec::new(), HashMap::new()));
      }
      let mut used = vec![false; manifests.len()];
      let mut matched_indices: Vec<Option<usize>> = vec![None; config.wasm_plugins.len()];
      for (idx, raw) in config.wasm_plugins.iter().enumerate() {
        let stem = Path::new(raw).file_stem().and_then(|s| s.to_str());
        if let Some(&m_idx) = stem.and_then(|st| manifests_by_name.get(st))
          && !used[m_idx]
        {
          used[m_idx] = true;
          matched_indices[idx] = Some(m_idx);
        }
      }
      if manifests.len() == config.wasm_plugins.len() {
        for (idx, slot) in matched_indices.iter_mut().enumerate() {
          if slot.is_none() && !used[idx] {
            used[idx] = true;
            *slot = Some(idx);
          }
        }
      }
      if let Some(unused_idx) = used.iter().position(|&u| !u) {
        let label = if manifests[unused_idx].name.is_empty() { config.wasm_manifests.get(unused_idx).map(String::as_str).unwrap_or("<unnamed>") } else { manifests[unused_idx].name.as_str() };
        return Err(StartupError::boot(format!("unmatched --wasm-manifest {label:?} does not match any --wasm plugin")));
      }
      let canon_cfg_dir = std::fs::canonicalize(cfg_dir).ok();
      let mut patches = Vec::with_capacity(config.wasm_plugins.len());
      let mut typed_manifests = HashMap::new();
      for (idx, raw) in config.wasm_plugins.iter().enumerate() {
        let specifier = {
          let p = Path::new(raw);
          if p.is_absolute()
            && let Some(cb) = canon_cfg_dir.as_deref()
            && let Ok(cp) = canonicalize_under_canon_root(cb, p, true)
            && let Ok(rel) = cp.strip_prefix(cb)
          {
            rel.to_string_lossy().replace('\\', "/")
          } else {
            raw.clone()
          }
        };
        let matched = matched_indices[idx].map(|m_idx| &manifests[m_idx]);
        let plugin_id = matched.filter(|m| !m.name.is_empty()).map_or_else(|| format!("cli-wasm-{idx}"), |m| m.name.clone());
        let mut fields: Vec<(String, ConfigValue)> = vec![("id".into(), ConfigValue::String(plugin_id.clone())), ("name".into(), ConfigValue::String(specifier))];
        let trimmed_inject = || config.wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty());
        let push_inject = |fields: &mut Vec<(String, ConfigValue)>, mut base: Vec<String>| {
          for svc in trimmed_inject() {
            if !base.iter().any(|x| x == svc) {
              base.push(svc.to_owned());
            }
          }
          if !base.is_empty() {
            fields.push(("inject".into(), ConfigValue::Array(base.into_iter().map(ConfigValue::String).collect())));
          }
        };
        if let Some(m) = matched {
          let mut manifest = m.clone();
          if !config.wasm_inject.is_empty() {
            if manifest.signature.is_some() {
              let mut base: Vec<String> = manifest.inject.iter().cloned().collect();
              base.sort();
              push_inject(&mut fields, base);
            } else {
              manifest.inject.extend(trimmed_inject().map(str::to_owned));
            }
          }
          typed_manifests.insert(plugin_id, manifest);
        } else {
          push_inject(&mut fields, Vec::new());
        }
        patches.push(PatchOptions { insert: Some(vec![ConfigValue::object(fields)]), ..Default::default() });
      }
      Ok((patches, typed_manifests))
    }

    type EnvWatchHandle = (Arc<Watcher>, Box<dyn FnOnce() + Send>);

    /// Read-only handle to a runtime's live reloaded environment map.
    #[derive(Clone)]
    pub struct LiveEnvReader(LiveEnvMap);

    impl LiveEnvReader {
      /// Returns the latest environment snapshot after startup and any `.env` reloads.
      pub fn snapshot(&self) -> Arc<BTreeMap<String, String>> {
        Arc::clone(&cordis_core::lock::read(&self.0))
      }
    }

    pub struct NativeRuntime {
      ctx: Context,
      include: Include,
      loader: WasmPluginLoader,
      bridges: RegisteredWasmBridges,
      env_reload: EnvReloadRegistry,
      logger: Logger,
      ledger_out: Option<PathBuf>,
      _fs_mount: MountGuard,
      watched_env_paths: Vec<PathBuf>,
      env_watches: Vec<EnvWatchHandle>,
      env_watch_task: Option<JoinHandle<()>>,
    }
    impl NativeRuntime {
      pub fn ctx(&self) -> &Context {
        &self.ctx
      }
      pub fn include(&self) -> &Include {
        &self.include
      }
      pub fn wasm_loader(&self) -> &WasmPluginLoader {
        &self.loader
      }
      pub fn watched_env_paths(&self) -> &[PathBuf] {
        &self.watched_env_paths
      }
      pub fn env_watch_count(&self) -> usize {
        self.env_watches.len()
      }
      pub fn env_reload(&self) -> &EnvReloadRegistry {
        &self.env_reload
      }
      /// Returns a read-only handle for reading the latest reloaded environment snapshot.
      pub fn live_env(&self) -> LiveEnvReader {
        LiveEnvReader(Arc::clone(&self.bridges.live_env))
      }
      pub fn ledger_out(&self) -> Option<&Path> {
        self.ledger_out.as_deref()
      }
      fn snapshot_template_ledger(&self) -> Option<IntegrityLedger> {
        #[cfg(feature = "template")]
        {
          let svc =
            self.ctx.get_service::<cordis_template::TemplateService>().or_else(|| self.include.children().into_iter().find_map(|(_, f)| f.ctx().get_service::<cordis_template::TemplateService>()));
          svc.map(|s| cordis_core::lock::read(&s.cache()).ledger().clone())
        }
        #[cfg(not(feature = "template"))]
        {
          None
        }
      }
      fn build_unified_ledger(&self, template_ledger: Option<IntegrityLedger>) -> IntegrityLedger {
        let mut unified = IntegrityLedger::new();
        for src in [Some(self.include.ledger_snapshot()), Some(self.include.wasm_plugins().ledger_snapshot()), Some(self.loader.ledger_snapshot()), template_ledger].into_iter().flatten() {
          for entry in src.iter() {
            unified.append(entry.kind.clone(), entry.payload_hash);
          }
        }
        unified
      }
      pub async fn boot(config: &WorkerConfig, logger: &Logger) -> Result<Self, StartupError> {
        Self::boot_with_env(config, logger, Some(&std::env::vars().collect())).await
      }

      /// Boots a [`NativeRuntime`] with an optional base OS process environment map
      /// (`base_process_env`) before `.env` layering. When `None`, reads `std::env::vars()`.
      pub async fn boot_with_env(config: &WorkerConfig, logger: &Logger, base_process_env: Option<&BTreeMap<String, String>>) -> Result<Self, StartupError> {
        Self::boot_with_env_and_trust_keys(config, logger, base_process_env, &[]).await
      }

      /// Boots a [`NativeRuntime`] with additional ML-DSA-65 trust keys and an optional
      /// base OS process environment map (`base_process_env`) representing the process
      /// environment before `.env` layering.
      ///
      /// Pass `None` to read the real OS process environment (`std::env::vars()`).
      /// Do not pass a pre-layered `.env` map here, or watch-mode `.env` edits and
      /// deletions will be shadowed by `ProcessEnv` precedence.
      pub async fn boot_with_env_and_trust_keys(
        config: &WorkerConfig, logger: &Logger, base_process_env: Option<&BTreeMap<String, String>>, extra_trust_keys: &[MlDsa65PublicKey],
      ) -> Result<Self, StartupError> {
        config.validate_plugins().map_err(StartupError::boot)?;
        let cwd = || std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let base_dir = config.base_url.as_ref().map_or_else(cwd, PathBuf::from);
        let cfg_p = Path::new(&config.path);
        let cfg_path = if cfg_p.is_absolute() { cfg_p.to_path_buf() } else { base_dir.join(cfg_p) };
        if !cfg_path.exists() {
          let path = cfg_path.display().to_string();
          return Err(StartupError { kind: StartupErrorKind::MissingConfig { path } });
        }
        let cfg_dir = cfg_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(&base_dir);
        let penv = base_process_env.cloned().unwrap_or_else(|| std::env::vars().collect());
        let cfg_str = cfg_path.to_string_lossy().into_owned();
        let env_map = Arc::new(load_cli_env_for_config_with_process_env(&cfg_str, &config.env, &penv).map_err(StartupError::boot)?.loaded.env.as_map().clone());
        let base_dir_canon = std::fs::canonicalize(&base_dir).unwrap_or_else(|_| base_dir.clone());
        let base_url = Url::from_directory_path(&base_dir_canon).map_err(|()| StartupError::boot(format!("invalid base directory: {}", base_dir_canon.display())))?;
        let (ctx, fs) = (Context::new(), Fs::with_base_url(base_url.clone()).map_err(StartupError::boot)?);
        let fs_mount = fs.mount("file:", Arc::new(LocalFs::new())).map_err(StartupError::boot)?;
        ctx.provide(Arc::new(fs.clone())).map_err(StartupError::boot)?;
        ctx.provide_named("std:logger", Arc::new(logger.clone())).map_err(StartupError::boot)?;
        let fs_scope = crate::wasm_bridges::WasmFsScope::new(fs.clone(), base_url.clone()).map_err(StartupError::boot)?;
        ctx.provide_named(cordis_package_wasm::SERVICE_FS, Arc::new(crate::wasm_bridges::fs_rpc_service(fs_scope))).map_err(StartupError::boot)?;

        let bridges = register_wasm_rpc_bridges(&ctx, logger, &config.env_allow, Some(Arc::clone(&env_map)), config.allow_loopback_http).map_err(StartupError::boot)?;
        let limits = WasmResourceLimits::from_profile(config.wasm_profile);
        let sink_logger = logger.clone();
        let log_sink: cordis_package_wasm::WasmLogSink = Arc::new(move |plugin, level, msg| {
          let mut ch = sink_logger.clone();
          if !plugin.trim().is_empty() {
            ch.name = plugin.trim().to_owned();
          }
          let args = vec![msg.to_owned().into()];
          match level {
            cordis_package_wasm::WasmLogLevel::Error => ch.error(args),
            cordis_package_wasm::WasmLogLevel::Warn => ch.warn(args),
            cordis_package_wasm::WasmLogLevel::Info => ch.info(args),
            cordis_package_wasm::WasmLogLevel::Debug | cordis_package_wasm::WasmLogLevel::Trace => ch.debug(args),
          }
        });
        let mut loader = WasmPluginLoader::new(limits).map_err(StartupError::boot)?.with_log_sink(log_sink);
        if !config.trust_keys.is_empty() || !extra_trust_keys.is_empty() {
          let mut store = if config.trust_keys.is_empty() { WasmTrustStore::new() } else { load_trust_store_from_paths(&config.trust_keys, Some(&base_dir)).map_err(StartupError::boot)? };
          for pk in extra_trust_keys {
            store = store.with_key(pk.clone());
          }
          loader = loader.with_trust_store(store);
        }
        let policy = if config.allow_unsigned_wasm { WasmTrustPolicy::AllowUnsigned } else { WasmTrustPolicy::Strict };
        loader = loader.with_trust_policy(policy);

        let startup_process_env = Arc::new(penv.clone());
        let env_reload = EnvReloadRegistry::new();
        let components = ComponentMap::new();
        register_builtin_components_with_wasm_loader(
          &components,
          fs.clone(),
          logger.clone(),
          Some(cfg_dir.to_path_buf()),
          Some(Arc::clone(&startup_process_env)),
          bridges.route_registry.clone(),
          config.allow_loopback_http,
          Some(loader.clone()),
          Some(env_reload.clone()),
          #[cfg(feature = "http")]
          Some(bridges.http_bridge.clone()),
        );
        let (patches, wasm_manifests) = build_cli_wasm_patches(config, &base_dir, cfg_dir)?;
        let ienv: HashMap<String, String> = env_map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let env_prefix = config.env.env_prefix.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned);
        let icfg = IncludeConfig {
          path: cfg_str.clone(),
          mode: config.mode.clone(),
          initial: None,
          patches,
          watch: config.watch,
          env: Some(Arc::new(ienv)),
          env_prefix,
          cli_overrides: config.config_overrides.clone(),
          wasm_manifests,
          ..Default::default()
        };
        let include = Include::start_with_wasm_loader(ctx.clone(), fs.clone(), icfg, components, loader.clone()).await.map_err(StartupError::boot)?;
        include.settle().await.map_err(StartupError::boot)?;
        let (watched_env_paths, env_watches, env_watch_task) = if config.watch {
          let (confined_paths, by_dir) = collect_confined_env_watch_targets(cfg_dir, &config.env, &penv, logger);
          let (watches, task) = if !by_dir.is_empty() {
            spawn_env_watcher(&fs, by_dir, cfg_str, config.env.clone(), penv, include.clone(), Arc::clone(&bridges.live_env), env_reload.clone(), logger.clone())
          } else {
            (Vec::new(), None)
          };
          (confined_paths, watches, task)
        } else {
          (Vec::new(), Vec::new(), None)
        };
        let ledger_out = config.ledger_out.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(|raw| {
          let p = Path::new(raw);
          if p.is_absolute() { p.to_path_buf() } else { base_dir.join(p) }
        });
        Ok(Self { ctx, include, loader, bridges, env_reload, logger: logger.clone(), ledger_out, _fs_mount: fs_mount, watched_env_paths, env_watches, env_watch_task })
      }

      pub async fn shutdown(mut self, _signal: Option<SignalKind>) {
        if let Some(task) = self.env_watch_task.take() {
          task.abort();
        }
        for (w, unsub) in self.env_watches.drain(..) {
          unsub();
          w.dispose();
        }
        let template_ledger = self.ledger_out.is_some().then(|| self.snapshot_template_ledger()).flatten();
        let _ = self.include.dispose().await;
        let _ = self.ctx.fiber().dispose().await;
        self.bridges.dispose();
        if let Some(ref out_path) = self.ledger_out {
          let unified = self.build_unified_ledger(template_ledger);
          match unified.to_postcard().map_err(|e| format!("encode integrity ledger: {e}")).and_then(|bytes| write_file_atomic(out_path, &bytes, "integrity ledger")) {
            Ok(()) => {}
            Err(err) => {
              self.logger.error(vec![format!("failed to persist integrity ledger to `{}`: {err}", out_path.display()).into()]);
            }
          }
        }
      }
    }

    fn collect_confined_env_watch_targets(cfg_dir: &Path, env_options: &EnvLoadOptions, process_env: &BTreeMap<String, String>, logger: &Logger) -> (Vec<PathBuf>, HashMap<PathBuf, HashSet<String>>) {
      if env_options.no_env {
        return (Vec::new(), HashMap::new());
      }
      let candidates: Vec<String> = if !env_options.env_files.is_empty() {
        env_options.env_files.clone()
      } else {
        match resolve_cli_env_files(env_options, process_env) {
          Ok(c) => c,
          Err(_) => return (Vec::new(), HashMap::new()),
        }
      };
      let Ok(config_dir_canon) = std::fs::canonicalize(cfg_dir) else {
        return (Vec::new(), HashMap::new());
      };
      let mut watched_paths = Vec::new();
      let mut by_dir: HashMap<PathBuf, HashSet<String>> = HashMap::new();
      for raw in candidates {
        if raw.as_bytes().contains(&0) {
          logger.warn(vec![format!("skipping .env watcher candidate containing NUL byte: {raw:?}").into()]);
          continue;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
          continue;
        }
        let p = Path::new(trimmed);
        if has_traversal_or_abs(p) {
          logger.warn(vec![format!("skipping .env watcher candidate `{trimmed}`: path must be relative to config directory").into()]);
          continue;
        }
        let joined = cfg_dir.join(p);
        let parent = joined.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(cfg_dir);
        let parent_canon = match canonicalize_under_canon_root(&config_dir_canon, parent, true) {
          Ok(c) => c,
          Err(ConfineError::Escapes) => {
            logger.warn(vec![format!("skipping .env watcher candidate `{trimmed}`: resolved parent escapes config directory `{}`", config_dir_canon.display()).into()]);
            continue;
          }
          Err(_) => continue,
        };
        if let Some(name) = joined.file_name().and_then(|n| n.to_str()) {
          by_dir.entry(parent_canon.clone()).or_default().insert(name.to_owned());
          watched_paths.push(parent_canon.join(name));
        }
      }
      (watched_paths, by_dir)
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_env_watcher(
      fs: &Fs, by_dir: HashMap<PathBuf, HashSet<String>>, cfg_str: String, env_opts: EnvLoadOptions, penv: BTreeMap<String, String>, include: Include, live_env: LiveEnvMap,
      env_reload: EnvReloadRegistry, logger: Logger,
    ) -> (Vec<EnvWatchHandle>, Option<JoinHandle<()>>) {
      if by_dir.is_empty() {
        return (Vec::new(), None);
      }
      let (tx, rx) = mpsc::channel::<()>(1);
      let mut handles = Vec::new();
      for (dir, names) in by_dir {
        let Ok(url) = Url::from_directory_path(&dir) else {
          continue;
        };
        let filter = WatchFilter::Predicate(Arc::new(move |rel, is_dir| {
          if is_dir {
            return false;
          }
          let norm = rel.replace('\\', "/");
          let fname = norm.rsplit('/').next().unwrap_or(&norm);
          names.contains(fname)
        }));
        if let Ok(w) = fs.watch(url, WatchOptions { debounce_ms: Some(15), filter: Some(filter) }) {
          let tx_c = tx.clone();
          let unsub = w.on_change(move |_| {
            let _ = tx_c.try_send(());
          });
          handles.push((w, unsub));
        }
      }
      drop(tx);
      if handles.is_empty() {
        return (Vec::new(), None);
      }
      let task = tokio::spawn(async move {
        let deb = WatchDebouncer::with_limits(Duration::from_millis(50), Duration::from_millis(250), 1);
        run_debounced_channel_loop(rx, Arc::new(AtomicBool::new(false)), deb, move |_batch| {
          let (cfg_str, env_opts, penv, include, live_env, env_reload, logger) =
            (cfg_str.clone(), env_opts.clone(), penv.clone(), include.clone(), Arc::clone(&live_env), env_reload.clone(), logger.clone());
          async move {
            match load_cli_env_for_config_with_process_env(&cfg_str, &env_opts, &penv) {
              Ok(res) => {
                let next_map = Arc::new(res.loaded.env.as_map().clone());
                let ienv: HashMap<String, String> = next_map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                match include.refresh_with_env(Arc::new(ienv)).await {
                  Ok(()) => {
                    *cordis_core::lock::write(&live_env) = next_map;
                    env_reload.reload_all().await;
                  }
                  Err(err) => {
                    logger.error(vec![format!("failed to refresh config after .env reload: {err}").into()]);
                  }
                }
              }
              Err(err) => {
                logger.error(vec![format!("failed to reload .env files: {err}").into()]);
              }
            }
            true
          }
        })
        .await;
      });
      (handles, Some(task))
    }

    /// Runs a Cordis worker in-process until a shutdown signal is received.
    ///
    /// `base_process_env` represents the base OS process environment before `.env` layering.
    /// Pass `None` to use the real OS process environment (`std::env::vars()`), allowing
    /// watch-mode `.env` reloads to observe edits and deletions.
    pub async fn run_in_process_with_env(config: WorkerConfig, base_process_env: Option<&BTreeMap<String, String>>) -> Result<i32, StartupError> {
      let mut signals = ShutdownSignals::new().map_err(StartupError::boot)?;
      let svc = build_logger(&config)?;
      let rt = NativeRuntime::boot_with_env(&config, &svc.logger("cordis"), base_process_env).await?;
      let sig = signals.recv().await;
      rt.shutdown(Some(sig)).await;
      Ok(0)
    }

    pub async fn run_supervised_worker(socket_path: &Path) -> Result<i32, IpcError> {
      let mut signals = ShutdownSignals::new()?;
      let mut stream = UnixStream::connect(socket_path).await?;
      let Some(IpcMessage::ConfigBootstrap(bs)) = read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE).await? else {
        return Ok(1);
      };
      let svc = match build_logger(&bs.config) {
        Ok(svc) => svc,
        Err(e) => {
          eprintln!("cordis worker boot error: {e}");
          return Ok(1);
        }
      };
      let rt = match NativeRuntime::boot(&bs.config, &svc.logger("worker")).await {
        Ok(rt) => rt,
        Err(e) => {
          eprintln!("cordis worker boot error: {e}");
          return Ok(1);
        }
      };
      let start = IpcMessage::Start(StartPayload { daemon: bs.config.daemon.clone() });
      if let Err(err) = write_frame(&mut stream, &start, DEFAULT_MAX_FRAME_SIZE).await {
        eprintln!("cordis worker ipc error: {err}");
        rt.shutdown(None).await;
        return Ok(1);
      }
      let (mut rd, mut wr) = stream.into_split();
      let heartbeat_interval_ms = bs.config.daemon.heartbeat_interval_ms.filter(|&ms| ms > 0).or_else(|| bs.config.daemon.heartbeat_timeout_ms.filter(|&ms| ms > 0).map(|ms| (ms / 3).max(1)));
      let mut heartbeat = heartbeat_interval_ms.map(|ms| {
        let period = Duration::from_millis(ms);
        let mut iv = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        iv
      });
      loop {
        let mut read_fut = std::pin::pin!(read_frame(&mut rd, DEFAULT_MAX_FRAME_SIZE));
        let msg = loop {
          tokio::select! {
              res = &mut read_fut => break res,
              _ = async {
                  match heartbeat.as_mut() {
                      Some(iv) => { iv.tick().await; }
                      None => std::future::pending::<()>().await,
                  }
              } => {
                  let hb = IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: now_epoch_ms() });
                  if write_frame(&mut wr, &hb, DEFAULT_MAX_FRAME_SIZE).await.is_err() {
                      rt.shutdown(None).await;
                      return Ok(0);
                  }
              }
              sig = signals.recv() => {
                  let _ = write_frame(&mut wr, &IpcMessage::Exit(ExitPayload { signal: Some(sig), reason: None }), DEFAULT_MAX_FRAME_SIZE).await;
                  rt.shutdown(Some(sig)).await;
                  return Ok(0);
              }
          }
        };
        match msg {
          Ok(Some(IpcMessage::Exit(ExitPayload { signal, .. }))) => {
            rt.shutdown(signal).await;
            return Ok(0);
          }
          Ok(None) => {
            rt.shutdown(None).await;
            return Ok(0);
          }
          Ok(_) => {}
          Err(err) => {
            eprintln!("cordis worker ipc error: {err}");
            rt.shutdown(None).await;
            return Ok(1);
          }
        }
      }
    }
  }

  #[cfg(feature = "runtime")]
  pub use runtime::*;
}
#[cfg(not(target_arch = "wasm32"))]
pub use runtime_worker::*;
