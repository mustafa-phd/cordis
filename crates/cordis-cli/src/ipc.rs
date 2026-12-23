//! Length-prefixed binary `postcard` IPC framing and deterministic supervisor restart policy.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use cordis_core::codec::{decode_postcard, encode_postcard};
use serde::{Deserialize, Serialize};

use crate::config::{DaemonConfig, EXIT_CODE_FATAL, EXIT_CODE_RELOAD, SignalKind, WorkerConfig};

pub const DEFAULT_MAX_FRAME_SIZE: usize = 1024 * 1024;
pub const FRAME_HEADER_LEN: usize = 4;

macro_rules! pstructs {
    ($(#[derive($($d:ident),*)] pub struct $n:ident { $(pub $f:ident: $t:ty),* $(,)? })*) => {
        $(#[derive($($d),*)] pub struct $n { $(pub $f: $t),* })*
    };
}
pstructs! {
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)] pub struct SharedState { pub start_time_ms: u64, pub entries: BTreeMap<String, Vec<u8>> }
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] pub struct ConfigBootstrap { pub config: WorkerConfig, pub shared: SharedState }
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] pub struct StartPayload { pub daemon: DaemonConfig }
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] pub struct HeartbeatPayload { pub timestamp_ms: u64 }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct ExitPayload { pub signal: Option<SignalKind>, pub reason: Option<String> }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct WorkerExitStatus { pub code: Option<i32>, pub signal: Option<SignalKind>, pub started: bool, pub uptime_ms: Option<u64>, pub exiting: bool, pub heartbeat_timed_out: bool }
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
            Self::TruncatedFrame { expected, actual } => {
                write!(f, "IPC frame truncated: {actual}/{expected}")
            }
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
    let n = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge {
        len: payload.len(),
        max,
    })?;
    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    frame.extend_from_slice(&n.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

pub fn decode_frame(bytes: &[u8], max: usize) -> Result<(IpcMessage, usize), IpcError> {
    if bytes.len() < FRAME_HEADER_LEN {
        return Err(IpcError::TruncatedFrame {
            expected: FRAME_HEADER_LEN,
            actual: bytes.len(),
        });
    }
    let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    check_len(len, max)?;
    let total = FRAME_HEADER_LEN.saturating_add(len);
    if bytes.len() < total {
        return Err(IpcError::TruncatedFrame {
            expected: total,
            actual: bytes.len(),
        });
    }
    Ok((
        decode_postcard(&bytes[FRAME_HEADER_LEN..total]).map_err(IpcError::Decode)?,
        total,
    ))
}

#[cfg(not(target_arch = "wasm32"))]
pub mod async_io {
    use cordis_core::codec::decode_postcard;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    use super::{FRAME_HEADER_LEN, IpcError, IpcMessage, check_len, encode_frame};

    pub async fn write_frame<W: AsyncWrite + Unpin>(
        w: &mut W,
        msg: &IpcMessage,
        max: usize,
    ) -> Result<(), IpcError> {
        w.write_all(&encode_frame(msg, max)?).await?;
        w.flush().await?;
        Ok(())
    }

    pub async fn read_frame<R: AsyncRead + Unpin>(
        r: &mut R,
        max: usize,
    ) -> Result<Option<IpcMessage>, IpcError> {
        let (mut hdr, mut filled) = ([0u8; FRAME_HEADER_LEN], 0);
        while filled < FRAME_HEADER_LEN {
            let n = r.read(&mut hdr[filled..]).await?;
            if n == 0 {
                return if filled == 0 {
                    Ok(None)
                } else {
                    Err(IpcError::TruncatedFrame {
                        expected: FRAME_HEADER_LEN,
                        actual: filled,
                    })
                };
            }
            filled += n;
        }
        let len = u32::from_be_bytes(hdr) as usize;
        check_len(len, max)?;
        let mut payload = vec![0u8; len];
        r.read_exact(&mut payload).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                IpcError::TruncatedFrame {
                    expected: len,
                    actual: 0,
                }
            } else {
                IpcError::Io(e)
            }
        })?;
        Ok(Some(decode_postcard(&payload).map_err(IpcError::Decode)?))
    }
}

impl WorkerExitStatus {
    pub fn resolved_exit_code(&self, ensure_non_zero: bool) -> i32 {
        let c = self
            .code
            .or_else(|| self.signal.map(SignalKind::exit_code))
            .unwrap_or(1);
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
        Self {
            config,
            crash_timestamps: VecDeque::new(),
        }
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
        } else if (!s.heartbeat_timed_out && s.signal.is_some())
            || (s.heartbeat_timed_out && s.signal == Some(SignalKind::SigKill) && !auto)
        {
            Some(format!("worker terminated by {}", s.signal.unwrap()))
        } else if s.code != Some(EXIT_CODE_RELOAD) && !auto {
            Some(format!("worker exited with code {}", s.code.unwrap_or(1)))
        } else {
            None
        };
        if let Some(reason) = stop_reason {
            return ExitDecision::Stop {
                exit_code: s.resolved_exit_code(false),
                reason,
            };
        }
        if s.uptime_ms
            .is_some_and(|u| u >= self.config.stability_threshold_ms)
        {
            self.crash_timestamps.clear();
        }
        if s.code == Some(EXIT_CODE_RELOAD) {
            return ExitDecision::RestartImmediate;
        }
        let win = self.config.crash_window_ms;
        while self
            .crash_timestamps
            .front()
            .is_some_and(|&t| now_ms.saturating_sub(t) > win)
        {
            self.crash_timestamps.pop_front();
        }
        self.crash_timestamps.push_back(now_ms);
        let n = self.crash_timestamps.len();
        if n > self.config.max_restarts {
            let reason = format!(
                "daemon: crashed {n} times within {win}ms (limit: {})",
                self.config.max_restarts
            );
            return ExitDecision::Stop {
                exit_code: s.resolved_exit_code(true),
                reason,
            };
        }
        let max_d = self
            .config
            .max_restart_delay_ms
            .max(self.config.restart_delay_ms) as f64;
        let mult = self
            .config
            .backoff_multiplier
            .max(1.0)
            .powi(n.saturating_sub(1) as i32);
        let raw = (self.config.restart_delay_ms as f64) * mult;
        let delay_ms = if !raw.is_finite() || raw >= max_d {
            max_d as u64
        } else {
            raw.max(0.0).round() as u64
        };
        if delay_ms == 0 {
            ExitDecision::RestartImmediate
        } else {
            ExitDecision::RestartAfter { delay_ms }
        }
    }
}
