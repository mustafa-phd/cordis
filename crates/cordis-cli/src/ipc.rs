use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::config::{DaemonConfig, SignalKind, WorkerConfig};

/// Default maximum allowed IPC frame payload size (1 MiB).
pub const DEFAULT_MAX_FRAME_SIZE: usize = 1024 * 1024;

/// Length of the big-endian `u32` frame length prefix in bytes.
pub const FRAME_HEADER_LEN: usize = 4;

/// Shared state persisted by the supervisor across worker reloads (replaces `CORDIS_SHARED` JSON env var).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedState {
    /// Supervisor startup timestamp in milliseconds since the Unix epoch.
    pub start_time_ms: u64,
    /// Arbitrary binary key-value entries serialized with `postcard`.
    pub entries: BTreeMap<String, Vec<u8>>,
}

/// Bootstrap message sent from supervisor to worker immediately after IPC connection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigBootstrap {
    pub config: WorkerConfig,
    pub shared: SharedState,
}

/// Message sent from worker to supervisor once startup completes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StartPayload {
    pub daemon: DaemonConfig,
}

/// Periodic liveness ping sent from worker to supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatPayload {
    pub timestamp_ms: u64,
}

/// Graceful shutdown request/notification exchanged between supervisor and worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitPayload {
    pub signal: Option<SignalKind>,
    pub reason: Option<String>,
}

/// Typed binary IPC message enum serialized with `postcard` and framed with a 4-byte length prefix.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum IpcMessage {
    ConfigBootstrap(ConfigBootstrap),
    Start(StartPayload),
    Shared(SharedState),
    Heartbeat(HeartbeatPayload),
    Exit(ExitPayload),
}

/// Errors returned while encoding, decoding, reading, or writing length-prefixed `postcard` IPC frames.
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
            Self::FrameTooLarge { len, max } => {
                write!(
                    f,
                    "IPC frame size {len} exceeds maximum limit of {max} bytes"
                )
            }
            Self::TruncatedFrame { expected, actual } => {
                write!(
                    f,
                    "IPC frame truncated: expected {expected} bytes, got {actual}"
                )
            }
            Self::Encode(err) => write!(f, "postcard encode error: {err}"),
            Self::Decode(err) => write!(f, "postcard decode error: {err}"),
            Self::Io(err) => write!(f, "IPC I/O error: {err}"),
        }
    }
}

impl std::error::Error for IpcError {}

impl From<std::io::Error> for IpcError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Encodes an [`IpcMessage`] into a length-prefixed `postcard` frame (`[u32 BE len][payload]`),
/// enforcing `max_frame_size`.
pub fn encode_frame(message: &IpcMessage, max_frame_size: usize) -> Result<Vec<u8>, IpcError> {
    let payload = postcard::to_allocvec(message).map_err(IpcError::Encode)?;
    if payload.is_empty() {
        return Err(IpcError::EmptyFrame);
    }
    if payload.len() > max_frame_size {
        return Err(IpcError::FrameTooLarge {
            len: payload.len(),
            max: max_frame_size,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge {
        len: payload.len(),
        max: max_frame_size,
    })?;
    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    frame.extend_from_slice(&len_u32.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decodes a single length-prefixed `postcard` frame from `bytes`, enforcing `max_frame_size`
/// before reading the payload. Returns the decoded [`IpcMessage`] and the number of bytes consumed.
pub fn decode_frame(bytes: &[u8], max_frame_size: usize) -> Result<(IpcMessage, usize), IpcError> {
    if bytes.len() < FRAME_HEADER_LEN {
        return Err(IpcError::TruncatedFrame {
            expected: FRAME_HEADER_LEN,
            actual: bytes.len(),
        });
    }
    let header: [u8; FRAME_HEADER_LEN] = bytes[..FRAME_HEADER_LEN].try_into().unwrap();
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(IpcError::EmptyFrame);
    }
    if len > max_frame_size {
        return Err(IpcError::FrameTooLarge {
            len,
            max: max_frame_size,
        });
    }
    let total = FRAME_HEADER_LEN.saturating_add(len);
    if bytes.len() < total {
        return Err(IpcError::TruncatedFrame {
            expected: total,
            actual: bytes.len(),
        });
    }
    let message: IpcMessage =
        postcard::from_bytes(&bytes[FRAME_HEADER_LEN..total]).map_err(IpcError::Decode)?;
    Ok((message, total))
}

#[cfg(not(target_arch = "wasm32"))]
pub mod async_io {
    use futures_util::stream::{self, Stream};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    use super::{FRAME_HEADER_LEN, IpcError, IpcMessage, encode_frame};

    /// Writes a length-prefixed `postcard` IPC frame to an async writer and flushes it.
    pub async fn write_frame<W>(
        writer: &mut W,
        message: &IpcMessage,
        max_frame_size: usize,
    ) -> Result<(), IpcError>
    where
        W: AsyncWrite + Unpin,
    {
        let frame = encode_frame(message, max_frame_size)?;
        writer.write_all(&frame).await?;
        writer.flush().await?;
        Ok(())
    }

    /// Reads a length-prefixed `postcard` IPC frame from an async reader.
    ///
    /// Returns `Ok(None)` on clean EOF before the header begins.
    /// Rejects zero-length or oversized frames before allocating payload memory.
    pub async fn read_frame<R>(
        reader: &mut R,
        max_frame_size: usize,
    ) -> Result<Option<IpcMessage>, IpcError>
    where
        R: AsyncRead + Unpin,
    {
        let mut header = [0u8; FRAME_HEADER_LEN];
        let mut filled = 0;
        while filled < FRAME_HEADER_LEN {
            let n = reader.read(&mut header[filled..]).await?;
            if n == 0 {
                if filled == 0 {
                    return Ok(None);
                }
                return Err(IpcError::TruncatedFrame {
                    expected: FRAME_HEADER_LEN,
                    actual: filled,
                });
            }
            filled += n;
        }

        let len = u32::from_be_bytes(header) as usize;
        if len == 0 {
            return Err(IpcError::EmptyFrame);
        }
        if len > max_frame_size {
            return Err(IpcError::FrameTooLarge {
                len,
                max: max_frame_size,
            });
        }

        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).await.map_err(|err| {
            if err.kind() == std::io::ErrorKind::UnexpectedEof {
                IpcError::TruncatedFrame {
                    expected: len,
                    actual: 0,
                }
            } else {
                IpcError::Io(err)
            }
        })?;

        let msg: IpcMessage = postcard::from_bytes(&payload).map_err(IpcError::Decode)?;
        Ok(Some(msg))
    }

    /// Converts an [`AsyncRead`] transport into a [`futures_util::Stream`] of decoded [`IpcMessage`]s.
    pub fn into_message_stream<R>(
        reader: R,
        max_frame_size: usize,
    ) -> impl Stream<Item = Result<IpcMessage, IpcError>>
    where
        R: AsyncRead + Unpin,
    {
        stream::unfold((reader, max_frame_size), |(mut r, max_len)| async move {
            match read_frame(&mut r, max_len).await {
                Ok(Some(msg)) => Some((Ok(msg), (r, max_len))),
                Ok(None) => None,
                Err(err) => Some((Err(err), (r, max_len))),
            }
        })
    }
}
