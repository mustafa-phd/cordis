use ntex::util::Bytes as NtexBytes;
use ntex::ws::Item;

use super::types::WsMessage;

/// Error returned by [`WsMessageAssembler`] when an incoming frame violates configured bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsAssembleError {
    /// Payload size exceeded `max_payload` (RFC 6455 close code `1009`).
    PayloadTooLarge,
}

#[derive(Debug)]
struct ContinuationBuf {
    is_text: bool,
    buf: Vec<u8>,
}

/// Shared bounded RFC 6455 message assembler handling single-frame and fragmented
/// (`Frame::Continuation`) text and binary WebSocket messages.
#[derive(Debug)]
pub struct WsMessageAssembler {
    max_payload: usize,
    continuation: Option<ContinuationBuf>,
}

impl WsMessageAssembler {
    /// Creates a new [`WsMessageAssembler`] enforcing `max_payload` bytes (`0` disables the limit).
    pub fn new(max_payload: usize) -> Self {
        Self {
            max_payload,
            continuation: None,
        }
    }

    /// Returns the configured maximum payload size in bytes (`0` means unlimited).
    pub fn max_payload(&self) -> usize {
        self.max_payload
    }

    /// Clears any in-progress continuation buffer.
    pub fn reset(&mut self) {
        self.continuation = None;
    }

    #[inline]
    fn exceeds_limit(&self, size: usize) -> bool {
        self.max_payload > 0 && size > self.max_payload
    }

    /// Validates and converts a complete `Frame::Text` payload into [`WsMessage::Text`].
    pub fn push_text(&mut self, bytes: &[u8]) -> Result<WsMessage, WsAssembleError> {
        if self.exceeds_limit(bytes.len()) {
            self.reset();
            return Err(WsAssembleError::PayloadTooLarge);
        }
        let text = match std::str::from_utf8(bytes) {
            Ok(s) => s.to_owned(),
            Err(_) => String::from_utf8_lossy(bytes).into_owned(),
        };
        Ok(WsMessage::Text(text))
    }

    /// Validates and converts an owned `Frame::Text` buffer into [`WsMessage::Text`],
    /// checking UTF-8 validity before falling back to lossy conversion.
    pub fn push_text_bytes(&mut self, bytes: NtexBytes) -> Result<WsMessage, WsAssembleError> {
        if self.exceeds_limit(bytes.len()) {
            self.reset();
            return Err(WsAssembleError::PayloadTooLarge);
        }
        let text = match std::str::from_utf8(&bytes) {
            Ok(s) => s.to_owned(),
            Err(_) => String::from_utf8_lossy(&bytes).into_owned(),
        };
        Ok(WsMessage::Text(text))
    }

    /// Validates and converts a complete `Frame::Binary` payload into [`WsMessage::Binary`].
    pub fn push_binary(&mut self, bytes: &[u8]) -> Result<WsMessage, WsAssembleError> {
        if self.exceeds_limit(bytes.len()) {
            self.reset();
            return Err(WsAssembleError::PayloadTooLarge);
        }
        Ok(WsMessage::Binary(bytes.to_vec()))
    }

    /// Validates and converts an owned `Frame::Binary` buffer into [`WsMessage::Binary`].
    pub fn push_binary_bytes(&mut self, bytes: NtexBytes) -> Result<WsMessage, WsAssembleError> {
        if self.exceeds_limit(bytes.len()) {
            self.reset();
            return Err(WsAssembleError::PayloadTooLarge);
        }
        Ok(WsMessage::Binary(bytes.to_vec()))
    }

    /// Feeds an RFC 6455 `Frame::Continuation` item, returning `Ok(Some(msg))` when the final
    /// fragment completes a message or `Err(WsAssembleError::PayloadTooLarge)` before allocating
    /// beyond `max_payload`.
    pub fn push_continuation(&mut self, item: Item) -> Result<Option<WsMessage>, WsAssembleError> {
        match item {
            Item::FirstText(bytes) => {
                if self.exceeds_limit(bytes.len()) {
                    self.reset();
                    return Err(WsAssembleError::PayloadTooLarge);
                }
                self.continuation = Some(ContinuationBuf {
                    is_text: true,
                    buf: bytes.to_vec(),
                });
                Ok(None)
            }
            Item::FirstBinary(bytes) => {
                if self.exceeds_limit(bytes.len()) {
                    self.reset();
                    return Err(WsAssembleError::PayloadTooLarge);
                }
                self.continuation = Some(ContinuationBuf {
                    is_text: false,
                    buf: bytes.to_vec(),
                });
                Ok(None)
            }
            Item::Continue(bytes) => {
                if let Some(cont) = self.continuation.as_mut() {
                    let next_len = cont.buf.len().saturating_add(bytes.len());
                    if self.max_payload > 0 && next_len > self.max_payload {
                        self.reset();
                        return Err(WsAssembleError::PayloadTooLarge);
                    }
                    cont.buf.extend_from_slice(&bytes);
                }
                Ok(None)
            }
            Item::Last(bytes) => {
                if let Some(mut cont) = self.continuation.take() {
                    let next_len = cont.buf.len().saturating_add(bytes.len());
                    if self.max_payload > 0 && next_len > self.max_payload {
                        return Err(WsAssembleError::PayloadTooLarge);
                    }
                    cont.buf.extend_from_slice(&bytes);
                    let msg = if cont.is_text {
                        let text = match String::from_utf8(cont.buf) {
                            Ok(s) => s,
                            Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
                        };
                        WsMessage::Text(text)
                    } else {
                        WsMessage::Binary(cont.buf)
                    };
                    return Ok(Some(msg));
                }
                Ok(None)
            }
        }
    }
}
