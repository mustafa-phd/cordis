use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use serde::{de::DeserializeOwned, Serialize};

/// Errors produced by the Cordis WASM guest SDK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestError {
    /// `postcard` binary serialization or deserialization failed.
    Postcard(postcard::Error),
    /// Decoded a `postcard` value but unexpected trailing bytes remained.
    TrailingBytes {
        /// Number of unconsumed trailing bytes.
        remaining: usize,
    },
    /// Host import returned an error string.
    Host(String),
    /// No handler was registered for the dispatched event name.
    HandlerNotFound(String),
}

impl fmt::Display for GuestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Postcard(err) => write!(f, "postcard codec error: {err}"),
            Self::TrailingBytes { remaining } => {
                write!(f, "postcard trailing bytes rejected ({remaining} unread)")
            }
            Self::Host(msg) => f.write_str(msg),
            Self::HandlerNotFound(event) => {
                write!(f, "no handler registered for event \"{event}\"")
            }
        }
    }
}

impl From<postcard::Error> for GuestError {
    fn from(err: postcard::Error) -> Self {
        Self::Postcard(err)
    }
}

impl From<GuestError> for String {
    fn from(err: GuestError) -> Self {
        format!("{err}")
    }
}

/// Encodes any `Serialize` value into a `postcard` binary frame.
pub fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, GuestError> {
    postcard::to_allocvec(value).map_err(GuestError::from)
}

/// Decodes a `postcard` binary frame into `T`, rejecting any trailing unread bytes.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
    let (value, trailing) = postcard::take_from_bytes(bytes).map_err(GuestError::from)?;
    if !trailing.is_empty() {
        return Err(GuestError::TrailingBytes {
            remaining: trailing.len(),
        });
    }
    Ok(value)
}
