use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use futures_util::stream::{Stream, StreamExt};

use super::response::FinalizedBody;
#[cfg(not(target_arch = "wasm32"))]
use super::response::NativeFinalizedBody;
use crate::error::{HttpError, ServerError};

/// Boxed async byte stream used for streaming request and response bodies.
pub type BoxByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, ServerError>> + Send>>;

/// Dual-buffer byte chunk on native targets carrying either a native `ntex::util::Bytes`
/// buffer (zero-copy handoff) or a foreign `bytes::Bytes` buffer (single-copy fallback
/// when converting to `ntex::util::Bytes`).
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyChunk {
    /// Native `ntex` buffer — zero-copy move / O(1) `clone()` when handed back to `ntex`.
    Ntex(ntex::util::Bytes),
    /// Standard `bytes::Bytes` buffer — single-copy `copy_from_slice` fallback into `ntex`.
    Bytes(Bytes),
}

#[cfg(not(target_arch = "wasm32"))]
impl BodyChunk {
    /// Returns the underlying byte slice.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Ntex(b) => b.as_ref(),
            Self::Bytes(b) => b.as_ref(),
        }
    }

    /// Returns the number of bytes in this chunk.
    #[inline]
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    /// Returns `true` if this chunk contains no bytes.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }

    /// Converts this chunk into `ntex::util::Bytes` with zero copy for [`Self::Ntex`]
    /// and a single slice copy for foreign [`Self::Bytes`].
    #[inline]
    pub fn into_ntex(self) -> ntex::util::Bytes {
        match self {
            Self::Ntex(b) => b,
            Self::Bytes(b) => ntex::util::Bytes::copy_from_slice(&b),
        }
    }

    /// Converts this chunk into `ntex::util::Bytes` by O(1) refcount clone for [`Self::Ntex`]
    /// and a single slice copy for foreign [`Self::Bytes`].
    #[inline]
    pub fn to_ntex(&self) -> ntex::util::Bytes {
        match self {
            Self::Ntex(b) => b.clone(),
            Self::Bytes(b) => ntex::util::Bytes::copy_from_slice(b),
        }
    }

    /// Converts this chunk into `bytes::Bytes` without copying payload bytes.
    #[inline]
    pub fn into_bytes(self) -> Bytes {
        match self {
            Self::Ntex(b) => Bytes::from_owner(b),
            Self::Bytes(b) => b,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl AsRef<[u8]> for BodyChunk {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl From<ntex::util::Bytes> for BodyChunk {
    #[inline]
    fn from(bytes: ntex::util::Bytes) -> Self {
        Self::Ntex(bytes)
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl From<Bytes> for BodyChunk {
    #[inline]
    fn from(bytes: Bytes) -> Self {
        Self::Bytes(bytes)
    }
}

/// Boxed async dual-buffer chunk stream preserving native `ntex::util::Bytes` ownership.
#[cfg(not(target_arch = "wasm32"))]
pub type BoxChunkStream = Pin<Box<dyn Stream<Item = Result<BodyChunk, ServerError>> + Send>>;

/// Internal incoming body representation preserving native `ntex::util::Bytes` chunks on native targets.
#[cfg(all(not(target_arch = "wasm32"), feature = "proxy"))]
pub(crate) enum NativeIncomingBody {
    Empty,
    Buffered(Vec<u8>),
    Stream(BoxChunkStream),
}

/// Consumed incoming request body ready for zero-copy streaming or direct forwarding,
/// after `Content-Length` pre-checks and with incremental [`BodyLimit`] enforcement on streams.
pub enum IncomingBody {
    /// Empty or already-consumed request body.
    Empty,
    /// In-memory buffered request body (validated against [`BodyLimit`]).
    Buffered(Vec<u8>),
    /// Live byte stream enforcing [`BodyLimit`] incrementally on every chunk.
    Stream(BoxByteStream),
}

pub(super) struct LimitedByteStream {
    pub(super) inner: Option<BoxByteStream>,
    pub(super) limit: Option<usize>,
    pub(super) received: usize,
}

impl Stream for LimitedByteStream {
    type Item = Result<Bytes, ServerError>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let Some(inner) = self.inner.as_mut() else {
            return std::task::Poll::Ready(None);
        };
        match inner.as_mut().poll_next(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(None) => {
                self.inner = None;
                std::task::Poll::Ready(None)
            }
            std::task::Poll::Ready(Some(Err(err))) => {
                self.inner = None;
                std::task::Poll::Ready(Some(Err(err)))
            }
            std::task::Poll::Ready(Some(Ok(chunk))) => {
                if let Some(max_bytes) = self.limit {
                    let next = self.received.saturating_add(chunk.len());
                    if next > max_bytes {
                        // Drop inner stream immediately to cancel remaining pulls.
                        self.inner = None;
                        return std::task::Poll::Ready(Some(Err(
                            HttpError::payload_too_large().into()
                        )));
                    }
                    self.received = next;
                }
                std::task::Poll::Ready(Some(Ok(chunk)))
            }
        }
    }
}

pub(super) fn limit_byte_stream(stream: BoxByteStream, limit: Option<usize>) -> BoxByteStream {
    Box::pin(LimitedByteStream {
        inner: Some(stream),
        limit,
        received: 0,
    })
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) struct LimitedChunkStream {
    pub(super) inner: Option<BoxChunkStream>,
    pub(super) limit: Option<usize>,
    pub(super) received: usize,
}

#[cfg(not(target_arch = "wasm32"))]
impl Stream for LimitedChunkStream {
    type Item = Result<BodyChunk, ServerError>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let Some(inner) = self.inner.as_mut() else {
            return std::task::Poll::Ready(None);
        };
        match inner.as_mut().poll_next(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(None) => {
                self.inner = None;
                std::task::Poll::Ready(None)
            }
            std::task::Poll::Ready(Some(Err(err))) => {
                self.inner = None;
                std::task::Poll::Ready(Some(Err(err)))
            }
            std::task::Poll::Ready(Some(Ok(chunk))) => {
                if let Some(max_bytes) = self.limit {
                    let next = self.received.saturating_add(chunk.len());
                    if next > max_bytes {
                        self.inner = None;
                        return std::task::Poll::Ready(Some(Err(
                            HttpError::payload_too_large().into()
                        )));
                    }
                    self.received = next;
                }
                std::task::Poll::Ready(Some(Ok(chunk)))
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn limit_chunk_stream(stream: BoxChunkStream, limit: Option<usize>) -> BoxChunkStream {
    Box::pin(LimitedChunkStream {
        inner: Some(stream),
        limit,
        received: 0,
    })
}

/// Shared replayable stream buffer so concurrent reads (`res.text()`, `res.bytes()`, `res.body_stream()`)
/// and the final HTTP flush all observe the exact same stream bytes (matching Web `ReadableStream.tee()`).
#[derive(Clone)]
pub struct TeeBodyStream {
    state: Arc<futures_util::lock::Mutex<TeeStreamState>>,
}

enum TeeStreamSource {
    Bytes(BoxByteStream),
    #[cfg(not(target_arch = "wasm32"))]
    Chunks(BoxChunkStream),
}

struct TeeStreamState {
    source: Option<TeeStreamSource>,
    buffer: Vec<u8>,
    done: bool,
}

impl TeeBodyStream {
    /// Creates a replayable tee stream wrapping `stream`.
    pub fn new(stream: BoxByteStream) -> Self {
        Self {
            state: Arc::new(futures_util::lock::Mutex::new(TeeStreamState {
                source: Some(TeeStreamSource::Bytes(stream)),
                buffer: Vec::new(),
                done: false,
            })),
        }
    }

    /// Creates a replayable tee stream wrapping a dual-buffer [`BoxChunkStream`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn new_chunks(stream: BoxChunkStream) -> Self {
        Self {
            state: Arc::new(futures_util::lock::Mutex::new(TeeStreamState {
                source: Some(TeeStreamSource::Chunks(stream)),
                buffer: Vec::new(),
                done: false,
            })),
        }
    }

    /// Reads the complete stream bytes, caching them so concurrent or subsequent readers get identical bytes.
    pub async fn read_all(&self) -> Result<Vec<u8>, ServerError> {
        let mut guard = self.state.lock().await;
        if !guard.done {
            if let Some(source) = guard.source.take() {
                match source {
                    TeeStreamSource::Bytes(mut stream) => {
                        while let Some(chunk) = stream.next().await {
                            let bytes = chunk?;
                            guard.buffer.extend_from_slice(&bytes);
                        }
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    TeeStreamSource::Chunks(mut stream) => {
                        while let Some(chunk) = stream.next().await {
                            let bytes = chunk?;
                            guard.buffer.extend_from_slice(bytes.as_slice());
                        }
                    }
                }
            }
            guard.done = true;
        }
        Ok(guard.buffer.clone())
    }

    /// Consumes this [`TeeBodyStream`] into a [`FinalizedBody`] without buffering an
    /// uninspected stream and without cloning an already-buffered payload.
    pub async fn into_body(self) -> FinalizedBody {
        let mut guard = self.state.lock().await;
        if !guard.done
            && guard.buffer.is_empty()
            && let Some(source) = guard.source.take()
        {
            guard.done = true;
            #[cfg(not(target_arch = "wasm32"))]
            let stream = match source {
                TeeStreamSource::Bytes(s) => s,
                TeeStreamSource::Chunks(s) => {
                    Box::pin(s.map(|item| item.map(BodyChunk::into_bytes)))
                }
            };
            #[cfg(target_arch = "wasm32")]
            let TeeStreamSource::Bytes(stream) = source;
            return FinalizedBody::Stream(stream);
        }
        let buf = std::mem::take(&mut guard.buffer);
        if buf.is_empty() {
            FinalizedBody::Empty
        } else {
            FinalizedBody::Bytes(buf)
        }
    }

    /// Consumes this [`TeeBodyStream`] into a [`NativeFinalizedBody`], preserving native
    /// `ntex::util::Bytes` chunks for zero-copy handoff into `ntex` responses.
    #[cfg(not(target_arch = "wasm32"))]
    #[doc(hidden)]
    pub async fn into_native_body(self) -> NativeFinalizedBody {
        let mut guard = self.state.lock().await;
        if !guard.done
            && guard.buffer.is_empty()
            && let Some(source) = guard.source.take()
        {
            guard.done = true;
            let stream = match source {
                TeeStreamSource::Chunks(s) => s,
                TeeStreamSource::Bytes(s) => Box::pin(s.map(|item| item.map(BodyChunk::Bytes))),
            };
            return NativeFinalizedBody::Stream(stream);
        }
        let buf = std::mem::take(&mut guard.buffer);
        if buf.is_empty() {
            NativeFinalizedBody::Empty
        } else {
            NativeFinalizedBody::Bytes(buf)
        }
    }
}
