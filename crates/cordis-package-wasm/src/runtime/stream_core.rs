#[cfg(feature = "bridge-http")]
use cordis_core::lock::lock;
#[cfg(any(feature = "wasi-http", feature = "bridge-http"))]
use std::{
  collections::VecDeque,
  task::{Context as TaskContext, Poll, Waker},
};
#[cfg(feature = "bridge-http")]
use std::{
  pin::Pin,
  sync::{Arc, Mutex},
};

#[cfg(any(feature = "wasi-http", feature = "wasi-cloud", feature = "bridge-http", feature = "bridge-server"))]
#[derive(Debug, Clone, Copy)]
pub(crate) struct ByteCapTracker {
  bytes: usize,
  max_bytes: Option<usize>,
  #[cfg(feature = "wasi-http")]
  overflowed: bool,
}

#[cfg(any(feature = "wasi-http", feature = "wasi-cloud", feature = "bridge-http", feature = "bridge-server"))]
impl ByteCapTracker {
  #[inline]
  pub(crate) const fn new(max_bytes: Option<usize>) -> Self {
    Self {
      bytes: 0,
      max_bytes,
      #[cfg(feature = "wasi-http")]
      overflowed: false,
    }
  }
  #[cfg(feature = "wasi-http")]
  #[inline]
  pub(super) const fn max_bytes(&self) -> Option<usize> {
    self.max_bytes
  }
  #[cfg(feature = "wasi-http")]
  #[inline]
  pub(super) const fn is_overflowed(&self) -> bool {
    self.overflowed
  }
  #[inline]
  pub(super) fn check_advance(&self, add: usize) -> Result<usize, usize> {
    match self.max_bytes {
      Some(max) => match self.bytes.checked_add(add) {
        Some(next) if next <= max => Ok(next),
        _ => Err(max),
      },
      None => Ok(self.bytes.saturating_add(add)),
    }
  }
  #[cfg(any(feature = "wasi-http", feature = "bridge-http"))]
  #[inline]
  pub(super) fn commit(&mut self, next: usize) {
    self.bytes = next;
  }
  #[cfg(feature = "wasi-http")]
  #[inline]
  pub(super) fn mark_overflowed(&mut self) {
    self.overflowed = true;
  }
  #[cfg(any(feature = "wasi-cloud", feature = "bridge-http", feature = "bridge-server"))]
  #[inline]
  pub(crate) fn try_advance(&mut self, add: usize) -> Result<usize, usize> {
    match self.check_advance(add) {
      Ok(next) => {
        self.bytes = next;
        Ok(next)
      }
      Err(max) => {
        #[cfg(feature = "wasi-http")]
        {
          self.overflowed = true;
        }
        Err(max)
      }
    }
  }
}

#[cfg(any(feature = "wasi-http", feature = "bridge-http"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum QueuePushError {
  ReceiverDropped,
  Full,
}

#[cfg(any(feature = "wasi-http", feature = "bridge-http"))]
pub(super) struct BoundedAsyncQueue<T, E> {
  queue: VecDeque<Result<T, E>>,
  capacity: usize,
  closed: bool,
  receiver_dropped: bool,
  reader_waker: Option<Waker>,
  writer_waker: Option<Waker>,
}

#[cfg(any(feature = "wasi-http", feature = "bridge-http"))]
#[inline]
pub(super) fn wake_all(wakers: [Option<Waker>; 2]) {
  for w in wakers.into_iter().flatten() {
    w.wake();
  }
}

#[cfg(any(feature = "wasi-http", feature = "bridge-http"))]
impl<T, E> BoundedAsyncQueue<T, E> {
  pub(super) fn with_capacity(capacity: usize) -> Self {
    let cap = capacity.max(1);
    Self { queue: VecDeque::with_capacity(cap), capacity: cap, closed: false, receiver_dropped: false, reader_waker: None, writer_waker: None }
  }
  #[inline]
  pub(super) fn has_space(&self) -> bool {
    self.queue.len() < self.capacity
  }
  #[inline]
  pub(super) fn is_receiver_dropped(&self) -> bool {
    self.receiver_dropped
  }
  #[cfg(feature = "bridge-http")]
  #[inline]
  fn is_closed(&self) -> bool {
    self.closed
  }
  pub(super) fn poll_ready_write(&mut self, cx: &TaskContext<'_>) -> Poll<()> {
    if self.closed || self.receiver_dropped || self.has_space() {
      Poll::Ready(())
    } else {
      self.writer_waker = Some(cx.waker().clone());
      Poll::Pending
    }
  }
  pub(super) fn try_push(&mut self, item: T) -> Result<Option<Waker>, QueuePushError> {
    if self.receiver_dropped {
      return Err(QueuePushError::ReceiverDropped);
    }
    if !self.has_space() {
      return Err(QueuePushError::Full);
    }
    self.queue.push_back(Ok(item));
    Ok(self.reader_waker.take())
  }
  pub(super) fn close_with_error(&mut self, err: Option<E>) -> [Option<Waker>; 2] {
    self.closed = true;
    if let Some(err) = err {
      self.queue.push_back(Err(err));
    }
    [self.reader_waker.take(), self.writer_waker.take()]
  }
  pub(super) fn pop_front(&mut self) -> Option<(Result<T, E>, Option<Waker>)> {
    self.queue.pop_front().map(|item| (item, self.writer_waker.take()))
  }
  pub(super) fn register_reader(&mut self, cx: &TaskContext<'_>) {
    self.reader_waker = Some(cx.waker().clone());
  }
  pub(super) fn mark_receiver_dropped(&mut self) -> Option<Waker> {
    self.receiver_dropped = true;
    self.reader_waker = None;
    self.writer_waker.take()
  }
}

#[cfg(feature = "bridges")]
pub(crate) enum SharedSendOutcome {
  Written(u32),
  Overflow,
  Closed,
  Timeout,
}

#[cfg(feature = "bridges")]
pub(crate) async fn send_bounded_mpsc_chunk<Item, Err>(
  tx: &tokio::sync::mpsc::Sender<Result<Item, Err>>, bytes_written: &mut usize, max_total_bytes: usize, deadline: tokio::time::Instant, len: usize, make_item: impl FnOnce() -> Item, err_prefix: &str,
) -> Result<SharedSendOutcome, String> {
  let Some(next_total) = bytes_written.checked_add(len).filter(|&t| t <= max_total_bytes) else {
    return Ok(SharedSendOutcome::Overflow);
  };
  if len > 0 {
    match tokio::time::timeout_at(deadline, tx.send(Ok(make_item()))).await {
      Ok(Ok(())) => *bytes_written = next_total,
      Ok(Err(_)) => return Ok(SharedSendOutcome::Closed),
      Err(_) => return Ok(SharedSendOutcome::Timeout),
    }
  }
  u32::try_from(len).map(SharedSendOutcome::Written).map_err(|_| format!("{err_prefix} ({len} bytes) exceeds u32::MAX"))
}

#[cfg(feature = "bridge-http")]
struct SharedChunkQueueInner<T, E> {
  queue: BoundedAsyncQueue<T, E>,
  cap: ByteCapTracker,
}

#[cfg(feature = "bridge-http")]
pub(crate) struct SharedChunkQueue<T, E> {
  inner: Arc<Mutex<SharedChunkQueueInner<T, E>>>,
}

#[cfg(feature = "bridge-http")]
impl<T, E> Clone for SharedChunkQueue<T, E> {
  fn clone(&self) -> Self {
    Self { inner: Arc::clone(&self.inner) }
  }
}

#[cfg(feature = "bridge-http")]
impl<T, E> SharedChunkQueue<T, E> {
  pub(crate) fn new(capacity: usize, max_bytes: Option<usize>) -> Self {
    Self { inner: Arc::new(Mutex::new(SharedChunkQueueInner { queue: BoundedAsyncQueue::with_capacity(capacity), cap: ByteCapTracker::new(max_bytes) })) }
  }
  pub(crate) fn finish(&self) {
    let wakers = lock(&self.inner).queue.close_with_error(None);
    wake_all(wakers);
  }
  pub(crate) fn into_stream(self) -> impl futures_util::Stream<Item = Result<T, E>> {
    SharedChunkStream { inner: self.inner, done: false }
  }
  pub(crate) async fn send_chunk(&self, len: usize, make_item: impl FnOnce() -> T, deadline: tokio::time::Instant, chunk_label: &str) -> Result<SharedSendOutcome, String> {
    let written = u32::try_from(len).map_err(|_| format!("{chunk_label} ({len} bytes) exceeds u32 maximum"))?;
    let next_total = {
      let g = lock(&self.inner);
      if g.queue.is_receiver_dropped() || g.queue.is_closed() {
        return Ok(SharedSendOutcome::Closed);
      }
      match g.cap.check_advance(len) {
        Ok(next) => next,
        Err(_) => return Ok(SharedSendOutcome::Overflow),
      }
    };
    if len == 0 {
      return Ok(SharedSendOutcome::Written(0));
    }
    let inner = Arc::clone(&self.inner);
    let wait_ready = std::future::poll_fn(move |cx| lock(&inner).queue.poll_ready_write(cx));
    if tokio::time::timeout_at(deadline, wait_ready).await.is_err() {
      return Ok(SharedSendOutcome::Timeout);
    }
    let item = make_item();
    let wake_reader = {
      let mut g = lock(&self.inner);
      if g.queue.is_receiver_dropped() || g.queue.is_closed() {
        return Ok(SharedSendOutcome::Closed);
      }
      match g.queue.try_push(item) {
        Ok(waker) => {
          g.cap.commit(next_total);
          waker
        }
        Err(QueuePushError::ReceiverDropped) => return Ok(SharedSendOutcome::Closed),
        Err(QueuePushError::Full) => return Ok(SharedSendOutcome::Timeout),
      }
    };
    if let Some(w) = wake_reader {
      w.wake();
    }
    Ok(SharedSendOutcome::Written(written))
  }
}

#[cfg(feature = "bridge-http")]
struct SharedChunkStream<T, E> {
  inner: Arc<Mutex<SharedChunkQueueInner<T, E>>>,
  done: bool,
}

#[cfg(feature = "bridge-http")]
impl<T, E> futures_util::Stream for SharedChunkStream<T, E> {
  type Item = Result<T, E>;
  fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
    if self.done {
      return Poll::Ready(None);
    }
    let mut g = lock(&self.inner);
    if let Some((item, wake_writer)) = g.queue.pop_front() {
      drop(g);
      if let Some(w) = wake_writer {
        w.wake();
      }
      if item.is_err() {
        self.done = true;
      }
      return Poll::Ready(Some(item));
    }
    if g.queue.is_closed() {
      drop(g);
      self.done = true;
      return Poll::Ready(None);
    }
    g.queue.register_reader(cx);
    Poll::Pending
  }
}

#[cfg(feature = "bridge-http")]
impl<T, E> Drop for SharedChunkStream<T, E> {
  fn drop(&mut self) {
    let wake_writer = lock(&self.inner).queue.mark_receiver_dropped();
    if let Some(w) = wake_writer {
      w.wake();
    }
  }
}
