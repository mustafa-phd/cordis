use bytes::Bytes;
use std::{
  collections::VecDeque,
  fmt,
  future::Future,
  io,
  pin::Pin,
  sync::{Arc, Mutex},
  task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};

pub(crate) enum UpgradeWriteCmd {
  Data(Bytes),
  Flush(oneshot::Sender<io::Result<()>>),
  Shutdown(oneshot::Sender<io::Result<()>>),
}

type ReserveFut = Pin<Box<dyn Future<Output = Result<mpsc::OwnedPermit<UpgradeWriteCmd>, mpsc::error::SendError<()>>> + Send>>;

enum PendingAck {
  Flush(oneshot::Receiver<io::Result<()>>),
  Shutdown(oneshot::Receiver<io::Result<()>>),
}

pub(crate) type UpgradeWriteErr = Arc<Mutex<Option<(io::ErrorKind, String)>>>;

/// Bidirectional async byte stream obtained from an HTTP `101 Switching Protocols` response
/// via [`crate::HttpResponse::upgrade`].
pub struct Upgraded {
  read_buf: VecDeque<Bytes>,
  read_rx: mpsc::Receiver<Result<Bytes, io::Error>>,
  read_eof: bool,
  write_tx: Option<mpsc::Sender<UpgradeWriteCmd>>,
  write_reserve: Option<ReserveFut>,
  pending_ack: Option<PendingAck>,
  write_err: UpgradeWriteErr,
  shutdown_done: bool,
}

impl fmt::Debug for Upgraded {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Upgraded").field("buffered_chunks", &self.read_buf.len()).field("read_eof", &self.read_eof).field("shutdown_done", &self.shutdown_done).finish()
  }
}

impl Upgraded {
  pub(crate) fn new(initial_chunks: VecDeque<Bytes>, read_rx: mpsc::Receiver<Result<Bytes, io::Error>>, read_eof: bool, write_tx: mpsc::Sender<UpgradeWriteCmd>, write_err: UpgradeWriteErr) -> Self {
    Self { read_buf: initial_chunks, read_rx, read_eof, write_tx: Some(write_tx), write_reserve: None, pending_ack: None, write_err, shutdown_done: false }
  }

  fn take_write_err(&self) -> Option<io::Error> {
    self.write_err.lock().ok().and_then(|mut g| g.take()).map(|(kind, msg)| io::Error::new(kind, msg))
  }

  fn closed_write_err(&self) -> io::Error {
    self.take_write_err().unwrap_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "upgraded connection closed"))
  }

  fn poll_write_permit(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<mpsc::OwnedPermit<UpgradeWriteCmd>>> {
    if let Some(fut) = self.write_reserve.as_mut() {
      let res = ready!(fut.as_mut().poll(cx));
      self.write_reserve = None;
      return Poll::Ready(res.map_err(|_| self.closed_write_err()));
    }
    let Some(tx) = self.write_tx.as_ref() else {
      return Poll::Ready(Err(self.closed_write_err()));
    };
    match tx.clone().try_reserve_owned() {
      Ok(permit) => Poll::Ready(Ok(permit)),
      Err(mpsc::error::TrySendError::Full(_)) => {
        let mut fut: ReserveFut = Box::pin(tx.clone().reserve_owned());
        match fut.as_mut().poll(cx) {
          Poll::Ready(res) => Poll::Ready(res.map_err(|_| self.closed_write_err())),
          Poll::Pending => {
            self.write_reserve = Some(fut);
            Poll::Pending
          }
        }
      }
      Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(self.closed_write_err())),
    }
  }
}

impl AsyncRead for Upgraded {
  fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
    let this = self.get_mut();
    if buf.remaining() == 0 {
      return Poll::Ready(Ok(()));
    }
    while let Some(mut front) = this.read_buf.pop_front() {
      if front.is_empty() {
        continue;
      }
      let take = front.len().min(buf.remaining());
      buf.put_slice(&front.split_to(take));
      if !front.is_empty() {
        this.read_buf.push_front(front);
      }
      return Poll::Ready(Ok(()));
    }
    if this.read_eof {
      return Poll::Ready(Ok(()));
    }
    loop {
      match ready!(this.read_rx.poll_recv(cx)) {
        None => {
          this.read_eof = true;
          return Poll::Ready(Ok(()));
        }
        Some(Err(err)) => {
          this.read_eof = true;
          return Poll::Ready(Err(err));
        }
        Some(Ok(mut chunk)) => {
          if chunk.is_empty() {
            continue;
          }
          let take = chunk.len().min(buf.remaining());
          buf.put_slice(&chunk.split_to(take));
          if !chunk.is_empty() {
            this.read_buf.push_front(chunk);
          }
          return Poll::Ready(Ok(()));
        }
      }
    }
  }
}

impl AsyncWrite for Upgraded {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    if let Some(err) = this.take_write_err() {
      return Poll::Ready(Err(err));
    }
    if this.shutdown_done {
      return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "upgraded connection shut down")));
    }
    if buf.is_empty() {
      return Poll::Ready(Ok(0));
    }
    let permit = ready!(this.poll_write_permit(cx))?;
    permit.send(UpgradeWriteCmd::Data(Bytes::copy_from_slice(buf)));
    Poll::Ready(Ok(buf.len()))
  }

  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let this = self.get_mut();
    if let Some(err) = this.take_write_err() {
      return Poll::Ready(Err(err));
    }
    if this.pending_ack.is_none() {
      if this.shutdown_done {
        return Poll::Ready(Ok(()));
      }
      let permit = ready!(this.poll_write_permit(cx))?;
      let (tx, rx) = oneshot::channel();
      permit.send(UpgradeWriteCmd::Flush(tx));
      this.pending_ack = Some(PendingAck::Flush(rx));
    }
    let rx = match this.pending_ack.as_mut() {
      Some(PendingAck::Flush(rx) | PendingAck::Shutdown(rx)) => rx,
      None => return Poll::Ready(Ok(())),
    };
    let res = ready!(Pin::new(rx).poll(cx));
    this.pending_ack = None;
    Poll::Ready(res.unwrap_or_else(|_| Err(this.closed_write_err())))
  }

  fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let this = self.get_mut();
    if this.shutdown_done && this.pending_ack.is_none() {
      return Poll::Ready(Ok(()));
    }
    if matches!(this.pending_ack, Some(PendingAck::Flush(_))) {
      this.pending_ack = None;
    }
    if this.pending_ack.is_none() {
      let permit = match ready!(this.poll_write_permit(cx)) {
        Ok(p) => p,
        Err(_) => {
          this.write_tx = None;
          this.shutdown_done = true;
          return Poll::Ready(Ok(()));
        }
      };
      let (tx, rx) = oneshot::channel();
      permit.send(UpgradeWriteCmd::Shutdown(tx));
      this.write_tx = None;
      this.shutdown_done = true;
      this.pending_ack = Some(PendingAck::Shutdown(rx));
    }
    let Some(PendingAck::Shutdown(rx)) = this.pending_ack.as_mut() else {
      return Poll::Ready(Ok(()));
    };
    let res = ready!(Pin::new(rx).poll(cx));
    this.pending_ack = None;
    Poll::Ready(res.unwrap_or(Ok(())))
  }
}
