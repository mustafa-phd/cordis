use super::{DEFAULT_FS_WRITE_STREAM_TIMEOUT_MS, FS_WRITE_CHANNEL_CAPACITY, MAX_EXPIRED_FS_TOMBSTONES, MAX_FS_WRITE_STREAM_MULTIPLIER, WasmFsScope, map_fs_err};
use crate::bridges::{BridgeCleanupTarget, BridgeQuotaReservation, DeadlineBridgeTable, TaskAbortGuard, encode_rpc_bounded, register_bridge_cleanup, remove_owned_entry};
use crate::runtime::stream_core::{SharedSendOutcome, send_bounded_mpsc_chunk};
use crate::wire::fs::{
  WriteStreamAbortRequest as FsWriteStreamAbortRequest, WriteStreamAbortResponse as FsWriteStreamAbortResponse, WriteStreamChunkRequest as FsWriteStreamChunkRequest,
  WriteStreamChunkResponse as FsWriteStreamChunkResponse, WriteStreamFinishRequest as FsWriteStreamFinishRequest, WriteStreamOpenRequest as FsWriteStreamOpenRequest,
  WriteStreamOpenResponse as FsWriteStreamOpenResponse,
};
use cordis_core::lock::{lock, read, write};
use cordis_fs::{ByteStream, FsError, FsErrorCode, FsResult, WriteOptions, WriteSource};
use cordis_integrity::fxhash::FxHashMap;
use std::{
  collections::VecDeque,
  sync::atomic::{AtomicBool, AtomicU64, Ordering},
  sync::{Arc, Mutex, RwLock},
};
use tokio::sync::mpsc;

pub(super) struct FsWriteStreamState {
  tx: Option<mpsc::Sender<FsResult<Vec<u8>>>>,
  task: Option<tokio::task::JoinHandle<Result<(), String>>>,
  bytes_written: usize,
  max_total_bytes: usize,
}

pub(super) struct FsWriteStreamHandle {
  state: tokio::sync::Mutex<FsWriteStreamState>,
  cancel_tx: Mutex<Option<mpsc::Sender<FsResult<Vec<u8>>>>>,
  abort_handle: Mutex<Option<tokio::task::AbortHandle>>,
  deadline: tokio::time::Instant,
  timeout_ms: u64,
  finished: Arc<AtomicBool>,
}

#[derive(Default)]
pub(super) struct FsWriteStreamRegistry {
  pub(super) streams: DeadlineBridgeTable<Arc<FsWriteStreamHandle>>,
  expired_errors: FxHashMap<u64, (Option<u64>, String)>,
  expired_order: VecDeque<u64>,
}

impl FsWriteStreamRegistry {
  pub(super) fn record_expired_error(&mut self, id: u64, owner: Option<u64>, timeout_ms: u64) {
    let msg = format!("fs write stream {id} timed out after {timeout_ms}ms");
    if self.expired_errors.insert(id, (owner, msg)).is_none() {
      self.expired_order.push_back(id);
      while self.expired_errors.len() > MAX_EXPIRED_FS_TOMBSTONES {
        let Some(oldest) = self.expired_order.pop_front() else {
          break;
        };
        let _ = self.expired_errors.remove(&oldest);
      }
    }
  }

  pub(super) fn take_expired_error(&mut self, id: u64, caller: &crate::WasmRpcCallerContext) -> Option<String> {
    let belongs = self.expired_errors.get(&id).is_some_and(|(owner, _)| caller.is_host() || *owner == caller.owner_id());
    if belongs { self.expired_errors.remove(&id).map(|(_, msg)| msg) } else { None }
  }

  pub(super) fn clear_expired_error(&mut self, id: u64, caller: &crate::WasmRpcCallerContext) {
    let _ = self.take_expired_error(id, caller);
  }
}

impl FsWriteStreamHandle {
  pub(super) fn cancel(&self) {
    drop(lock(&self.cancel_tx).take());
    if let Ok(mut guard) = self.state.try_lock() {
      drop(guard.tx.take());
    }
    if let Some(abort_handle) = lock(&self.abort_handle).as_ref() {
      abort_handle.abort();
    }
  }

  pub(super) async fn finish_task(&self, mark_finished: bool) -> Option<Result<Result<(), String>, Option<tokio::task::JoinError>>> {
    let task = {
      let mut state = self.state.lock().await;
      if mark_finished {
        self.finished.store(true, Ordering::Release);
      }
      drop(lock(&self.cancel_tx).take());
      drop(state.tx.take());
      state.task.take()?
    };
    let mut abort_guard = TaskAbortGuard::new(task.abort_handle(), || {});
    match tokio::time::timeout_at(self.deadline, task).await {
      Ok(Ok(res)) => {
        abort_guard.disarm();
        Some(Ok(res))
      }
      Ok(Err(e)) => {
        abort_guard.disarm();
        Some(Err(Some(e)))
      }
      Err(_) => Some(Err(None)),
    }
  }
}

impl Drop for FsWriteStreamHandle {
  fn drop(&mut self) {
    drop(lock(&self.cancel_tx).take());
    if !self.finished.load(Ordering::Acquire)
      && let Some(abort_handle) = lock(&self.abort_handle).as_ref()
    {
      abort_handle.abort();
    }
  }
}

fn take_write_stream(registry: &Arc<RwLock<FsWriteStreamRegistry>>, id: u64, caller: &crate::WasmRpcCallerContext) -> Option<Arc<FsWriteStreamHandle>> {
  let mut handle = None;
  remove_owned_entry(registry, id, caller, |g| g.streams.table(), |g, i| g.streams.remove(i), |h| handle = Some(h));
  handle
}

fn fail_write_stream<T>(
  mut state: tokio::sync::MutexGuard<'_, FsWriteStreamState>, registry: &Arc<RwLock<FsWriteStreamRegistry>>, handle: &FsWriteStreamHandle, id: u64, msg: String,
) -> Result<T, String> {
  drop(state.tx.take());
  drop(state);
  let removed = write(registry).streams.remove(id);
  match removed {
    Some(entry) => entry.into_value_and_detach().cancel(),
    None => handle.cancel(),
  }
  Err(msg)
}

pub(super) async fn handle_write_stream_open(
  scope: &WasmFsScope, write_streams: &Arc<RwLock<FsWriteStreamRegistry>>, next_stream_id: &Arc<AtomicU64>, caller: &crate::WasmRpcCallerContext, max_bytes: usize, max_open_limit: usize,
  req: FsWriteStreamOpenRequest,
) -> Result<Vec<u8>, String> {
  let max_open = caller.max_open_http_streams().clamp(1, max_open_limit);
  let reservation = BridgeQuotaReservation::acquire(
    write_streams,
    caller.owner_id(),
    max_open,
    |g: &mut FsWriteStreamRegistry| &mut g.streams,
    |g, id, entry| g.record_expired_error(id, entry.owner, entry.value.timeout_ms),
    |h| h.cancel(),
    || format!("open fs write stream limit exceeded (max {max_open})"),
  )?;
  let url = scope.resolve_canonical_for_write(&req.path).await?;
  if scope.is_root_url(&url) || url.as_str().ends_with('/') {
    return Err(format!("cannot write directory {:?}", req.path));
  }
  let max_total_bytes = max_bytes.saturating_mul(MAX_FS_WRITE_STREAM_MULTIPLIER);
  let (tx, rx) = mpsc::channel::<FsResult<Vec<u8>>>(FS_WRITE_CHANNEL_CAPACITY);
  let finished = Arc::new(AtomicBool::new(false));
  let stream_id = next_stream_id.fetch_add(1, Ordering::Relaxed);
  let encoded = encode_rpc_bounded(&FsWriteStreamOpenResponse { stream_id }, max_bytes)?;
  let timeout_ms = DEFAULT_FS_WRITE_STREAM_TIMEOUT_MS;
  let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
  let (finished_rx, err_url) = (Arc::clone(&finished), url.clone());
  let byte_stream: ByteStream = Box::pin(futures_util::stream::unfold((rx, false, finished_rx, Some(err_url)), move |(mut rx, done, finished_rx, mut err_url)| async move {
    if done {
      return None;
    }
    match tokio::time::timeout_at(deadline, rx.recv()).await {
      Ok(Some(item)) => Some((item, (rx, false, finished_rx, err_url))),
      Ok(None) if finished_rx.load(Ordering::Acquire) => None,
      Ok(None) => Some((Err(FsError::new(FsErrorCode::Unknown, err_url.take(), "fs write stream aborted before finish")), (rx, true, finished_rx, None))),
      Err(_) => Some((Err(FsError::new(FsErrorCode::Unknown, err_url.take(), format!("fs write stream {stream_id} timed out after {timeout_ms}ms"))), (rx, true, finished_rx, None))),
    }
  }));
  let handle = Arc::new(FsWriteStreamHandle {
    state: tokio::sync::Mutex::new(FsWriteStreamState { tx: Some(tx.clone()), task: None, bytes_written: 0, max_total_bytes }),
    cancel_tx: Mutex::new(Some(tx)),
    abort_handle: Mutex::new(None),
    deadline,
    timeout_ms,
    finished,
  });
  {
    let mut state = handle.state.lock().await;
    reservation.commit_with_deadline(stream_id, Arc::clone(&handle), deadline, |g, id, entry| g.record_expired_error(id, entry.owner, entry.value.timeout_ms), |h| h.cancel());
    let (fs_clone, vp_owned) = (scope.fs().clone(), req.path);
    let task = tokio::spawn(async move {
      let write_opts = WriteOptions { atomic: true, ..Default::default() };
      fs_clone.write_file_with(url, WriteSource::Stream(byte_stream), write_opts).await.map(|_| ()).map_err(|e| map_fs_err(e, &vp_owned))
    });
    *lock(&handle.abort_handle) = Some(task.abort_handle());
    state.task = Some(task);
  }
  if let Err(err) = register_bridge_cleanup(
    BridgeCleanupTarget { ctx: caller.ctx(), state: write_streams, id: stream_id, label: "fs:write-stream", kind: "fs write stream" },
    |g| g.streams.table_mut(),
    |g, id| g.streams.remove(id),
    |h| h.cancel(),
  ) {
    let removed = write(write_streams).streams.remove(stream_id);
    if let Some(entry) = removed {
      entry.into_value_and_detach().cancel();
    } else {
      handle.cancel();
    }
    return Err(err);
  }
  Ok(encoded)
}

pub(super) async fn handle_write_stream_chunk(
  write_streams: &Arc<RwLock<FsWriteStreamRegistry>>, caller: &crate::WasmRpcCallerContext, max_bytes: usize, req: FsWriteStreamChunkRequest,
) -> Result<Vec<u8>, String> {
  if req.chunk.len() > max_bytes {
    return Err(format!("write stream chunk ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", req.chunk.len()));
  }
  let lookup = read(write_streams).streams.get_owned(req.stream_id, caller, "fs write stream");
  let handle = match lookup {
    Ok(h) => h,
    Err(err) => {
      if let Some(expired) = write(write_streams).take_expired_error(req.stream_id, caller) {
        return Err(expired);
      }
      return Err(err);
    }
  };
  let len = req.chunk.len();
  let mut state = handle.state.lock().await;
  let limit = state.max_total_bytes;
  let s = &mut *state;
  let Some(tx) = s.tx.as_ref() else {
    return Err(format!("fs write stream {} is already closed", req.stream_id));
  };
  match send_bounded_mpsc_chunk(tx, &mut s.bytes_written, limit, handle.deadline, len, || req.chunk, "write stream chunk").await? {
    SharedSendOutcome::Written(written) => encode_rpc_bounded(&FsWriteStreamChunkResponse { written }, max_bytes),
    SharedSendOutcome::Overflow => {
      let msg = format!("fs write stream {} exceeds maximum cumulative write size ({limit} bytes)", req.stream_id);
      fail_write_stream(state, write_streams, &handle, req.stream_id, msg)
    }
    SharedSendOutcome::Closed => {
      drop(state);
      let removed_entry = write(write_streams).streams.remove(req.stream_id);
      let removed = removed_entry.map(|entry| entry.into_value_and_detach());
      let h = removed.as_ref().unwrap_or(&handle);
      match h.finish_task(false).await {
        Some(Ok(Err(err))) => Err(err),
        Some(Err(Some(e))) => Err(format!("fs write stream task failed: {e}")),
        Some(Err(None)) => Err(format!("fs write stream {} timed out after {}ms", req.stream_id, h.timeout_ms)),
        _ => Err(format!("fs write stream {} writer closed unexpectedly", req.stream_id)),
      }
    }
    SharedSendOutcome::Timeout => {
      let msg = format!("fs write stream {} timed out after {}ms", req.stream_id, handle.timeout_ms);
      fail_write_stream(state, write_streams, &handle, req.stream_id, msg)
    }
  }
}

pub(super) async fn handle_write_stream_finish(write_streams: &Arc<RwLock<FsWriteStreamRegistry>>, caller: &crate::WasmRpcCallerContext, req: FsWriteStreamFinishRequest) -> Result<(), String> {
  let Some(handle) = take_write_stream(write_streams, req.stream_id, caller) else {
    if let Some(expired) = write(write_streams).take_expired_error(req.stream_id, caller) {
      return Err(expired);
    }
    return Err(format!("fs write stream {} not found", req.stream_id));
  };
  match handle.finish_task(true).await {
    None => Err(format!("fs write stream {} already finished", req.stream_id)),
    Some(Ok(res)) => res,
    Some(Err(Some(e))) => Err(format!("fs write stream task failed: {e}")),
    Some(Err(None)) => Err(format!("fs write stream {} finish timed out after {}ms", req.stream_id, handle.timeout_ms)),
  }
}

pub(super) async fn handle_write_stream_abort(
  write_streams: &Arc<RwLock<FsWriteStreamRegistry>>, caller: &crate::WasmRpcCallerContext, req: FsWriteStreamAbortRequest,
) -> Result<FsWriteStreamAbortResponse, String> {
  let handle = take_write_stream(write_streams, req.stream_id, caller);
  write(write_streams).clear_expired_error(req.stream_id, caller);
  let aborted = handle.is_some();
  if let Some(handle) = handle {
    let _ = handle.finish_task(false).await;
  }
  Ok(FsWriteStreamAbortResponse { aborted })
}
