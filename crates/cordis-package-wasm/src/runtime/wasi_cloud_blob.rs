use super::{
  store::{HostHeapBudget, HostHeapReservation, WasmStoreState, charge_host_call},
  stream_core::ByteCapTracker,
  wasi_cloud::{WasiCloudResourceGuard, blobstore_wit, drop_cloud_resource, lift_bounded_str, max_batch_items, push_cloud_resource, reserve_host_heap, run_with_opt_timeout, run_with_timeout_err},
};
use crate::stores::{BLOB_STREAM_CHUNK_BYTES, BlobObjectId, BlobReadStream, BlobStore, BlobWriteStream};
use cordis_core::lock::lock;
use cordis_http::Bytes;
use std::{
  future::Future,
  pin::Pin,
  sync::{Arc, Mutex},
  time::Duration,
};
use wasmtime::component::{ComponentType, Lift, Linker, Resource, ResourceType, WasmList, WasmStr};
use wasmtime_wasi::p2::{DynInputStream, DynOutputStream, InputStream, OutputStream, Pollable, StreamError, StreamResult};

const HOST_HEAP_BUDGET_ERR: &str = "WASI blobstore host heap budget exceeded";
const NO_STORE_ERR: &str = "blob store is not attached";
const MAX_READ_AHEAD_BYTES: usize = 256 * 1024;

// Required to be `pub` by `wasmtime::component::bindgen!` `with:` re-exports.
#[allow(unreachable_pub)]
pub struct WasiBlobContainer {
  name: String,
  _reservation: HostHeapReservation,
}

#[allow(unreachable_pub)]
pub struct WasiBlobObjectNameStream {
  names: Vec<String>,
  cursor: usize,
  _reservation: HostHeapReservation,
}

#[allow(unreachable_pub)]
pub struct WasiBlobIncomingValue {
  reader: Option<Box<dyn BlobReadStream>>,
  size: u64,
  _reservation: HostHeapReservation,
}

enum OutgoingSink {
  PreBuffered { chunks: Vec<u8>, reservation: HostHeapReservation, cap: ByteCapTracker },
  StreamingInline { writer: Box<dyn BlobWriteStream>, reservation: HostHeapReservation, cap: ByteCapTracker },
  StreamingIdle { writer: Box<dyn BlobWriteStream>, store: BlobStore, reservation: HostHeapReservation, cap: ByteCapTracker },
  StreamingInFlight { store: BlobStore, reservation: HostHeapReservation, cap: ByteCapTracker },
  Done,
}

struct OutgoingBlobState {
  sink: OutgoingSink,
  write_done: Arc<tokio::sync::Notify>,
  budget: HostHeapBudget,
  body_taken: bool,
  stream_open: bool,
  outgoing_dropped: bool,
  bound: bool,
  finished: bool,
  error: Option<String>,
  max_chunk_bytes: usize,
  max_call_duration: Option<Duration>,
}

impl Drop for OutgoingBlobState {
  fn drop(&mut self) {
    self.drop_idle_writer();
  }
}

impl OutgoingBlobState {
  fn drop_idle_writer(&mut self) {
    if let OutgoingSink::StreamingIdle { writer, store, .. } = std::mem::replace(&mut self.sink, OutgoingSink::Done) {
      store.spawn_blocking_drop(writer);
    }
  }
  fn new(budget: &HostHeapBudget, max_payload_bytes: usize, max_call_duration: Option<Duration>) -> Self {
    Self {
      sink: OutgoingSink::PreBuffered { chunks: Vec::new(), reservation: budget.empty_reservation(), cap: ByteCapTracker::new(Some(max_payload_bytes)) },
      write_done: Arc::new(tokio::sync::Notify::new()),
      budget: budget.clone(),
      body_taken: false,
      stream_open: false,
      outgoing_dropped: false,
      bound: false,
      finished: false,
      error: None,
      max_chunk_bytes: max_payload_bytes.clamp(1, BLOB_STREAM_CHUNK_BYTES),
      max_call_duration,
    }
  }
  fn abort_with(&mut self, msg: String) {
    if self.error.is_none() {
      self.error = Some(msg);
    }
    self.drop_idle_writer();
  }
  fn abort_err(&mut self, msg: impl Into<String>) -> StreamError {
    let msg = msg.into();
    self.abort_with(msg.clone());
    StreamError::LastOperationFailed(wasmtime::Error::msg(msg))
  }
  fn check_open(&self) -> StreamResult<()> {
    if self.finished {
      return Err(StreamError::Closed);
    }
    if let Some(ref err) = self.error {
      return Err(StreamError::LastOperationFailed(wasmtime::Error::msg(err.clone())));
    }
    Ok(())
  }
  fn bind_writer(&mut self, mut writer: Box<dyn BlobWriteStream>, store: BlobStore) -> Result<(), String> {
    if self.bound {
      return Err("outgoing-value already bound to a write-data operation".to_owned());
    }
    if self.finished {
      return Err("outgoing-value already finished".to_owned());
    }
    if let Some(ref err) = self.error {
      return Err(err.clone());
    }
    let (buffered, mut reservation) = match std::mem::replace(&mut self.sink, OutgoingSink::Done) {
      OutgoingSink::PreBuffered { chunks, reservation, .. } => (chunks, reservation),
      OutgoingSink::StreamingInline { .. } | OutgoingSink::StreamingIdle { .. } | OutgoingSink::StreamingInFlight { .. } | OutgoingSink::Done => (Vec::new(), self.budget.empty_reservation()),
    };
    if !store.buffers_in_memory() {
      reservation.release_all();
    }
    let mut cap = ByteCapTracker::new(None);
    if !buffered.is_empty() {
      if let Err(err) = writer.write_chunk(&buffered) {
        self.abort_with(err.clone());
        return Err(err);
      }
      let _ = cap.try_advance(buffered.len());
    }
    self.bound = true;
    self.sink = if store.is_blocking() { OutgoingSink::StreamingIdle { writer, store, reservation, cap } } else { OutgoingSink::StreamingInline { writer, reservation, cap } };
    Ok(())
  }
}

#[allow(unreachable_pub)]
pub struct WasiBlobOutgoingValue {
  state: Arc<Mutex<OutgoingBlobState>>,
  _reservation: HostHeapReservation,
}

type ReadTaskResult = (Box<dyn BlobReadStream>, Result<Option<Bytes>, String>);

enum BlobReadState {
  Inline(Box<dyn BlobReadStream>),
  Idle(Box<dyn BlobReadStream>),
  Reading(tokio::task::JoinHandle<ReadTaskResult>, usize),
  Done,
}

struct BlobInputStream {
  store: BlobStore,
  state: BlobReadState,
  pending: Bytes,
  read_ahead_reservation: HostHeapReservation,
  cap: ByteCapTracker,
  max_chunk_bytes: usize,
  max_call_duration: Option<Duration>,
  eof: bool,
  error: Option<String>,
  _cloud_guard: WasiCloudResourceGuard,
  _reservation: HostHeapReservation,
}

impl Drop for BlobInputStream {
  fn drop(&mut self) {
    if let BlobReadState::Idle(reader) = std::mem::replace(&mut self.state, BlobReadState::Done) {
      self.store.spawn_blocking_drop(reader);
    }
  }
}

impl BlobInputStream {
  fn finish_with(&mut self, err: Option<String>) {
    self.eof = true;
    self.error = err;
    self.state = BlobReadState::Done;
    if self.pending.is_empty() {
      self.read_ahead_reservation.release_all();
    }
  }
  fn fail_now(&mut self, err: String) -> StreamError {
    self.pending.clear();
    self.finish_with(None);
    StreamError::LastOperationFailed(wasmtime::Error::msg(err))
  }
}

impl InputStream for BlobInputStream {
  // ensures: Ok(b) => b.len() <= size
  fn read(&mut self, size: usize) -> StreamResult<Bytes> {
    if let Some(err) = self.error.take() {
      return Err(self.fail_now(err));
    }
    if self.eof && self.pending.is_empty() {
      return Err(StreamError::Closed);
    }
    if size == 0 {
      return Ok(Bytes::new());
    }
    if !self.pending.is_empty() {
      let take = size.min(self.pending.len());
      let out = self.pending.split_to(take);
      self.read_ahead_reservation.shrink(take);
      return Ok(out);
    }
    match &mut self.state {
      BlobReadState::Inline(reader) => {
        let want = size.min(self.max_chunk_bytes);
        match reader.read_chunk_bytes(want) {
          Ok(Some(chunk)) if chunk.len() > want => {
            let msg = format!("blob read stream returned {} bytes, exceeding requested limit ({want} bytes)", chunk.len());
            Err(self.fail_now(msg))
          }
          Ok(Some(chunk)) => {
            let _ = self.cap.try_advance(chunk.len());
            Ok(chunk)
          }
          Ok(None) => {
            self.finish_with(None);
            Err(StreamError::Closed)
          }
          Err(err) => Err(self.fail_now(err)),
        }
      }
      BlobReadState::Idle(_) | BlobReadState::Reading(_, _) => Ok(Bytes::new()),
      BlobReadState::Done => {
        self.eof = true;
        Err(StreamError::Closed)
      }
    }
  }
}

impl Pollable for BlobInputStream {
  fn ready<'life0, 'async_trait>(&'life0 mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
  where
    'life0: 'async_trait,
    Self: 'async_trait,
  {
    if self.eof || self.error.is_some() || !self.pending.is_empty() || matches!(self.state, BlobReadState::Inline(_) | BlobReadState::Done) {
      return Box::pin(std::future::ready(()));
    }
    Box::pin(async move {
      if !self.pending.is_empty() || self.eof || self.error.is_some() {
        return;
      }
      if matches!(self.state, BlobReadState::Idle(_)) {
        let permit = match run_with_timeout_err(self.max_call_duration, "blobstore read", self.store.blocking_sem().acquire_owned()).await {
          Ok(Ok(permit)) => permit,
          Ok(Err(_)) => {
            self.finish_with(Some("blobstore blocking executor closed".to_owned()));
            return;
          }
          Err(err) => {
            self.finish_with(Some(err));
            return;
          }
        };
        let BlobReadState::Idle(mut reader) = std::mem::replace(&mut self.state, BlobReadState::Done) else {
          return;
        };
        let remaining = usize::try_from(reader.size()).unwrap_or(usize::MAX);
        let want_window = self.max_chunk_bytes.saturating_mul(4).min(MAX_READ_AHEAD_BYTES);
        let target = if remaining == 0 { self.max_chunk_bytes } else { want_window.min(remaining) };
        let fallback = if remaining == 0 { self.max_chunk_bytes } else { self.max_chunk_bytes.min(remaining) };
        let want = if self.read_ahead_reservation.try_resize(target) {
          target
        } else if self.read_ahead_reservation.try_resize(fallback) {
          fallback
        } else {
          self.store.spawn_blocking_drop(reader);
          self.finish_with(Some(HOST_HEAP_BUDGET_ERR.to_owned()));
          return;
        };
        self.state = BlobReadState::Reading(
          tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let res = reader.read_chunk_bytes(want);
            (reader, res)
          }),
          want,
        );
      }
      if let BlobReadState::Reading(ref mut handle, want) = self.state {
        match run_with_timeout_err(self.max_call_duration, "blobstore read", handle).await {
          Ok(Ok((reader, Ok(Some(chunk))))) if chunk.len() > want => {
            let msg = format!("blob read stream returned {} bytes, exceeding requested limit ({want} bytes)", chunk.len());
            self.finish_with(Some(msg));
            self.store.spawn_blocking_drop(reader);
          }
          Ok(Ok((reader, Ok(Some(chunk))))) => {
            let _ = self.cap.try_advance(chunk.len());
            let _ = self.read_ahead_reservation.try_resize(chunk.len());
            self.pending = chunk;
            self.state = BlobReadState::Idle(reader);
          }
          Ok(Ok((_, Ok(None)))) => self.finish_with(None),
          Ok(Ok((_, Err(err)))) => self.finish_with(Some(err)),
          Ok(Err(join_err)) => self.finish_with(Some(format!("blobstore read task failed: {join_err}"))),
          Err(timeout_err) => self.finish_with(Some(timeout_err)),
        }
      }
    })
  }
}

struct BlobOutputStream {
  state: Arc<Mutex<OutgoingBlobState>>,
  _cloud_guard: WasiCloudResourceGuard,
  _reservation: HostHeapReservation,
}

impl Drop for BlobOutputStream {
  fn drop(&mut self) {
    let mut g = lock(&self.state);
    g.stream_open = false;
    if g.outgoing_dropped {
      g.finished = true;
      g.drop_idle_writer();
    }
  }
}

async fn wait_not_in_flight(state: &Arc<Mutex<OutgoingBlobState>>) {
  let notify = {
    let g = lock(state);
    if !matches!(g.sink, OutgoingSink::StreamingInFlight { .. }) {
      return;
    }
    Arc::clone(&g.write_done)
  };
  loop {
    let notified = notify.notified();
    tokio::pin!(notified);
    {
      let g = lock(state);
      if !matches!(g.sink, OutgoingSink::StreamingInFlight { .. }) {
        return;
      }
      notified.as_mut().enable();
    }
    notified.await;
  }
}

type BlockingWriteOutcome = Result<(Box<dyn BlobWriteStream>, Result<(), String>), String>;

fn complete_blocking_write(state_arc: &Arc<Mutex<OutgoingBlobState>>, store_bg: &BlobStore, write_done: &tokio::sync::Notify, res: BlockingWriteOutcome) {
  let mut g = lock(state_arc);
  match res {
    Ok((writer, Ok(()))) => {
      if g.finished || g.error.is_some() {
        g.sink = OutgoingSink::Done;
        store_bg.spawn_blocking_drop(writer);
      } else if let OutgoingSink::StreamingInFlight { store, reservation, cap } = std::mem::replace(&mut g.sink, OutgoingSink::Done) {
        g.sink = OutgoingSink::StreamingIdle { writer, store, reservation, cap };
      } else {
        store_bg.spawn_blocking_drop(writer);
      }
    }
    Ok((writer, Err(err))) => {
      g.abort_with(err);
      store_bg.spawn_blocking_drop(writer);
    }
    Err(err) => g.abort_with(err),
  }
  drop(g);
  write_done.notify_waiters();
}

fn run_blocking_write_chunk(
  mut writer: Box<dyn BlobWriteStream>, bytes: &[u8], permit: tokio::sync::OwnedSemaphorePermit, chunk_res: Option<HostHeapReservation>,
) -> (Box<dyn BlobWriteStream>, Result<(), String>) {
  let (_permit, _chunk_res) = (permit, chunk_res);
  let r = writer.write_chunk(bytes);
  (writer, r)
}

impl OutputStream for BlobOutputStream {
  fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
    let mut g = lock(&self.state);
    g.check_open()?;
    if bytes.is_empty() {
      return Ok(());
    }
    if bytes.len() > g.max_chunk_bytes {
      let msg = format!("blob stream write chunk ({} bytes) exceeds maximum allowed ({} bytes)", bytes.len(), g.max_chunk_bytes);
      return Err(g.abort_err(msg));
    }
    match std::mem::replace(&mut g.sink, OutgoingSink::Done) {
      OutgoingSink::PreBuffered { mut chunks, mut reservation, mut cap } => {
        if let Err(max) = cap.try_advance(bytes.len()) {
          return Err(g.abort_err(format!("buffered blob payload exceeds maximum allowed ({max} bytes) before write-data")));
        }
        if !reservation.try_grow(bytes.len()) {
          return Err(g.abort_err(HOST_HEAP_BUDGET_ERR));
        }
        chunks.extend_from_slice(&bytes);
        g.sink = OutgoingSink::PreBuffered { chunks, reservation, cap };
        Ok(())
      }
      OutgoingSink::StreamingInline { mut writer, mut reservation, mut cap } => {
        if !reservation.try_grow(bytes.len()) {
          return Err(g.abort_err(HOST_HEAP_BUDGET_ERR));
        }
        let _ = cap.try_advance(bytes.len());
        if let Err(err) = writer.write_chunk(&bytes) {
          return Err(g.abort_err(err));
        }
        g.sink = OutgoingSink::StreamingInline { writer, reservation, cap };
        Ok(())
      }
      OutgoingSink::StreamingIdle { writer, store, mut reservation, mut cap } => {
        let chunk_res = if store.buffers_in_memory() { reservation.try_grow(bytes.len()).then_some(None) } else { g.budget.try_reserve(bytes.len()).map(Some) };
        let Some(chunk_res) = chunk_res else {
          store.spawn_blocking_drop(writer);
          return Err(g.abort_err(HOST_HEAP_BUDGET_ERR));
        };
        let _ = cap.try_advance(bytes.len());
        let (sem, store_bg, state_arc, write_done) = (store.blocking_sem(), store.clone(), Arc::clone(&self.state), Arc::clone(&g.write_done));
        g.sink = OutgoingSink::StreamingInFlight { store, reservation, cap };
        drop(g);
        match sem.clone().try_acquire_owned() {
          Ok(permit) => {
            tokio::task::spawn_blocking(move || {
              let outcome =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || run_blocking_write_chunk(writer, &bytes, permit, chunk_res))).map_err(|_| "blobstore write task panicked".to_owned());
              complete_blocking_write(&state_arc, &store_bg, &write_done, outcome);
            });
          }
          Err(tokio::sync::TryAcquireError::NoPermits) => {
            tokio::spawn(async move {
              let res = match sem.acquire_owned().await {
                Ok(permit) => tokio::task::spawn_blocking(move || run_blocking_write_chunk(writer, &bytes, permit, chunk_res)).await.map_err(|e| format!("blobstore write task failed: {e}")),
                Err(_) => {
                  store_bg.spawn_blocking_drop(writer);
                  Err("blobstore blocking executor closed".to_owned())
                }
              };
              complete_blocking_write(&state_arc, &store_bg, &write_done, res);
            });
          }
          Err(tokio::sync::TryAcquireError::Closed) => {
            store_bg.spawn_blocking_drop(writer);
            complete_blocking_write(&state_arc, &store_bg, &write_done, Err("blobstore blocking executor closed".to_owned()));
          }
        }
        Ok(())
      }
      OutgoingSink::StreamingInFlight { store, reservation, cap } => {
        g.sink = OutgoingSink::StreamingInFlight { store, reservation, cap };
        Err(StreamError::Trap(wasmtime::Error::msg("cannot write to blob stream while previous write is in flight")))
      }
      OutgoingSink::Done => Err(StreamError::Closed),
    }
  }
  fn flush(&mut self) -> StreamResult<()> {
    lock(&self.state).check_open()
  }
  fn check_write(&mut self) -> StreamResult<usize> {
    let g = lock(&self.state);
    g.check_open()?;
    match &g.sink {
      OutgoingSink::StreamingInFlight { .. } => Ok(0),
      OutgoingSink::Done => Err(StreamError::Closed),
      OutgoingSink::PreBuffered { .. } | OutgoingSink::StreamingInline { .. } | OutgoingSink::StreamingIdle { .. } => Ok(g.max_chunk_bytes),
    }
  }
}

impl Pollable for BlobOutputStream {
  fn ready<'life0, 'async_trait>(&'life0 mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
  where
    'life0: 'async_trait,
    Self: 'async_trait,
  {
    let timeout = {
      let g = lock(&self.state);
      if !matches!(g.sink, OutgoingSink::StreamingInFlight { .. }) {
        return Box::pin(std::future::ready(()));
      }
      g.max_call_duration
    };
    let state = Arc::clone(&self.state);
    Box::pin(async move {
      if let Err(err) = run_with_timeout_err(timeout, "blobstore write", wait_not_in_flight(&state)).await {
        lock(&state).abort_with(err);
      }
    })
  }
}

#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyBlobObjectId {
  container: WasmStr,
  object: WasmStr,
}

fn lift_object_id(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, id: &LazyBlobObjectId) -> wasmtime::Result<Result<(BlobObjectId, HostHeapReservation), String>> {
  let (container, mut res) = match lift_bounded_str(store, &id.container, "blob container name")? {
    Ok(v) => v,
    Err(e) => return Ok(Err(e)),
  };
  let (object, obj_res) = match lift_bounded_str(store, &id.object, "blob object name")? {
    Ok(v) => v,
    Err(e) => return Ok(Err(e)),
  };
  res.absorb(obj_res);
  Ok(Ok((BlobObjectId { container, object }, res)))
}

fn resolve_store_and_container(state: &WasmStoreState, container: &str) -> Result<BlobStore, String> {
  state.caller_context.check_blob_container(container)?;
  state.blob_store.clone().ok_or_else(|| NO_STORE_ERR.to_owned())
}

fn resolve_container_handle(state: &WasmStoreState, res: &Resource<WasiBlobContainer>) -> wasmtime::Result<Result<(String, BlobStore, HostHeapReservation), String>> {
  let name_ref = state.wasi_table.get(res)?.name.as_str();
  let store = match resolve_store_and_container(state, name_ref) {
    Ok(s) => s,
    Err(e) => return Ok(Err(e)),
  };
  let reservation = match reserve_host_heap(state, name_ref.len()) {
    Ok(r) => r,
    Err(e) => return Ok(Err(e)),
  };
  Ok(Ok((name_ref.to_owned(), store, reservation)))
}

fn push_container(state: &mut WasmStoreState, name: String) -> Result<Resource<WasiBlobContainer>, String> {
  push_cloud_resource(state, name.len().max(1), HOST_HEAP_BUDGET_ERR, |_reservation| WasiBlobContainer { name, _reservation })
}

fn push_incoming_value(state: &mut WasmStoreState, reader: Box<dyn BlobReadStream>) -> Result<Resource<WasiBlobIncomingValue>, String> {
  let size = reader.size();
  push_cloud_resource(state, 64, HOST_HEAP_BUDGET_ERR, |_reservation| WasiBlobIncomingValue { reader: Some(reader), size, _reservation })
}

async fn run_blob_blocking<T: Send + 'static>(bs: BlobStore, timeout: Option<Duration>, label: &'static str, op: impl FnOnce(BlobStore) -> Result<T, String> + Send + 'static) -> Result<T, String> {
  run_with_timeout_err(timeout, label, bs.run_blocking(op)).await?
}

fn push_name_stream(state: &mut WasmStoreState, names: Vec<String>) -> Result<Resource<WasiBlobObjectNameStream>, String> {
  let total_bytes: usize = names.iter().map(String::len).fold(64usize, usize::saturating_add);
  push_cloud_resource(state, total_bytes, HOST_HEAP_BUDGET_ERR, |_reservation| WasiBlobObjectNameStream { names, cursor: 0, _reservation })
}

pub(super) fn add_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  use blobstore_wit::types::{ContainerMetadata, ObjectMetadata};
  {
    let mut inst = linker.instance("wasi:blobstore/types@0.2.0-draft")?;
    inst.resource_async("outgoing-value", ResourceType::host::<WasiBlobOutgoingValue>(), |mut store, rep| {
      Box::new(async move {
        let ov = {
          let d = store.data_mut();
          d.wasi_cloud_resources.take_owned(&mut d.wasi_table, Resource::<WasiBlobOutgoingValue>::new_own(rep)).map_err(wasmtime::Error::new)?
        };
        let should_wait = {
          let mut g = lock(&ov.state);
          g.outgoing_dropped = true;
          if g.stream_open {
            false
          } else {
            g.finished = true;
            true
          }
        };
        if should_wait {
          let timeout = store.data().caller_context.limits.max_call_duration;
          let _ = run_with_opt_timeout(timeout, wait_not_in_flight(&ov.state)).await;
          let idle_writer = {
            let mut g = lock(&ov.state);
            match std::mem::replace(&mut g.sink, OutgoingSink::Done) {
              OutgoingSink::StreamingIdle { writer, store, .. } => Some((writer, store)),
              other => {
                g.sink = other;
                None
              }
            }
          };
          if let Some((writer, blob_store)) = idle_writer {
            let _ = run_with_opt_timeout(
              timeout,
              blob_store.run_blocking(move |_| {
                drop(writer);
                Ok::<(), String>(())
              }),
            )
            .await;
          }
        }
        Ok(())
      })
    })?;
    inst.resource("incoming-value", ResourceType::host::<WasiBlobIncomingValue>(), drop_cloud_resource::<WasiBlobIncomingValue>)?;
    inst.func_wrap("[static]outgoing-value.new-outgoing-value", |mut store, (): ()| {
      charge_trap!(store, "wasi:blobstore/types@0.2.0-draft.outgoing-value.new-outgoing-value");
      let d = store.data_mut();
      let state = Arc::new(Mutex::new(OutgoingBlobState::new(&d.host_heap_budget, d.caller_context.max_payload_bytes(), d.caller_context.limits.max_call_duration)));
      let res = push_cloud_resource(d, 64, HOST_HEAP_BUDGET_ERR, |_reservation| WasiBlobOutgoingValue { state, _reservation }).map_err(wasmtime::Error::msg)?;
      Ok((res,))
    })?;
    inst.func_wrap("[method]outgoing-value.outgoing-value-write-body", |mut store, (this,): (Resource<WasiBlobOutgoingValue>,)| {
      if charge_host_call(&mut store, "wasi:blobstore/types@0.2.0-draft.outgoing-value.outgoing-value-write-body")?.is_err() {
        return Ok((Err(()),));
      }
      let d = store.data_mut();
      let state = Arc::clone(&d.wasi_table.get(&this)?.state);
      let Some(reservation) = d.host_heap_budget.try_reserve(64) else {
        return Ok((Err(()),));
      };
      {
        let mut g = lock(&state);
        if g.body_taken || g.finished {
          return Ok((Err(()),));
        }
        g.body_taken = true;
        g.stream_open = true;
      }
      let cloud_guard = d.wasi_cloud_resources.acquire_guard();
      let stream: DynOutputStream = Box::new(BlobOutputStream { state: Arc::clone(&state), _cloud_guard: cloud_guard, _reservation: reservation });
      match d.wasi_table.push(stream) {
        Ok(res) => Ok((Ok(res),)),
        Err(_) => {
          let mut g = lock(&state);
          g.body_taken = false;
          g.stream_open = false;
          Ok((Err(()),))
        }
      }
    })?;
    inst.func_wrap_async("[static]outgoing-value.finish", |mut store, (this,): (Resource<WasiBlobOutgoingValue>,)| {
      let charge_res = charge_host_call(&mut store, "wasi:blobstore/types@0.2.0-draft.outgoing-value.finish");
      let d = store.data_mut();
      let removed = d.wasi_cloud_resources.take_owned(&mut d.wasi_table, this);
      try_res_async!(try_trap_async!(charge_res));
      let WasiBlobOutgoingValue { state, _reservation } = try_trap_async!(removed);
      drop(_reservation);
      let Some(blob_store) = store.data().blob_store.clone() else {
        ready_ret!(Ok((Err(NO_STORE_ERR.to_owned()),)));
      };
      let timeout = store.data().caller_context.limits.max_call_duration;
      Box::new(async move {
        let label = "wasi:blobstore/types@0.2.0-draft.outgoing-value.finish";
        let res = run_with_timeout_err(timeout, label, async {
          wait_not_in_flight(&state).await;
          let writer = {
            let mut g = lock(&state);
            g.finished = true;
            if let Some(err) = g.error.take() {
              g.abort_with(err.clone());
              return Err(err);
            }
            if !g.bound {
              g.sink = OutgoingSink::Done;
              return Err("outgoing-value was not bound to a write-data operation".to_owned());
            }
            match std::mem::replace(&mut g.sink, OutgoingSink::Done) {
              OutgoingSink::StreamingInline { writer, reservation, .. } | OutgoingSink::StreamingIdle { writer, reservation, .. } => {
                drop(reservation);
                writer
              }
              OutgoingSink::PreBuffered { .. } | OutgoingSink::StreamingInFlight { .. } | OutgoingSink::Done => return Err("outgoing-value stream already closed".to_owned()),
            }
          };
          blob_store.run_blocking(move |_| writer.finish()).await
        })
        .await
        .and_then(|r| r);
        Ok((res,))
      })
    })?;
    inst.func_wrap_async("[static]incoming-value.incoming-value-consume-sync", |mut store, (this,): (Resource<WasiBlobIncomingValue>,)| {
      let charge_res = charge_host_call(&mut store, "wasi:blobstore/types@0.2.0-draft.incoming-value.incoming-value-consume-sync");
      let d = store.data_mut();
      let removed = d.wasi_cloud_resources.take_owned(&mut d.wasi_table, this);
      try_res_async!(try_trap_async!(charge_res));
      let WasiBlobIncomingValue { mut reader, size, _reservation } = try_trap_async!(removed);
      drop(_reservation);
      let max = store.data().caller_context.max_payload_bytes();
      if size > max as u64 {
        ready_ret!(Ok((Err(format!("blob incoming-value ({size} bytes) exceeds maximum allowed ({max} bytes) for sync read")),)));
      }
      let Some(mut reader) = reader.take() else {
        ready_ret!(Ok((Err("incoming-value already consumed".to_owned()),)));
      };
      let Some(blob_store) = store.data().blob_store.clone() else {
        ready_ret!(Ok((Err(NO_STORE_ERR.to_owned()),)));
      };
      let initial_cap = usize::try_from(size).unwrap_or(0).min(max);
      let Some(mut payload_reservation) = store.data().host_heap_budget.try_reserve(initial_cap) else {
        ready_ret!(Ok((Err(HOST_HEAP_BUDGET_ERR.to_owned()),)));
      };
      let timeout = store.data().caller_context.limits.max_call_duration;
      Box::new(async move {
        let res = run_blob_blocking(blob_store, timeout, "wasi:blobstore/types@0.2.0-draft.incoming-value.incoming-value-consume-sync", move |_| {
          let mut out = Vec::with_capacity(initial_cap);
          let mut cap = ByteCapTracker::new(Some(max));
          while let Some(chunk) = reader.read_chunk(BLOB_STREAM_CHUNK_BYTES)? {
            cap.try_advance(chunk.len()).map_err(|m| format!("blob incoming-value exceeds maximum allowed ({m} bytes)"))?;
            let next_len = out.len().saturating_add(chunk.len());
            if next_len > payload_reservation.bytes() && !payload_reservation.try_resize(next_len) {
              return Err(HOST_HEAP_BUDGET_ERR.to_owned());
            }
            out.extend_from_slice(&chunk);
          }
          payload_reservation.try_resize(out.len());
          Ok((out, payload_reservation))
        })
        .await;
        match res {
          Ok((out, reservation)) => {
            store.data_mut().retain_lowering_reservation(reservation);
            Ok((Ok(out),))
          }
          Err(err) => Ok((Err(err),)),
        }
      })
    })?;
    inst.func_wrap("[static]incoming-value.incoming-value-consume-async", |mut store, (this,): (Resource<WasiBlobIncomingValue>,)| {
      let charge_res = charge_host_call(&mut store, "wasi:blobstore/types@0.2.0-draft.incoming-value.incoming-value-consume-async")?;
      let d = store.data_mut();
      let removed = d.wasi_cloud_resources.take_owned(&mut d.wasi_table, this);
      try_res_sync!(charge_res);
      let WasiBlobIncomingValue { mut reader, size: _, _reservation } = removed?;
      let Some(reader) = reader.take() else {
        return Ok((Err("incoming-value already consumed".to_owned()),));
      };
      let Some(blob_store) = d.blob_store.clone() else {
        return Ok((Err(NO_STORE_ERR.to_owned()),));
      };
      let max_chunk_bytes = d.caller_context.max_payload_bytes().clamp(1, BLOB_STREAM_CHUNK_BYTES);
      let max_call_duration = d.caller_context.limits.max_call_duration;
      let state = if blob_store.is_blocking() { BlobReadState::Idle(reader) } else { BlobReadState::Inline(reader) };
      let cloud_guard = d.wasi_cloud_resources.acquire_guard();
      let read_ahead_reservation = d.host_heap_budget.empty_reservation();
      let stream: DynInputStream = Box::new(BlobInputStream {
        store: blob_store,
        state,
        pending: Bytes::new(),
        read_ahead_reservation,
        cap: ByteCapTracker::new(None),
        max_chunk_bytes,
        max_call_duration,
        eof: false,
        error: None,
        _cloud_guard: cloud_guard,
        _reservation,
      });
      match d.wasi_table.push(stream) {
        Ok(res) => Ok((Ok(res),)),
        Err(e) => Ok((Err(format!("WASI resource table limit exceeded: {e}")),)),
      }
    })?;
    inst.func_wrap("[method]incoming-value.size", |mut store, (this,): (Resource<WasiBlobIncomingValue>,)| {
      charge_trap!(store, "wasi:blobstore/types@0.2.0-draft.incoming-value.size");
      Ok((store.data().wasi_table.get(&this)?.size,))
    })?;
  }
  {
    let mut inst = linker.instance("wasi:blobstore/container@0.2.0-draft")?;
    inst.resource("container", ResourceType::host::<WasiBlobContainer>(), drop_cloud_resource::<WasiBlobContainer>)?;
    inst.resource("stream-object-names", ResourceType::host::<WasiBlobObjectNameStream>(), drop_cloud_resource::<WasiBlobObjectNameStream>)?;
    macro_rules! wrap_container_obj_op {
      ($name:literal, $metric:literal, |$s:ident, $c:ident, $o:ident| $body:expr) => {
        inst.func_wrap_async($name, |mut store, (this, obj): (Resource<WasiBlobContainer>, WasmStr)| {
          charge_async!(store, $metric);
          let ($o, _obj_res) = try_res_async!(try_trap_async!(lift_bounded_str(&store, &obj, "blob object name")));
          let ($c, bs, _cname_res) = try_res_async!(try_trap_async!(resolve_container_handle(store.data(), &this)));
          let timeout = store.data().caller_context.limits.max_call_duration;
          Box::new(async move {
            let (_obj_res, _cname_res) = (_obj_res, _cname_res);
            Ok((run_blob_blocking(bs, timeout, $metric, move |$s| $body).await,))
          })
        })?;
      };
    }
    inst.func_wrap("[method]container.name", |mut store, (this,): (Resource<WasiBlobContainer>,)| {
      charge_sync!(store, "wasi:blobstore/container@0.2.0-draft.container.name");
      let (name, _bs, reservation) = try_res_sync!(resolve_container_handle(store.data(), &this)?);
      store.data_mut().retain_lowering_reservation(reservation);
      Ok((Ok(name),))
    })?;
    inst.func_wrap_async("[method]container.info", |mut store, (this,): (Resource<WasiBlobContainer>,)| {
      let metric = "wasi:blobstore/container@0.2.0-draft.container.info";
      charge_async!(store, metric);
      let (name, bs, cname_res) = try_res_async!(try_trap_async!(resolve_container_handle(store.data(), &this)));
      let timeout = store.data().caller_context.limits.max_call_duration;
      Box::new(async move {
        let res = run_blob_blocking(bs, timeout, metric, move |s| s.get_container_info(&name)).await;
        drop(cname_res);
        match res {
          Ok(m) => match reserve_host_heap(store.data(), m.name.len()) {
            Ok(res) => {
              store.data_mut().retain_lowering_reservation(res);
              Ok((Ok(ContainerMetadata { name: m.name, created_at: m.created_at }),))
            }
            Err(err) => Ok((Err(err),)),
          },
          Err(err) => Ok((Err(err),)),
        }
      })
    })?;
    inst.func_wrap_async("[method]container.get-data", |mut store, (this, obj, start, end): (Resource<WasiBlobContainer>, WasmStr, u64, u64)| {
      let metric = "wasi:blobstore/container@0.2.0-draft.container.get-data";
      charge_async!(store, metric);
      let (obj_name, obj_res) = try_res_async!(try_trap_async!(lift_bounded_str(&store, &obj, "blob object name")));
      let (cname, bs, cname_res) = try_res_async!(try_trap_async!(resolve_container_handle(store.data(), &this)));
      let timeout = store.data().caller_context.limits.max_call_duration;
      Box::new(async move {
        let reader = {
          let (_obj_res, _cname_res) = (obj_res, cname_res);
          match run_blob_blocking(bs, timeout, metric, move |s| s.open_read(&cname, &obj_name, start, end)).await {
            Ok(r) => r,
            Err(err) => return Ok((Err(err),)),
          }
        };
        Ok((push_incoming_value(store.data_mut(), reader),))
      })
    })?;
    inst.func_wrap_async("[method]container.write-data", |mut store, (this, obj, out): (Resource<WasiBlobContainer>, WasmStr, Resource<WasiBlobOutgoingValue>)| {
      let metric = "wasi:blobstore/container@0.2.0-draft.container.write-data";
      charge_async!(store, metric);
      let (obj_name, obj_res) = try_res_async!(try_trap_async!(lift_bounded_str(&store, &obj, "blob object name")));
      let (cname, bs, cname_res) = try_res_async!(try_trap_async!(resolve_container_handle(store.data(), &this)));
      let out_state = Arc::clone(&try_trap_async!(store.data().wasi_table.get(&out)).state);
      let timeout = store.data().caller_context.limits.max_call_duration;
      Box::new(async move {
        let (_obj_res, _cname_res) = (obj_res, cname_res);
        let res = run_blob_blocking(bs, timeout, metric, move |s| {
          let writer = s.begin_write(&cname, &obj_name)?;
          lock(&out_state).bind_writer(writer, s)
        })
        .await;
        Ok((res,))
      })
    })?;
    inst.func_wrap_async("[method]container.list-objects", |mut store, (this,): (Resource<WasiBlobContainer>,)| {
      let metric = "wasi:blobstore/container@0.2.0-draft.container.list-objects";
      charge_async!(store, metric);
      let (cname, bs, cname_res) = try_res_async!(try_trap_async!(resolve_container_handle(store.data(), &this)));
      let timeout = store.data().caller_context.limits.max_call_duration;
      Box::new(async move {
        let names = {
          let _cname_res = cname_res;
          match run_blob_blocking(bs, timeout, metric, move |s| s.list_objects(&cname)).await {
            Ok(n) => n,
            Err(err) => return Ok((Err(err),)),
          }
        };
        Ok((push_name_stream(store.data_mut(), names),))
      })
    })?;
    wrap_container_obj_op!("[method]container.delete-object", "wasi:blobstore/container@0.2.0-draft.container.delete-object", |s, c, o| s.delete_object(&c, &o));
    inst.func_wrap_async("[method]container.delete-objects", |mut store, (this, objs): (Resource<WasiBlobContainer>, WasmList<WasmStr>)| {
      charge_async!(store, "wasi:blobstore/container@0.2.0-draft.container.delete-objects");
      let max_batch = max_batch_items(store.data());
      if objs.len() > max_batch {
        ready_ret!(Ok((Err(format!("delete-objects batch size ({}) exceeds maximum allowed ({max_batch} items)", objs.len())),)));
      }
      let max = store.data().caller_context.max_payload_bytes();
      let mut cap = ByteCapTracker::new(Some(max));
      let mut heap_reservation = store.data().host_heap_budget.empty_reservation();
      let count = objs.len();
      if count > 0 && !heap_reservation.try_grow(count.saturating_mul(size_of::<String>())) {
        ready_ret!(Ok((Err(HOST_HEAP_BUDGET_ERR.to_owned()),)));
      }
      let mut names = Vec::with_capacity(count);
      for i in 0..count {
        let Some(item) = objs.get(&mut store, i) else {
          break;
        };
        let item = try_trap_async!(item);
        let (s, s_res) = try_res_async!(try_trap_async!(lift_bounded_str(&store, &item, "blob object name")));
        if let Err(m) = cap.try_advance(s.len()) {
          ready_ret!(Ok((Err(format!("delete-objects payload exceeds maximum allowed ({m} bytes)")),)));
        }
        heap_reservation.absorb(s_res);
        names.push(s);
      }
      let (cname, bs, cname_res) = try_res_async!(try_trap_async!(resolve_container_handle(store.data(), &this)));
      heap_reservation.absorb(cname_res);
      let timeout = store.data().caller_context.limits.max_call_duration;
      Box::new(async move {
        let _heap_reservation = heap_reservation;
        Ok((run_blob_blocking(bs, timeout, "wasi:blobstore/container@0.2.0-draft.container.delete-objects", move |s| s.delete_objects(&cname, &names)).await,))
      })
    })?;
    wrap_container_obj_op!("[method]container.has-object", "wasi:blobstore/container@0.2.0-draft.container.has-object", |s, c, o| s.has_object(&c, &o));
    inst.func_wrap_async("[method]container.object-info", |mut store, (this, obj): (Resource<WasiBlobContainer>, WasmStr)| {
      let metric = "wasi:blobstore/container@0.2.0-draft.container.object-info";
      charge_async!(store, metric);
      let (obj_name, obj_res) = try_res_async!(try_trap_async!(lift_bounded_str(&store, &obj, "blob object name")));
      let (cname, bs, cname_res) = try_res_async!(try_trap_async!(resolve_container_handle(store.data(), &this)));
      let timeout = store.data().caller_context.limits.max_call_duration;
      Box::new(async move {
        let res = run_blob_blocking(bs, timeout, metric, move |s| s.object_info(&cname, &obj_name)).await;
        drop(obj_res);
        drop(cname_res);
        match res {
          Ok(m) => match reserve_host_heap(store.data(), m.name.len().saturating_add(m.container.len())) {
            Ok(res) => {
              store.data_mut().retain_lowering_reservation(res);
              Ok((Ok(ObjectMetadata { name: m.name, container: m.container, created_at: m.created_at, size: m.size }),))
            }
            Err(err) => Ok((Err(err),)),
          },
          Err(err) => Ok((Err(err),)),
        }
      })
    })?;
    inst.func_wrap_async("[method]container.clear", |mut store, (this,): (Resource<WasiBlobContainer>,)| {
      let metric = "wasi:blobstore/container@0.2.0-draft.container.clear";
      charge_async!(store, metric);
      let (cname, bs, cname_res) = try_res_async!(try_trap_async!(resolve_container_handle(store.data(), &this)));
      let timeout = store.data().caller_context.limits.max_call_duration;
      Box::new(async move {
        let _cname_res = cname_res;
        Ok((run_blob_blocking(bs, timeout, metric, move |s| s.clear(&cname)).await,))
      })
    })?;
    inst.func_wrap("[method]stream-object-names.read-stream-object-names", |mut store, (this, len): (Resource<WasiBlobObjectNameStream>, u64)| {
      charge_sync!(store, "wasi:blobstore/container@0.2.0-draft.stream-object-names.read-stream-object-names");
      let max_payload = store.data().caller_context.max_payload_bytes();
      let stream = store.data_mut().wasi_table.get_mut(&this)?;
      let want = usize::try_from(len).unwrap_or(usize::MAX);
      let mut out = Vec::new();
      let mut cap = ByteCapTracker::new(Some(max_payload));
      while out.len() < want && stream.cursor < stream.names.len() {
        let name = &stream.names[stream.cursor];
        if !out.is_empty() && cap.try_advance(name.len()).is_err() {
          break;
        }
        if out.is_empty() {
          let _ = cap.try_advance(name.len());
        }
        out.push(std::mem::take(&mut stream.names[stream.cursor]));
        stream.cursor += 1;
      }
      let end = stream.cursor >= stream.names.len();
      Ok((Ok((out, end)),))
    })?;
    inst.func_wrap("[method]stream-object-names.skip-stream-object-names", |mut store, (this, num): (Resource<WasiBlobObjectNameStream>, u64)| {
      charge_sync!(store, "wasi:blobstore/container@0.2.0-draft.stream-object-names.skip-stream-object-names");
      let stream = store.data_mut().wasi_table.get_mut(&this)?;
      let rem = stream.names.len().saturating_sub(stream.cursor);
      let skip = usize::try_from(num).unwrap_or(usize::MAX).min(rem);
      stream.cursor = stream.cursor.saturating_add(skip);
      let end = stream.cursor >= stream.names.len();
      Ok((Ok((skip as u64, end)),))
    })?;
  }
  {
    let mut inst = linker.instance("wasi:blobstore/blobstore@0.2.0-draft")?;
    macro_rules! wrap_container_handle_op {
      ($name:literal, $metric:literal, $op:ident) => {
        inst.func_wrap_async($name, |mut store, (name,): (WasmStr,)| {
          charge_async!(store, $metric);
          let (cname, cname_res) = try_res_async!(try_trap_async!(lift_bounded_str(&store, &name, "blob container name")));
          let bs = try_res_async!(resolve_store_and_container(store.data(), &cname));
          let timeout = store.data().caller_context.limits.max_call_duration;
          let cname_bg = cname.clone();
          Box::new(async move {
            let res = run_blob_blocking(bs, timeout, $metric, move |s| s.$op(&cname_bg)).await;
            drop(cname_res);
            if let Err(err) = res {
              return Ok((Err(err),));
            }
            Ok((push_container(store.data_mut(), cname),))
          })
        })?;
      };
    }
    macro_rules! wrap_container_op {
      ($name:literal, $metric:literal, $op:ident) => {
        inst.func_wrap_async($name, |mut store, (name,): (WasmStr,)| {
          charge_async!(store, $metric);
          let (cname, cname_res) = try_res_async!(try_trap_async!(lift_bounded_str(&store, &name, "blob container name")));
          let bs = try_res_async!(resolve_store_and_container(store.data(), &cname));
          let timeout = store.data().caller_context.limits.max_call_duration;
          Box::new(async move {
            let _cname_res = cname_res;
            Ok((run_blob_blocking(bs, timeout, $metric, move |s| s.$op(&cname)).await,))
          })
        })?;
      };
    }
    macro_rules! wrap_transfer_op {
      ($name:literal, $metric:literal, $op:ident) => {
        inst.func_wrap_async($name, |mut store, (src, dest): (LazyBlobObjectId, LazyBlobObjectId)| {
          charge_async!(store, $metric);
          let (src_id, src_res) = try_res_async!(try_trap_async!(lift_object_id(&store, &src)));
          let (dest_id, dest_res) = try_res_async!(try_trap_async!(lift_object_id(&store, &dest)));
          try_res_async!(store.data().caller_context.check_blob_container(&src_id.container));
          let bs = try_res_async!(resolve_store_and_container(store.data(), &dest_id.container));
          let timeout = store.data().caller_context.limits.max_call_duration;
          Box::new(async move {
            let (_src_res, _dest_res) = (src_res, dest_res);
            Ok((run_blob_blocking(bs, timeout, $metric, move |s| s.$op(&src_id, &dest_id)).await,))
          })
        })?;
      };
    }
    wrap_container_handle_op!("create-container", "wasi:blobstore/blobstore@0.2.0-draft.create-container", create_container);
    wrap_container_handle_op!("get-container", "wasi:blobstore/blobstore@0.2.0-draft.get-container", get_container_info);
    wrap_container_op!("delete-container", "wasi:blobstore/blobstore@0.2.0-draft.delete-container", delete_container);
    wrap_container_op!("container-exists", "wasi:blobstore/blobstore@0.2.0-draft.container-exists", container_exists);
    wrap_transfer_op!("copy-object", "wasi:blobstore/blobstore@0.2.0-draft.copy-object", copy_object);
    wrap_transfer_op!("move-object", "wasi:blobstore/blobstore@0.2.0-draft.move-object", move_object);
  }
  Ok(())
}
