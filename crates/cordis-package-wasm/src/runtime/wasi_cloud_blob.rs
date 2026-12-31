use super::{
  store::{HostHeapBudget, HostHeapReservation, WasmStoreState, charge_host_call},
  stream_core::ByteCapTracker,
  wasi_cloud::{WasiCloudResourceGuard, blobstore_wit, max_batch_items},
};
use crate::stores::{BLOB_STREAM_CHUNK_BYTES, BlobObjectId, BlobReadStream, BlobStore, BlobWriteStream};
use cordis_core::lock::lock;
use cordis_http::Bytes;
use std::{
  future::Future,
  pin::Pin,
  sync::{Arc, Mutex},
};
use wasmtime::component::{ComponentType, Lift, Linker, Resource, ResourceType, WasmList, WasmStr};
use wasmtime_wasi::p2::{DynInputStream, DynOutputStream, InputStream, OutputStream, Pollable, StreamError, StreamResult};

const HOST_HEAP_BUDGET_ERR: &str = "WASI blobstore host heap budget exceeded";
const NO_STORE_ERR: &str = "blob store is not attached";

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
  bound: bool,
  finished: bool,
  error: Option<String>,
  max_chunk_bytes: usize,
}

impl Drop for OutgoingBlobState {
  fn drop(&mut self) {
    if let OutgoingSink::StreamingIdle { writer, store, .. } = std::mem::replace(&mut self.sink, OutgoingSink::Done) {
      store.spawn_blocking_drop(writer);
    }
  }
}

impl OutgoingBlobState {
  fn new(budget: &HostHeapBudget, max_payload_bytes: usize) -> Self {
    Self {
      sink: OutgoingSink::PreBuffered { chunks: Vec::new(), reservation: budget.empty_reservation(), cap: ByteCapTracker::new(Some(max_payload_bytes)) },
      write_done: Arc::new(tokio::sync::Notify::new()),
      budget: budget.clone(),
      body_taken: false,
      bound: false,
      finished: false,
      error: None,
      max_chunk_bytes: max_payload_bytes.clamp(1, BLOB_STREAM_CHUNK_BYTES),
    }
  }
  fn abort_with(&mut self, msg: String) {
    if self.error.is_none() {
      self.error = Some(msg);
    }
    if let OutgoingSink::StreamingIdle { writer, store, .. } = std::mem::replace(&mut self.sink, OutgoingSink::Done) {
      store.spawn_blocking_drop(writer);
    }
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

type ReadTaskResult = (Box<dyn BlobReadStream>, Result<Option<Vec<u8>>, String>);

enum BlobReadState {
  Inline(Box<dyn BlobReadStream>),
  Idle(Box<dyn BlobReadStream>),
  Reading(tokio::task::JoinHandle<ReadTaskResult>),
  Done,
}

struct BlobInputStream {
  store: BlobStore,
  state: BlobReadState,
  pending: Bytes,
  cap: ByteCapTracker,
  max_chunk_bytes: usize,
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

impl InputStream for BlobInputStream {
  // ensures: Ok(b) => b.len() <= size
  fn read(&mut self, size: usize) -> StreamResult<Bytes> {
    if let Some(err) = self.error.take() {
      self.eof = true;
      self.state = BlobReadState::Done;
      return Err(StreamError::LastOperationFailed(wasmtime::Error::msg(err)));
    }
    if self.eof && self.pending.is_empty() {
      return Err(StreamError::Closed);
    }
    if size == 0 {
      return Ok(Bytes::new());
    }
    if !self.pending.is_empty() {
      let take = size.min(self.pending.len());
      return Ok(self.pending.split_to(take));
    }
    match &mut self.state {
      BlobReadState::Inline(reader) => {
        let want = size.min(self.max_chunk_bytes);
        match reader.read_chunk(want) {
          Ok(Some(chunk)) => {
            if chunk.len() > want {
              self.eof = true;
              self.state = BlobReadState::Done;
              return Err(StreamError::LastOperationFailed(wasmtime::Error::msg(format!("blob read stream returned {} bytes, exceeding requested limit ({want} bytes)", chunk.len()))));
            }
            let _ = self.cap.try_advance(chunk.len());
            Ok(Bytes::from(chunk))
          }
          Ok(None) => {
            self.eof = true;
            self.state = BlobReadState::Done;
            Err(StreamError::Closed)
          }
          Err(err) => {
            self.eof = true;
            self.state = BlobReadState::Done;
            Err(StreamError::LastOperationFailed(wasmtime::Error::msg(err)))
          }
        }
      }
      BlobReadState::Idle(_) | BlobReadState::Reading(_) => Ok(Bytes::new()),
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
      return Box::pin(async {});
    }
    Box::pin(async move {
      if !self.pending.is_empty() || self.eof || self.error.is_some() {
        return;
      }
      if matches!(self.state, BlobReadState::Idle(_)) {
        let Ok(permit) = self.store.blocking_sem().acquire_owned().await else {
          self.eof = true;
          self.error = Some("blobstore blocking executor closed".to_owned());
          self.state = BlobReadState::Done;
          return;
        };
        let BlobReadState::Idle(mut reader) = std::mem::replace(&mut self.state, BlobReadState::Done) else {
          return;
        };
        let max_chunk = self.max_chunk_bytes;
        let handle = tokio::task::spawn_blocking(move || {
          let _permit = permit;
          let res = reader.read_chunk(max_chunk);
          (reader, res)
        });
        self.state = BlobReadState::Reading(handle);
      }
      if let BlobReadState::Reading(ref mut handle) = self.state {
        match handle.await {
          Ok((reader, Ok(Some(chunk)))) => {
            if chunk.len() > self.max_chunk_bytes {
              self.eof = true;
              self.error = Some(format!("blob read stream returned {} bytes, exceeding requested limit ({} bytes)", chunk.len(), self.max_chunk_bytes));
              self.state = BlobReadState::Done;
              self.store.spawn_blocking_drop(reader);
            } else {
              let _ = self.cap.try_advance(chunk.len());
              self.pending = Bytes::from(chunk);
              self.state = BlobReadState::Idle(reader);
            }
          }
          Ok((_, Ok(None))) => {
            self.eof = true;
            self.state = BlobReadState::Done;
          }
          Ok((_, Err(err))) => {
            self.eof = true;
            self.error = Some(err);
            self.state = BlobReadState::Done;
          }
          Err(join_err) => {
            self.eof = true;
            self.error = Some(format!("blobstore read task failed: {join_err}"));
            self.state = BlobReadState::Done;
          }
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

impl OutputStream for BlobOutputStream {
  fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
    let mut g = lock(&self.state);
    if g.finished {
      return Err(StreamError::Closed);
    }
    if let Some(ref err) = g.error {
      return Err(StreamError::LastOperationFailed(wasmtime::Error::msg(err.clone())));
    }
    if bytes.is_empty() {
      return Ok(());
    }
    if bytes.len() > g.max_chunk_bytes {
      let msg = format!("blob stream write chunk ({} bytes) exceeds maximum allowed ({} bytes)", bytes.len(), g.max_chunk_bytes);
      g.abort_with(msg.clone());
      return Err(StreamError::LastOperationFailed(wasmtime::Error::msg(msg)));
    }
    match std::mem::replace(&mut g.sink, OutgoingSink::Done) {
      OutgoingSink::PreBuffered { mut chunks, mut reservation, mut cap } => {
        if let Err(max) = cap.try_advance(bytes.len()) {
          let msg = format!("buffered blob payload exceeds maximum allowed ({max} bytes) before write-data");
          g.abort_with(msg.clone());
          return Err(StreamError::LastOperationFailed(wasmtime::Error::msg(msg)));
        }
        if !reservation.try_grow(bytes.len()) {
          g.abort_with(HOST_HEAP_BUDGET_ERR.to_owned());
          return Err(StreamError::LastOperationFailed(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR)));
        }
        chunks.extend_from_slice(&bytes);
        g.sink = OutgoingSink::PreBuffered { chunks, reservation, cap };
        Ok(())
      }
      OutgoingSink::StreamingInline { mut writer, mut reservation, mut cap } => {
        if !reservation.try_grow(bytes.len()) {
          g.abort_with(HOST_HEAP_BUDGET_ERR.to_owned());
          return Err(StreamError::LastOperationFailed(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR)));
        }
        let _ = cap.try_advance(bytes.len());
        if let Err(err) = writer.write_chunk(&bytes) {
          g.abort_with(err.clone());
          return Err(StreamError::LastOperationFailed(wasmtime::Error::msg(err)));
        }
        g.sink = OutgoingSink::StreamingInline { writer, reservation, cap };
        Ok(())
      }
      OutgoingSink::StreamingIdle { mut writer, store, mut reservation, mut cap } => {
        let chunk_res = if store.buffers_in_memory() {
          if !reservation.try_grow(bytes.len()) {
            g.abort_with(HOST_HEAP_BUDGET_ERR.to_owned());
            store.spawn_blocking_drop(writer);
            return Err(StreamError::LastOperationFailed(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR)));
          }
          None
        } else {
          match g.budget.try_reserve(bytes.len()) {
            Some(r) => Some(r),
            None => {
              g.abort_with(HOST_HEAP_BUDGET_ERR.to_owned());
              store.spawn_blocking_drop(writer);
              return Err(StreamError::LastOperationFailed(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR)));
            }
          }
        };
        let _ = cap.try_advance(bytes.len());
        let sem = store.blocking_sem();
        let store_bg = store.clone();
        let state_arc = Arc::clone(&self.state);
        let write_done = Arc::clone(&g.write_done);
        g.sink = OutgoingSink::StreamingInFlight { store, reservation, cap };
        drop(g);
        tokio::spawn(async move {
          let res = match sem.acquire_owned().await {
            Ok(permit) => match tokio::task::spawn_blocking(move || {
              let _permit = permit;
              let _chunk_res = chunk_res;
              let r = writer.write_chunk(&bytes);
              (writer, r)
            })
            .await
            {
              Ok(pair) => Ok(pair),
              Err(e) => Err(format!("blobstore write task failed: {e}")),
            },
            Err(_) => {
              store_bg.spawn_blocking_drop(writer);
              Err("blobstore blocking executor closed".to_owned())
            }
          };
          let mut g = lock(&state_arc);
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
            Err(err) => {
              g.abort_with(err);
            }
          }
          drop(g);
          write_done.notify_waiters();
        });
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
    let g = lock(&self.state);
    if g.finished {
      return Err(StreamError::Closed);
    }
    if let Some(ref err) = g.error {
      return Err(StreamError::LastOperationFailed(wasmtime::Error::msg(err.clone())));
    }
    Ok(())
  }
  fn check_write(&mut self) -> StreamResult<usize> {
    let g = lock(&self.state);
    if g.finished {
      return Err(StreamError::Closed);
    }
    if let Some(ref err) = g.error {
      return Err(StreamError::LastOperationFailed(wasmtime::Error::msg(err.clone())));
    }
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
    let state = Arc::clone(&self.state);
    Box::pin(async move {
      loop {
        let notified = {
          let g = lock(&state);
          if !matches!(g.sink, OutgoingSink::StreamingInFlight { .. }) {
            return;
          }
          Arc::clone(&g.write_done).notified_owned()
        };
        notified.await;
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

fn check_blob_str(state: &WasmStoreState, kind: &str, s: &str) -> Result<(), String> {
  let max = state.caller_context.max_payload_bytes();
  if s.len() > max { Err(format!("{kind} ({} bytes) exceeds maximum allowed ({max} bytes)", s.len())) } else { Ok(()) }
}

fn lift_blob_str(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, s: &WasmStr, kind: &str) -> wasmtime::Result<Result<String, String>> {
  let borrowed = s.to_str(store)?;
  if let Err(err) = check_blob_str(store.data(), kind, &borrowed) {
    return Ok(Err(err));
  }
  Ok(Ok(borrowed.into_owned()))
}

fn lift_object_id(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, id: &LazyBlobObjectId) -> wasmtime::Result<Result<BlobObjectId, String>> {
  let container = match lift_blob_str(store, &id.container, "blob container name")? {
    Ok(c) => c,
    Err(e) => return Ok(Err(e)),
  };
  let object = match lift_blob_str(store, &id.object, "blob object name")? {
    Ok(o) => o,
    Err(e) => return Ok(Err(e)),
  };
  Ok(Ok(BlobObjectId { container, object }))
}

fn resolve_store_and_container(state: &WasmStoreState, container: &str) -> Result<BlobStore, String> {
  state.caller_context.check_blob_container(container)?;
  state.blob_store.clone().ok_or_else(|| NO_STORE_ERR.to_owned())
}

fn resolve_container_handle(state: &WasmStoreState, res: &Resource<WasiBlobContainer>) -> wasmtime::Result<Result<(String, BlobStore), String>> {
  let name = state.wasi_table.get(res)?.name.clone();
  Ok(resolve_store_and_container(state, &name).map(|store| (name, store)))
}

fn push_container(state: &mut WasmStoreState, name: String) -> Result<Resource<WasiBlobContainer>, String> {
  let bytes = name.len().max(1);
  let Some(reservation) = state.host_heap_budget.try_reserve(bytes) else {
    return Err(HOST_HEAP_BUDGET_ERR.to_owned());
  };
  state.wasi_cloud_resources.push(&mut state.wasi_table, WasiBlobContainer { name, _reservation: reservation }).map_err(|e| format!("WASI resource table limit exceeded: {e}"))
}

fn push_incoming_value(state: &mut WasmStoreState, reader: Box<dyn BlobReadStream>) -> Result<Resource<WasiBlobIncomingValue>, String> {
  let size = reader.size();
  let Some(reservation) = state.host_heap_budget.try_reserve(64) else {
    return Err(HOST_HEAP_BUDGET_ERR.to_owned());
  };
  state
    .wasi_cloud_resources
    .push(&mut state.wasi_table, WasiBlobIncomingValue { reader: Some(reader), size, _reservation: reservation })
    .map_err(|e| format!("WASI resource table limit exceeded: {e}"))
}

fn push_name_stream(state: &mut WasmStoreState, names: Vec<String>) -> Result<Resource<WasiBlobObjectNameStream>, String> {
  let total_bytes: usize = names.iter().map(String::len).fold(64usize, usize::saturating_add);
  let Some(reservation) = state.host_heap_budget.try_reserve(total_bytes) else {
    return Err(HOST_HEAP_BUDGET_ERR.to_owned());
  };
  state.wasi_cloud_resources.push(&mut state.wasi_table, WasiBlobObjectNameStream { names, cursor: 0, _reservation: reservation }).map_err(|e| format!("WASI resource table limit exceeded: {e}"))
}

macro_rules! charge_blob_sync {
  ($store:expr, $metric:literal) => {
    if let Err(err) = charge_host_call(&mut $store, $metric)? {
      return Ok((Err(err),));
    }
  };
}

macro_rules! charge_blob_async {
  ($store:expr, $metric:literal) => {
    match charge_host_call(&mut $store, $metric) {
      Ok(Ok(())) => {}
      Ok(Err(err)) => ready_ret!(Ok((Err(err),))),
      Err(trap) => ready_ret!(Err(trap)),
    }
  };
}

macro_rules! try_blob_sync {
  ($e:expr) => {
    match $e {
      Ok(v) => v,
      Err(err) => return Ok((Err(err),)),
    }
  };
}

macro_rules! try_blob_async {
  ($e:expr) => {
    match $e {
      Ok(v) => v,
      Err(err) => ready_ret!(Ok((Err(err),))),
    }
  };
}

macro_rules! try_trap_async {
  ($e:expr) => {
    match $e {
      Ok(v) => v,
      Err(trap) => ready_ret!(Err(trap)),
    }
  };
}

pub(super) fn add_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  use blobstore_wit::types::{ContainerMetadata, ObjectMetadata};
  {
    let mut inst = linker.instance("wasi:blobstore/types@0.2.0-draft")?;
    inst.resource_async("outgoing-value", ResourceType::host::<WasiBlobOutgoingValue>(), |mut store, rep| {
      Box::new(async move {
        let ov = {
          let d = store.data_mut();
          let ov = d.wasi_table.delete(Resource::<WasiBlobOutgoingValue>::new_own(rep)).map_err(wasmtime::Error::new)?;
          d.wasi_cloud_resources.dec();
          ov
        };
        if Arc::strong_count(&ov.state) == 1 {
          loop {
            let (in_flight_notify, idle_writer) = {
              let mut g = lock(&ov.state);
              match std::mem::replace(&mut g.sink, OutgoingSink::Done) {
                OutgoingSink::StreamingIdle { writer, store, .. } => (None, Some((writer, store))),
                sink @ OutgoingSink::StreamingInFlight { .. } => {
                  let notify = Arc::clone(&g.write_done);
                  g.sink = sink;
                  (Some(notify), None)
                }
                other => {
                  g.sink = other;
                  (None, None)
                }
              }
            };
            if let Some(notify) = in_flight_notify {
              notify.notified().await;
              continue;
            }
            if let Some((writer, blob_store)) = idle_writer {
              let _ = blob_store
                .run_blocking(move |_| {
                  drop(writer);
                  Ok::<(), String>(())
                })
                .await;
            }
            break;
          }
        }
        Ok(())
      })
    })?;
    inst.resource("incoming-value", ResourceType::host::<WasiBlobIncomingValue>(), |mut store, rep| {
      let d = store.data_mut();
      d.wasi_cloud_resources.drop_rep::<WasiBlobIncomingValue>(&mut d.wasi_table, rep)
    })?;
    inst.func_wrap("[static]outgoing-value.new-outgoing-value", |mut store, (): ()| {
      if let Err(err) = charge_host_call(&mut store, "wasi:blobstore/types@0.2.0-draft.outgoing-value.new-outgoing-value")? {
        return Err(wasmtime::Error::msg(err));
      }
      let d = store.data_mut();
      let max_payload = d.caller_context.max_payload_bytes();
      let Some(reservation) = d.host_heap_budget.try_reserve(64) else {
        return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
      };
      let state = Arc::new(Mutex::new(OutgoingBlobState::new(&d.host_heap_budget, max_payload)));
      let res = d
        .wasi_cloud_resources
        .push(&mut d.wasi_table, WasiBlobOutgoingValue { state, _reservation: reservation })
        .map_err(|e| wasmtime::Error::msg(format!("WASI resource table limit exceeded: {e}")))?;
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
      }
      let cloud_guard = d.wasi_cloud_resources.acquire_guard();
      let stream: DynOutputStream = Box::new(BlobOutputStream { state: Arc::clone(&state), _cloud_guard: cloud_guard, _reservation: reservation });
      match d.wasi_table.push(stream) {
        Ok(res) => Ok((Ok(res),)),
        Err(_) => {
          lock(&state).body_taken = false;
          Ok((Err(()),))
        }
      }
    })?;
    inst.func_wrap_async("[static]outgoing-value.finish", |mut store, (this,): (Resource<WasiBlobOutgoingValue>,)| {
      let charge_res = charge_host_call(&mut store, "wasi:blobstore/types@0.2.0-draft.outgoing-value.finish");
      let d = store.data_mut();
      let removed = d.wasi_table.delete(this);
      if removed.is_ok() {
        d.wasi_cloud_resources.dec();
      }
      match charge_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => ready_ret!(Ok((Err(err),))),
        Err(trap) => ready_ret!(Err(trap)),
      }
      let WasiBlobOutgoingValue { state, _reservation } = try_trap_async!(removed.map_err(wasmtime::Error::from));
      drop(_reservation);
      let Some(blob_store) = store.data().blob_store.clone() else {
        ready_ret!(Ok((Err(NO_STORE_ERR.to_owned()),)));
      };
      Box::new(async move {
        loop {
          let notified = {
            let g = lock(&state);
            if !matches!(g.sink, OutgoingSink::StreamingInFlight { .. }) {
              break;
            }
            Arc::clone(&g.write_done).notified_owned()
          };
          notified.await;
        }
        let writer_res: Result<Box<dyn BlobWriteStream>, String> = {
          let mut g = lock(&state);
          g.finished = true;
          if let Some(err) = g.error.take() {
            g.abort_with(err.clone());
            Err(err)
          } else if !g.bound {
            g.sink = OutgoingSink::Done;
            Err("outgoing-value was not bound to a write-data operation".to_owned())
          } else {
            match std::mem::replace(&mut g.sink, OutgoingSink::Done) {
              OutgoingSink::StreamingInline { writer, reservation, .. } | OutgoingSink::StreamingIdle { writer, reservation, .. } => {
                drop(reservation);
                Ok(writer)
              }
              OutgoingSink::PreBuffered { .. } | OutgoingSink::StreamingInFlight { .. } | OutgoingSink::Done => Err("outgoing-value stream already closed".to_owned()),
            }
          }
        };
        let writer = match writer_res {
          Ok(w) => w,
          Err(err) => return Ok((Err(err),)),
        };
        Ok((blob_store.run_blocking(move |_| writer.finish()).await,))
      })
    })?;
    inst.func_wrap_async("[static]incoming-value.incoming-value-consume-sync", |mut store, (this,): (Resource<WasiBlobIncomingValue>,)| {
      let charge_res = charge_host_call(&mut store, "wasi:blobstore/types@0.2.0-draft.incoming-value.incoming-value-consume-sync");
      let d = store.data_mut();
      let removed = d.wasi_table.delete(this);
      if removed.is_ok() {
        d.wasi_cloud_resources.dec();
      }
      match charge_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => ready_ret!(Ok((Err(err),))),
        Err(trap) => ready_ret!(Err(trap)),
      }
      let WasiBlobIncomingValue { mut reader, size, _reservation } = try_trap_async!(removed.map_err(wasmtime::Error::from));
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
      Box::new(async move {
        let res = blob_store
          .run_blocking(move |_| {
            let mut out = Vec::with_capacity(usize::try_from(size).unwrap_or(0).min(max));
            let mut cap = ByteCapTracker::new(Some(max));
            while let Some(chunk) = reader.read_chunk(BLOB_STREAM_CHUNK_BYTES)? {
              cap.try_advance(chunk.len()).map_err(|m| format!("blob incoming-value exceeds maximum allowed ({m} bytes)"))?;
              out.extend_from_slice(&chunk);
            }
            Ok(out)
          })
          .await;
        Ok((res,))
      })
    })?;
    inst.func_wrap("[static]incoming-value.incoming-value-consume-async", |mut store, (this,): (Resource<WasiBlobIncomingValue>,)| {
      let charge_res = charge_host_call(&mut store, "wasi:blobstore/types@0.2.0-draft.incoming-value.incoming-value-consume-async")?;
      let d = store.data_mut();
      let removed = d.wasi_table.delete(this);
      if removed.is_ok() {
        d.wasi_cloud_resources.dec();
      }
      if let Err(err) = charge_res {
        return Ok((Err(err),));
      }
      let WasiBlobIncomingValue { mut reader, size: _, _reservation } = removed?;
      let Some(reader) = reader.take() else {
        return Ok((Err("incoming-value already consumed".to_owned()),));
      };
      let Some(blob_store) = d.blob_store.clone() else {
        return Ok((Err(NO_STORE_ERR.to_owned()),));
      };
      let max_chunk_bytes = d.caller_context.max_payload_bytes().clamp(1, BLOB_STREAM_CHUNK_BYTES);
      let state = if blob_store.is_blocking() { BlobReadState::Idle(reader) } else { BlobReadState::Inline(reader) };
      let cloud_guard = d.wasi_cloud_resources.acquire_guard();
      let stream: DynInputStream = Box::new(BlobInputStream {
        store: blob_store,
        state,
        pending: Bytes::new(),
        cap: ByteCapTracker::new(None),
        max_chunk_bytes,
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
      if let Err(err) = charge_host_call(&mut store, "wasi:blobstore/types@0.2.0-draft.incoming-value.size")? {
        return Err(wasmtime::Error::msg(err));
      }
      Ok((store.data().wasi_table.get(&this)?.size,))
    })?;
  }
  {
    let mut inst = linker.instance("wasi:blobstore/container@0.2.0-draft")?;
    inst.resource("container", ResourceType::host::<WasiBlobContainer>(), |mut store, rep| {
      let d = store.data_mut();
      d.wasi_cloud_resources.drop_rep::<WasiBlobContainer>(&mut d.wasi_table, rep)
    })?;
    inst.resource("stream-object-names", ResourceType::host::<WasiBlobObjectNameStream>(), |mut store, rep| {
      let d = store.data_mut();
      d.wasi_cloud_resources.drop_rep::<WasiBlobObjectNameStream>(&mut d.wasi_table, rep)
    })?;
    inst.func_wrap("[method]container.name", |mut store, (this,): (Resource<WasiBlobContainer>,)| {
      charge_blob_sync!(store, "wasi:blobstore/container@0.2.0-draft.container.name");
      let (name, _bs) = try_blob_sync!(resolve_container_handle(store.data(), &this)?);
      Ok((Ok(name),))
    })?;
    inst.func_wrap_async("[method]container.info", |mut store, (this,): (Resource<WasiBlobContainer>,)| {
      charge_blob_async!(store, "wasi:blobstore/container@0.2.0-draft.container.info");
      let (name, bs) = try_blob_async!(try_trap_async!(resolve_container_handle(store.data(), &this)));
      Box::new(async move {
        let res = bs.run_blocking(move |s| s.get_container_info(&name)).await.map(|m| ContainerMetadata { name: m.name, created_at: m.created_at });
        Ok((res,))
      })
    })?;
    inst.func_wrap_async("[method]container.get-data", |mut store, (this, obj, start, end): (Resource<WasiBlobContainer>, WasmStr, u64, u64)| {
      charge_blob_async!(store, "wasi:blobstore/container@0.2.0-draft.container.get-data");
      let obj_name = try_blob_async!(try_trap_async!(lift_blob_str(&store, &obj, "blob object name")));
      let (cname, bs) = try_blob_async!(try_trap_async!(resolve_container_handle(store.data(), &this)));
      Box::new(async move {
        let reader = match bs.run_blocking(move |s| s.open_read(&cname, &obj_name, start, end)).await {
          Ok(r) => r,
          Err(err) => return Ok((Err(err),)),
        };
        Ok((push_incoming_value(store.data_mut(), reader),))
      })
    })?;
    inst.func_wrap_async("[method]container.write-data", |mut store, (this, obj, out): (Resource<WasiBlobContainer>, WasmStr, Resource<WasiBlobOutgoingValue>)| {
      charge_blob_async!(store, "wasi:blobstore/container@0.2.0-draft.container.write-data");
      let obj_name = try_blob_async!(try_trap_async!(lift_blob_str(&store, &obj, "blob object name")));
      let (cname, bs) = try_blob_async!(try_trap_async!(resolve_container_handle(store.data(), &this)));
      let out_state = Arc::clone(&try_trap_async!(store.data().wasi_table.get(&out).map_err(wasmtime::Error::from)).state);
      Box::new(async move {
        let res = bs
          .run_blocking(move |s| {
            let writer = s.begin_write(&cname, &obj_name)?;
            lock(&out_state).bind_writer(writer, s)
          })
          .await;
        Ok((res,))
      })
    })?;
    inst.func_wrap_async("[method]container.list-objects", |mut store, (this,): (Resource<WasiBlobContainer>,)| {
      charge_blob_async!(store, "wasi:blobstore/container@0.2.0-draft.container.list-objects");
      let (cname, bs) = try_blob_async!(try_trap_async!(resolve_container_handle(store.data(), &this)));
      Box::new(async move {
        let names = match bs.run_blocking(move |s| s.list_objects(&cname)).await {
          Ok(n) => n,
          Err(err) => return Ok((Err(err),)),
        };
        Ok((push_name_stream(store.data_mut(), names),))
      })
    })?;
    inst.func_wrap_async("[method]container.delete-object", |mut store, (this, obj): (Resource<WasiBlobContainer>, WasmStr)| {
      charge_blob_async!(store, "wasi:blobstore/container@0.2.0-draft.container.delete-object");
      let obj_name = try_blob_async!(try_trap_async!(lift_blob_str(&store, &obj, "blob object name")));
      let (cname, bs) = try_blob_async!(try_trap_async!(resolve_container_handle(store.data(), &this)));
      Box::new(async move { Ok((bs.run_blocking(move |s| s.delete_object(&cname, &obj_name)).await,)) })
    })?;
    inst.func_wrap_async("[method]container.delete-objects", |mut store, (this, objs): (Resource<WasiBlobContainer>, WasmList<WasmStr>)| {
      charge_blob_async!(store, "wasi:blobstore/container@0.2.0-draft.container.delete-objects");
      let max_batch = max_batch_items(store.data());
      if objs.len() > max_batch {
        ready_ret!(Ok((Err(format!("delete-objects batch size ({}) exceeds maximum allowed ({max_batch} items)", objs.len())),)));
      }
      let max = store.data().caller_context.max_payload_bytes();
      let mut cap = ByteCapTracker::new(Some(max));
      let mut heap_reservation = store.data().host_heap_budget.empty_reservation();
      let count = objs.len();
      if count > 0 {
        let vec_bytes = count.saturating_mul(std::mem::size_of::<String>());
        if !heap_reservation.try_grow(vec_bytes) {
          ready_ret!(Ok((Err(HOST_HEAP_BUDGET_ERR.to_owned()),)));
        }
      }
      let mut names = Vec::with_capacity(count);
      for i in 0..objs.len() {
        let Some(item) = objs.get(&mut store, i) else {
          break;
        };
        let item = try_trap_async!(item);
        let s = try_blob_async!(try_trap_async!(lift_blob_str(&store, &item, "blob object name")));
        if let Err(m) = cap.try_advance(s.len()) {
          ready_ret!(Ok((Err(format!("delete-objects payload exceeds maximum allowed ({m} bytes)")),)));
        }
        if !heap_reservation.try_grow(s.len()) {
          ready_ret!(Ok((Err(HOST_HEAP_BUDGET_ERR.to_owned()),)));
        }
        names.push(s);
      }
      let (cname, bs) = try_blob_async!(try_trap_async!(resolve_container_handle(store.data(), &this)));
      Box::new(async move {
        let _heap_reservation = heap_reservation;
        Ok((bs.run_blocking(move |s| s.delete_objects(&cname, &names)).await,))
      })
    })?;
    inst.func_wrap_async("[method]container.has-object", |mut store, (this, obj): (Resource<WasiBlobContainer>, WasmStr)| {
      charge_blob_async!(store, "wasi:blobstore/container@0.2.0-draft.container.has-object");
      let obj_name = try_blob_async!(try_trap_async!(lift_blob_str(&store, &obj, "blob object name")));
      let (cname, bs) = try_blob_async!(try_trap_async!(resolve_container_handle(store.data(), &this)));
      Box::new(async move { Ok((bs.run_blocking(move |s| s.has_object(&cname, &obj_name)).await,)) })
    })?;
    inst.func_wrap_async("[method]container.object-info", |mut store, (this, obj): (Resource<WasiBlobContainer>, WasmStr)| {
      charge_blob_async!(store, "wasi:blobstore/container@0.2.0-draft.container.object-info");
      let obj_name = try_blob_async!(try_trap_async!(lift_blob_str(&store, &obj, "blob object name")));
      let (cname, bs) = try_blob_async!(try_trap_async!(resolve_container_handle(store.data(), &this)));
      Box::new(async move {
        let res = bs.run_blocking(move |s| s.object_info(&cname, &obj_name)).await.map(|m| ObjectMetadata { name: m.name, container: m.container, created_at: m.created_at, size: m.size });
        Ok((res,))
      })
    })?;
    inst.func_wrap_async("[method]container.clear", |mut store, (this,): (Resource<WasiBlobContainer>,)| {
      charge_blob_async!(store, "wasi:blobstore/container@0.2.0-draft.container.clear");
      let (cname, bs) = try_blob_async!(try_trap_async!(resolve_container_handle(store.data(), &this)));
      Box::new(async move { Ok((bs.run_blocking(move |s| s.clear(&cname)).await,)) })
    })?;
    inst.func_wrap("[method]stream-object-names.read-stream-object-names", |mut store, (this, len): (Resource<WasiBlobObjectNameStream>, u64)| {
      charge_blob_sync!(store, "wasi:blobstore/container@0.2.0-draft.stream-object-names.read-stream-object-names");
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
        out.push(name.clone());
        stream.cursor += 1;
      }
      let end = stream.cursor >= stream.names.len();
      Ok((Ok((out, end)),))
    })?;
    inst.func_wrap("[method]stream-object-names.skip-stream-object-names", |mut store, (this, num): (Resource<WasiBlobObjectNameStream>, u64)| {
      charge_blob_sync!(store, "wasi:blobstore/container@0.2.0-draft.stream-object-names.skip-stream-object-names");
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
    inst.func_wrap_async("create-container", |mut store, (name,): (WasmStr,)| {
      charge_blob_async!(store, "wasi:blobstore/blobstore@0.2.0-draft.create-container");
      let cname = try_blob_async!(try_trap_async!(lift_blob_str(&store, &name, "blob container name")));
      let bs = try_blob_async!(resolve_store_and_container(store.data(), &cname));
      let cname_bg = cname.clone();
      Box::new(async move {
        if let Err(err) = bs.run_blocking(move |s| s.create_container(&cname_bg)).await {
          return Ok((Err(err),));
        }
        Ok((push_container(store.data_mut(), cname),))
      })
    })?;
    inst.func_wrap_async("get-container", |mut store, (name,): (WasmStr,)| {
      charge_blob_async!(store, "wasi:blobstore/blobstore@0.2.0-draft.get-container");
      let cname = try_blob_async!(try_trap_async!(lift_blob_str(&store, &name, "blob container name")));
      let bs = try_blob_async!(resolve_store_and_container(store.data(), &cname));
      let cname_bg = cname.clone();
      Box::new(async move {
        if let Err(err) = bs.run_blocking(move |s| s.get_container_info(&cname_bg)).await {
          return Ok((Err(err),));
        }
        Ok((push_container(store.data_mut(), cname),))
      })
    })?;
    inst.func_wrap_async("delete-container", |mut store, (name,): (WasmStr,)| {
      charge_blob_async!(store, "wasi:blobstore/blobstore@0.2.0-draft.delete-container");
      let cname = try_blob_async!(try_trap_async!(lift_blob_str(&store, &name, "blob container name")));
      let bs = try_blob_async!(resolve_store_and_container(store.data(), &cname));
      Box::new(async move { Ok((bs.run_blocking(move |s| s.delete_container(&cname)).await,)) })
    })?;
    inst.func_wrap_async("container-exists", |mut store, (name,): (WasmStr,)| {
      charge_blob_async!(store, "wasi:blobstore/blobstore@0.2.0-draft.container-exists");
      let cname = try_blob_async!(try_trap_async!(lift_blob_str(&store, &name, "blob container name")));
      let bs = try_blob_async!(resolve_store_and_container(store.data(), &cname));
      Box::new(async move { Ok((bs.run_blocking(move |s| s.container_exists(&cname)).await,)) })
    })?;
    inst.func_wrap_async("copy-object", |mut store, (src, dest): (LazyBlobObjectId, LazyBlobObjectId)| {
      charge_blob_async!(store, "wasi:blobstore/blobstore@0.2.0-draft.copy-object");
      let src_id = try_blob_async!(try_trap_async!(lift_object_id(&store, &src)));
      let dest_id = try_blob_async!(try_trap_async!(lift_object_id(&store, &dest)));
      try_blob_async!(store.data().caller_context.check_blob_container(&src_id.container));
      let bs = try_blob_async!(resolve_store_and_container(store.data(), &dest_id.container));
      Box::new(async move { Ok((bs.run_blocking(move |s| s.copy_object(&src_id, &dest_id)).await,)) })
    })?;
    inst.func_wrap_async("move-object", |mut store, (src, dest): (LazyBlobObjectId, LazyBlobObjectId)| {
      charge_blob_async!(store, "wasi:blobstore/blobstore@0.2.0-draft.move-object");
      let src_id = try_blob_async!(try_trap_async!(lift_object_id(&store, &src)));
      let dest_id = try_blob_async!(try_trap_async!(lift_object_id(&store, &dest)));
      try_blob_async!(store.data().caller_context.check_blob_container(&src_id.container));
      let bs = try_blob_async!(resolve_store_and_container(store.data(), &dest_id.container));
      Box::new(async move { Ok((bs.run_blocking(move |s| s.move_object(&src_id, &dest_id)).await,)) })
    })?;
  }
  Ok(())
}
