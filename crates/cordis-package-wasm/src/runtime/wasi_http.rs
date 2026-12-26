use super::store::{WasmStoreState, charge_host_call};
use crate::wire::services::http::{MAX_HTTP_HEADER_NAME_BYTES, MAX_HTTP_HEADER_VALUE_BYTES, MAX_HTTP_HEADERS, MAX_HTTP_TOTAL_HEADER_BYTES, is_forbidden_http_header, is_valid_http_field_value_bytes};
use cordis_core::lock::lock;
use cordis_http::{
  BoxByteStream, Bytes, Http, HttpConfig, HttpError, HttpErrorCode, RedirectAction, RedirectMode, RequestBody, RequestConfig, ResponseBody, is_blocked_hostname_for_policy, is_blocked_ip_for_policy,
  is_valid_http_field_value, is_valid_http_token,
};
use futures_util::{StreamExt, stream};
use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use url::Url;
use wasmtime::component::{Linker, Resource, ResourceType};
use wasmtime_wasi::ResourceTable;
use wasmtime_wasi::p2::{DynInputStream, DynOutputStream, DynPollable, InputStream, OutputStream, Pollable, StreamError, StreamResult, subscribe};

const MAX_WASI_HTTP_HEADERS: usize = MAX_HTTP_HEADERS;
const MAX_WASI_HTTP_HEADER_NAME_BYTES: usize = MAX_HTTP_HEADER_NAME_BYTES;
const MAX_WASI_HTTP_HEADER_VALUE_BYTES: usize = MAX_HTTP_HEADER_VALUE_BYTES;
const MAX_WASI_HTTP_TOTAL_HEADER_BYTES: usize = MAX_HTTP_TOTAL_HEADER_BYTES;
const MAX_WASI_HTTP_METHOD_BYTES: usize = 32;
const WASI_HTTP_WRITE_CHUNK_LIMIT: usize = 64 * 1024;
const WASI_HTTP_REQ_BODY_CHANNEL_CAPACITY: usize = 4;
const WASI_HTTP_RESP_BODY_CHANNEL_CAPACITY: usize = 4;
const MAX_CONSECUTIVE_EMPTY_CHUNKS: usize = 8;
const DEFAULT_WASI_HTTP_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_WASI_HTTP_INBOUND_BETWEEN_BYTES_TIMEOUT: Duration = Duration::from_secs(30);

wasmtime::component::bindgen!({
  path: "wit/wasi-http",
  world: "proxy",
  with: {
    "wasi:io/poll": wasmtime_wasi::p2::bindings::io::poll,
    "wasi:io/streams": wasmtime_wasi::p2::bindings::io::streams,
    "wasi:io/error": wasmtime_wasi::p2::bindings::io::error,
    "wasi:clocks/monotonic-clock": wasmtime_wasi::p2::bindings::clocks::monotonic_clock,
    "wasi:http/types.fields": WasiHttpFields,
    "wasi:http/types.incoming-request": WasiHttpIncomingRequest,
    "wasi:http/types.outgoing-request": WasiHttpOutgoingRequest,
    "wasi:http/types.request-options": WasiHttpRequestOptions,
    "wasi:http/types.response-outparam": WasiHttpResponseOutparam,
    "wasi:http/types.incoming-response": WasiHttpIncomingResponse,
    "wasi:http/types.incoming-body": WasiHttpIncomingBody,
    "wasi:http/types.future-trailers": WasiHttpFutureTrailers,
    "wasi:http/types.outgoing-response": WasiHttpOutgoingResponse,
    "wasi:http/types.outgoing-body": WasiHttpOutgoingBody,
    "wasi:http/types.future-incoming-response": WasiHttpFutureIncomingResponse,
  },
  imports: { default: trappable },
  exports: { default: async },
});

pub use wasi::http::types::{ErrorCode, HeaderError, Method, Scheme};

#[derive(Debug, Clone)]
pub struct WasiHttpIncomingRequestData {
  pub method: String,
  pub scheme: Option<String>,
  pub authority: Option<String>,
  pub path_with_query: Option<String>,
  pub headers: Vec<(String, Vec<u8>)>,
  pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct WasiHttpOutgoingResponseData {
  pub status: u16,
  pub headers: Vec<(String, Vec<u8>)>,
  pub body: Vec<u8>,
  pub trailers: Option<Vec<(String, Vec<u8>)>>,
}

pub struct WasiHttpStreamingIncomingRequest {
  pub method: String,
  pub scheme: Option<String>,
  pub authority: Option<String>,
  pub path_with_query: Option<String>,
  pub headers: Vec<(String, Vec<u8>)>,
  pub body: BoxByteStream,
  pub max_body_bytes: usize,
  pub between_bytes_timeout: Option<Duration>,
}

pub struct WasiHttpStreamingOutgoingResponse {
  pub status: u16,
  pub headers: Vec<(String, Vec<u8>)>,
  pub body: BoxByteStream,
  channel: Arc<Mutex<BodyChannel>>,
}

impl WasiHttpStreamingOutgoingResponse {
  /// Returns any sanitized HTTP trailers delivered when the streaming response body finished.
  pub fn trailers(&self) -> Option<Vec<(String, Vec<u8>)>> {
    lock(&self.channel).trailers.clone()
  }
}

type IsolatedHttpClientFast = Arc<std::sync::OnceLock<(cordis_core::Context, Arc<Http>)>>;

#[derive(Clone)]
pub(super) struct WasiHttpHostState {
  http_client_fast: IsolatedHttpClientFast,
  http_client_init: Arc<Mutex<()>>,
  outbound_semaphore: Arc<std::sync::OnceLock<Arc<Semaphore>>>,
  max_open_streams: usize,
  pub(super) allow_loopback: bool,
  pub(super) block_private_ips: bool,
  pub(super) max_redirects: usize,
}

impl WasiHttpHostState {
  pub(super) fn new() -> Self {
    Self {
      http_client_fast: Arc::new(std::sync::OnceLock::new()),
      http_client_init: Arc::new(Mutex::new(())),
      outbound_semaphore: Arc::new(std::sync::OnceLock::new()),
      max_open_streams: crate::limits::DEFAULT_MAX_OPEN_HTTP_STREAMS,
      allow_loopback: false,
      block_private_ips: true,
      max_redirects: 5,
    }
  }

  pub(super) fn for_plugin(&self, max_open_streams: usize) -> Self {
    Self {
      http_client_fast: Arc::clone(&self.http_client_fast),
      http_client_init: Arc::clone(&self.http_client_init),
      outbound_semaphore: Arc::new(std::sync::OnceLock::new()),
      max_open_streams: max_open_streams.max(1),
      allow_loopback: self.allow_loopback,
      block_private_ips: self.block_private_ips,
      max_redirects: self.max_redirects,
    }
  }

  fn outbound_semaphore(&self) -> &Arc<Semaphore> {
    let max = self.max_open_streams.max(1);
    self.outbound_semaphore.get_or_init(|| Arc::new(Semaphore::new(max)))
  }

  /// Resolves an isolated outbound HTTP client that NEVER inherits host
  /// `std:http` credentials, cookies, proxy auth, interceptors, or mTLS identities.
  fn resolve_isolated_client(&self) -> Result<Arc<Http>, ErrorCode> {
    if let Some((_, c)) = self.http_client_fast.get() {
      return Ok(Arc::clone(c));
    }
    let _g = lock(&self.http_client_init);
    if let Some((_, c)) = self.http_client_fast.get() {
      return Ok(Arc::clone(c));
    }
    let isolated_ctx = cordis_core::Context::new();
    let created = Arc::new(Http::register(&isolated_ctx, HttpConfig::default()).map_err(|_| ErrorCode::InternalError(None))?);
    let _ = self.http_client_fast.set((isolated_ctx, Arc::clone(&created)));
    Ok(created)
  }
}

fn delete_typed_resource<T: Send + 'static>(table: &mut ResourceTable, rep: u32) -> bool {
  matches!(table.delete(Resource::<T>::new_own(rep)), Err(wasmtime_wasi::ResourceTableError::HasChildren))
}

fn collect_child_pollables<T: Send + 'static>(table: &ResourceTable, parent_rep: u32, out: &mut HashSet<usize>) {
  if let Ok(children) = table.iter_children(&Resource::<T>::new_borrow(parent_rep)) {
    for child in children {
      if let Some(p) = child.downcast_ref::<DynPollable>() {
        out.insert(std::ptr::from_ref(p) as usize);
      }
    }
  }
}

fn parent_has_exact_child<T: Send + 'static>(table: &ResourceTable, parent_rep: u32, pollable_rep: u32) -> bool {
  let Ok(target) = table.get(&Resource::<DynPollable>::new_borrow(pollable_rep)) else {
    return false;
  };
  table.iter_children(&Resource::<T>::new_borrow(parent_rep)).is_ok_and(|mut children| children.any(|child| child.downcast_ref::<DynPollable>().is_some_and(|p| std::ptr::eq(p, target))))
}

enum TrackedHttpResource {
  Typed(u32, fn(&mut ResourceTable, u32) -> bool, fn(&ResourceTable, u32, &mut HashSet<usize>)),
  InputStream(u32, Weak<()>),
  OutputStream(u32, Weak<()>),
  ChildPollable { pollable_rep: u32, parent_rep: u32, has_exact_child: fn(&ResourceTable, u32, u32) -> bool },
}

impl TrackedHttpResource {
  fn delete_from(&self, table: &mut ResourceTable) -> bool {
    match self {
      Self::Typed(r, del, _) => del(table, *r),
      Self::InputStream(r, alive) if alive.strong_count() > 0 => delete_typed_resource::<DynInputStream>(table, *r),
      Self::OutputStream(r, alive) if alive.strong_count() > 0 => delete_typed_resource::<DynOutputStream>(table, *r),
      Self::ChildPollable { pollable_rep, parent_rep, has_exact_child } if has_exact_child(table, *parent_rep, *pollable_rep) => delete_typed_resource::<DynPollable>(table, *pollable_rep),
      _ => false,
    }
  }

  fn collect_child_pollables(&self, table: &ResourceTable, out: &mut HashSet<usize>) {
    match self {
      Self::Typed(r, _, collect) => collect(table, *r, out),
      Self::InputStream(r, alive) if alive.strong_count() > 0 => collect_child_pollables::<DynInputStream>(table, *r, out),
      Self::OutputStream(r, alive) if alive.strong_count() > 0 => collect_child_pollables::<DynOutputStream>(table, *r, out),
      _ => {}
    }
  }
}

#[derive(Default)]
pub(super) struct WasiHttpTaskTracker {
  tasks: Vec<tokio::task::AbortHandle>,
  permits: Vec<Arc<Mutex<Option<OwnedSemaphorePermit>>>>,
  child_pollables: std::collections::HashMap<u32, TrackedHttpResource>,
  resources: std::collections::HashMap<u32, TrackedHttpResource>,
  buffered_response: Option<Result<CapturedOutgoingResponse, ErrorCode>>,
  peak_tracked: usize,
  streaming_response: bool,
}

impl WasiHttpTaskTracker {
  #[inline]
  pub(super) fn is_active(&self) -> bool {
    self.streaming_response || self.buffered_response.is_some() || !self.tasks.is_empty() || !self.permits.is_empty() || !self.child_pollables.is_empty() || !self.resources.is_empty()
  }

  #[inline]
  pub(super) fn take_buffered_response(&mut self) -> Option<Result<CapturedOutgoingResponse, ErrorCode>> {
    self.buffered_response.take()
  }

  #[inline]
  fn set_streaming_response(&mut self, enabled: bool) {
    self.streaming_response = enabled;
  }

  #[inline]
  fn is_streaming_response(&self) -> bool {
    self.streaming_response
  }

  #[inline]
  fn record_peak(&mut self) {
    self.peak_tracked = self.peak_tracked.max(self.resources.len() + self.child_pollables.len());
  }

  pub(super) fn peak_tracked(&self) -> usize {
    self.peak_tracked
  }

  fn register(&mut self, handle: tokio::task::AbortHandle, permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>) {
    self.tasks.retain(|h| !h.is_finished());
    self.permits.retain(|p| lock(p).is_some());
    self.tasks.push(handle);
    self.permits.push(permit);
  }

  fn push_resource<T: Send + 'static>(&mut self, table: &mut ResourceTable, val: T) -> Result<Resource<T>, wasmtime_wasi::ResourceTableError> {
    let res = table.push(val)?;
    let rep = res.rep();
    if !self.child_pollables.is_empty() {
      self.child_pollables.remove(&rep);
    }
    self.resources.insert(rep, TrackedHttpResource::Typed(rep, delete_typed_resource::<T>, collect_child_pollables::<T>));
    self.record_peak();
    Ok(res)
  }

  fn track_input_stream(&mut self, rep: u32, token: &Arc<()>) {
    if !self.child_pollables.is_empty() {
      self.child_pollables.remove(&rep);
    }
    self.resources.insert(rep, TrackedHttpResource::InputStream(rep, Arc::downgrade(token)));
    self.record_peak();
  }

  fn track_output_stream(&mut self, rep: u32, token: &Arc<()>) {
    if !self.child_pollables.is_empty() {
      self.child_pollables.remove(&rep);
    }
    self.resources.insert(rep, TrackedHttpResource::OutputStream(rep, Arc::downgrade(token)));
    self.record_peak();
  }

  fn track_child_pollable<P: Send + 'static>(&mut self, pollable_rep: u32, parent_rep: u32) {
    if !self.resources.is_empty() {
      self.resources.remove(&pollable_rep);
    }
    self.child_pollables.insert(pollable_rep, TrackedHttpResource::ChildPollable { pollable_rep, parent_rep, has_exact_child: parent_has_exact_child::<P> });
    self.record_peak();
  }

  #[inline]
  fn untrack_resource(&mut self, rep: u32) {
    self.resources.remove(&rep);
    if !self.child_pollables.is_empty() {
      self.child_pollables.remove(&rep);
    }
  }

  pub(super) fn abort_all(&mut self) {
    for handle in self.tasks.drain(..) {
      handle.abort();
    }
    for permit in self.permits.drain(..) {
      let _ = lock(&permit).take();
    }
  }

  /// Aborts all in-flight outbound HTTP tasks and deletes only transient per-call
  /// `wasi:http` resources from `table`, preserving persistent WASI stdio and preopen handles.
  pub(super) fn reset(&mut self, table: &mut ResourceTable) {
    self.streaming_response = false;
    self.buffered_response = None;
    if self.tasks.is_empty() && self.permits.is_empty() && self.child_pollables.is_empty() && self.resources.is_empty() {
      return;
    }
    self.abort_all();
    // Delete child pollables before parent resources, verifying exact child membership.
    for (_, entry) in self.child_pollables.drain() {
      let _ = entry.delete_from(table);
    }
    let mut deferred = Vec::new();
    for (_, entry) in self.resources.drain() {
      if entry.delete_from(table) {
        deferred.push(entry);
      }
    }
    if deferred.is_empty() {
      return;
    }
    // Cascade-delete untracked child DynPollables (e.g. from wasi:io/streams subscribe())
    // owned by deferred tracked HTTP parents, leaving unrelated pollables untouched.
    let mut child_ptrs = HashSet::new();
    for entry in &deferred {
      entry.collect_child_pollables(table, &mut child_ptrs);
    }
    if !child_ptrs.is_empty() {
      let child_reps: Vec<u32> = table
        .iter_mut()
        .filter_map(|(rep, entry)| {
          let p = entry.downcast_ref::<DynPollable>()?;
          child_ptrs.contains(&(std::ptr::from_ref(p) as usize)).then_some(rep)
        })
        .collect();
      for rep in child_reps {
        let _ = delete_typed_resource::<DynPollable>(table, rep);
      }
    }
    while !deferred.is_empty() {
      let prev = deferred.len();
      deferred.retain(|entry| entry.delete_from(table));
      if deferred.len() == prev {
        break;
      }
    }
  }
}

impl Drop for WasiHttpTaskTracker {
  fn drop(&mut self) {
    self.abort_all();
  }
}

#[derive(Default)]
struct FieldsInner {
  entries: Vec<(String, Vec<u8>)>,
  total_bytes: usize,
}

fn validate_header_name(name: &str) -> Result<(), HeaderError> {
  if name.is_empty() || name.len() > MAX_WASI_HTTP_HEADER_NAME_BYTES || !is_valid_http_token(name) {
    return Err(HeaderError::InvalidSyntax);
  }
  if is_forbidden_http_header(name) {
    return Err(HeaderError::Forbidden);
  }
  Ok(())
}

fn validate_header_value(value: &[u8]) -> wasmtime::Result<Result<(), HeaderError>> {
  if value.len() > MAX_WASI_HTTP_HEADER_VALUE_BYTES {
    return Err(wasmtime::Error::msg("header value size limit exceeded"));
  }
  if !is_valid_http_field_value_bytes(value) {
    return Ok(Err(HeaderError::InvalidSyntax));
  }
  Ok(Ok(()))
}

#[inline]
fn is_valid_header_value_within_limit(value: &[u8]) -> bool {
  value.len() <= MAX_WASI_HTTP_HEADER_VALUE_BYTES && is_valid_http_field_value_bytes(value)
}

impl FieldsInner {
  fn from_entries_unchecked_immutable(mut entries: Vec<(String, Vec<u8>)>) -> Self {
    let mut total_bytes = 0usize;
    let mut keep = 0usize;
    for (k, v) in &mut entries {
      if keep >= MAX_WASI_HTTP_HEADERS {
        break;
      }
      let add = k.len().saturating_add(v.len());
      if total_bytes.saturating_add(add) > MAX_WASI_HTTP_TOTAL_HEADER_BYTES {
        break;
      }
      k.make_ascii_lowercase();
      total_bytes = total_bytes.saturating_add(add);
      keep += 1;
    }
    entries.truncate(keep);
    Self { entries, total_bytes }
  }

  fn append(&mut self, mut name: String, value: Vec<u8>) -> wasmtime::Result<Result<(), HeaderError>> {
    if let Err(err) = validate_header_name(&name) {
      return Ok(Err(err));
    }
    if let Err(err) = validate_header_value(&value)? {
      return Ok(Err(err));
    }
    if self.entries.len() >= MAX_WASI_HTTP_HEADERS {
      return Err(wasmtime::Error::msg(format!("header count exceeds limit ({MAX_WASI_HTTP_HEADERS})")));
    }
    let add = name.len().saturating_add(value.len());
    let next_total = self.total_bytes.checked_add(add).ok_or_else(|| wasmtime::Error::msg("header section size overflow"))?;
    if next_total > MAX_WASI_HTTP_TOTAL_HEADER_BYTES {
      return Err(wasmtime::Error::msg(format!("header section exceeds limit ({MAX_WASI_HTTP_TOTAL_HEADER_BYTES} bytes)")));
    }
    name.make_ascii_lowercase();
    self.total_bytes = next_total;
    self.entries.push((name, value));
    Ok(Ok(()))
  }

  fn set(&mut self, mut name: String, values: Vec<Vec<u8>>) -> wasmtime::Result<Result<(), HeaderError>> {
    if let Err(err) = validate_header_name(&name) {
      return Ok(Err(err));
    }
    for v in &values {
      if let Err(err) = validate_header_value(v)? {
        return Ok(Err(err));
      }
    }
    let (mut removed_count, mut removed_bytes) = (0usize, 0usize);
    for (k, v) in &self.entries {
      if k.eq_ignore_ascii_case(&name) {
        removed_count += 1;
        removed_bytes = removed_bytes.saturating_add(k.len().saturating_add(v.len()));
      }
    }
    let added_bytes = values.iter().try_fold(0usize, |acc, v| acc.checked_add(name.len().saturating_add(v.len()))).ok_or_else(|| wasmtime::Error::msg("header section size overflow"))?;
    let next_count = self.entries.len().saturating_sub(removed_count).saturating_add(values.len());
    if next_count > MAX_WASI_HTTP_HEADERS {
      return Err(wasmtime::Error::msg(format!("header count exceeds limit ({MAX_WASI_HTTP_HEADERS})")));
    }
    let next_total = self.total_bytes.saturating_sub(removed_bytes).saturating_add(added_bytes);
    if next_total > MAX_WASI_HTTP_TOTAL_HEADER_BYTES {
      return Err(wasmtime::Error::msg(format!("header section exceeds limit ({MAX_WASI_HTTP_TOTAL_HEADER_BYTES} bytes)")));
    }
    if removed_count > 0 {
      self.entries.retain(|(k, _)| !k.eq_ignore_ascii_case(&name));
    }
    if !values.is_empty() {
      name.make_ascii_lowercase();
      let mut key = Some(name);
      let mut it = values.into_iter().peekable();
      while let Some(v) = it.next() {
        let k = if it.peek().is_some() { key.clone() } else { key.take() };
        if let Some(k) = k {
          self.entries.push((k, v));
        }
      }
    }
    self.total_bytes = next_total;
    Ok(Ok(()))
  }

  fn delete(&mut self, name: &str) -> Result<(), HeaderError> {
    validate_header_name(name)?;
    let mut removed_bytes = 0usize;
    self.entries.retain(|(k, v)| {
      if k.eq_ignore_ascii_case(name) {
        removed_bytes = removed_bytes.saturating_add(k.len().saturating_add(v.len()));
        false
      } else {
        true
      }
    });
    self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
    Ok(())
  }

  fn get(&self, name: &str) -> Vec<Vec<u8>> {
    self.entries.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone()).collect()
  }

  fn has(&self, name: &str) -> bool {
    self.entries.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
  }

  fn clone_sanitized(&self) -> Self {
    let mut out = Self { entries: Vec::with_capacity(self.entries.len()), total_bytes: 0 };
    for (k, v) in &self.entries {
      if validate_header_name(k).is_err() || !is_valid_header_value_within_limit(v) {
        continue;
      }
      if out.entries.len() >= MAX_WASI_HTTP_HEADERS {
        return out;
      }
      let add = k.len().saturating_add(v.len());
      let Some(next_total) = out.total_bytes.checked_add(add).filter(|&n| n <= MAX_WASI_HTTP_TOTAL_HEADER_BYTES) else {
        continue;
      };
      out.total_bytes = next_total;
      out.entries.push((k.clone(), v.clone()));
    }
    out
  }

  fn into_entries(mut self, already_sanitized: bool) -> Vec<(String, Vec<u8>)> {
    if already_sanitized {
      return self.entries;
    }
    self.entries.retain(|(k, v)| validate_header_name(k).is_ok() && is_valid_header_value_within_limit(v));
    self.entries
  }

  fn snapshot_entries(&self, sanitize: bool) -> Vec<(String, Vec<u8>)> {
    if !sanitize {
      return self.entries.clone();
    }
    self.entries.iter().filter(|(k, v)| validate_header_name(k).is_ok() && is_valid_header_value_within_limit(v)).cloned().collect()
  }
}

enum FieldsStorage {
  Owned(FieldsInner),
  Shared(Arc<FieldsInner>),
}

pub struct WasiHttpFields {
  storage: FieldsStorage,
  mutable: bool,
  sanitized: bool,
}

impl WasiHttpFields {
  fn new_mutable() -> Self {
    Self { storage: FieldsStorage::Owned(FieldsInner::default()), mutable: true, sanitized: true }
  }

  fn from_sanitized_owned(inner: FieldsInner) -> Self {
    Self { storage: FieldsStorage::Owned(inner), mutable: true, sanitized: true }
  }

  fn from_immutable_entries(entries: Vec<(String, Vec<u8>)>) -> Self {
    Self { storage: FieldsStorage::Owned(FieldsInner::from_entries_unchecked_immutable(entries)), mutable: false, sanitized: false }
  }

  fn inner(&self) -> &FieldsInner {
    match &self.storage {
      FieldsStorage::Owned(inner) => inner,
      FieldsStorage::Shared(arc) => arc,
    }
  }

  fn clone_mutable(&self) -> Self {
    let cloned = if self.sanitized {
      let inner = self.inner();
      FieldsInner { entries: inner.entries.clone(), total_bytes: inner.total_bytes }
    } else {
      self.inner().clone_sanitized()
    };
    Self::from_sanitized_owned(cloned)
  }

  fn into_owned_mutable(self) -> Self {
    match self.storage {
      FieldsStorage::Owned(inner) if self.sanitized => Self::from_sanitized_owned(inner),
      _ => self.clone_mutable(),
    }
  }

  fn share_immutable(&mut self) -> Self {
    let arc = match &mut self.storage {
      FieldsStorage::Shared(arc) => Arc::clone(arc),
      FieldsStorage::Owned(inner) => {
        let taken = std::mem::take(inner);
        let arc = Arc::new(taken);
        self.storage = FieldsStorage::Shared(Arc::clone(&arc));
        self.mutable = false;
        arc
      }
    };
    Self { storage: FieldsStorage::Shared(arc), mutable: false, sanitized: self.sanitized }
  }

  fn snapshot(&self) -> Vec<(String, Vec<u8>)> {
    self.inner().snapshot_entries(false)
  }

  fn into_sanitized_entries(self) -> Vec<(String, Vec<u8>)> {
    match self.storage {
      FieldsStorage::Owned(inner) => inner.into_entries(self.sanitized),
      FieldsStorage::Shared(arc) => match Arc::try_unwrap(arc) {
        Ok(inner) => inner.into_entries(self.sanitized),
        Err(arc) => arc.snapshot_entries(!self.sanitized),
      },
    }
  }
}

pub(super) struct ResponseBodyBuffer {
  data: Vec<u8>,
  max_bytes: usize,
  finished: bool,
  aborted: bool,
  overflowed: bool,
  trailers: Option<Vec<(String, Vec<u8>)>>,
}

impl ResponseBodyBuffer {
  fn new(max_bytes: usize) -> Arc<Mutex<Self>> {
    Arc::new(Mutex::new(Self { data: Vec::new(), max_bytes, finished: false, aborted: false, overflowed: false, trailers: None }))
  }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BodyChannelKind {
  Request,
  Response,
}

enum BodyChannelTransport {
  Buffered(VecDeque<Bytes>),
  Streaming { tx: Option<mpsc::Sender<Result<Bytes, HttpError>>>, pending_permit: Option<mpsc::OwnedPermit<Result<Bytes, HttpError>>> },
}

pub(super) struct BodyChannel {
  kind: BodyChannelKind,
  transport: BodyChannelTransport,
  bytes_written: usize,
  max_bytes: Option<usize>,
  finished: bool,
  aborted: bool,
  overflowed: bool,
  trailers: Option<Vec<(String, Vec<u8>)>>,
}

impl BodyChannel {
  fn new(kind: BodyChannelKind, max_bytes: Option<usize>, capacity: usize) -> (Arc<Mutex<Self>>, mpsc::Receiver<Result<Bytes, HttpError>>) {
    let (tx, rx) = mpsc::channel(capacity);
    let chan = Arc::new(Mutex::new(Self {
      kind,
      transport: BodyChannelTransport::Streaming { tx: Some(tx), pending_permit: None },
      bytes_written: 0,
      max_bytes,
      finished: false,
      aborted: false,
      overflowed: false,
      trailers: None,
    }));
    (chan, rx)
  }

  fn new_buffered(kind: BodyChannelKind, max_bytes: Option<usize>) -> Arc<Mutex<Self>> {
    Arc::new(Mutex::new(Self { kind, transport: BodyChannelTransport::Buffered(VecDeque::new()), bytes_written: 0, max_bytes, finished: false, aborted: false, overflowed: false, trailers: None }))
  }

  fn clear_pending_permit(&mut self) {
    if let BodyChannelTransport::Streaming { pending_permit, .. } = &mut self.transport {
      *pending_permit = None;
    }
  }

  fn close_transport(&mut self, err: Option<HttpError>) {
    match &mut self.transport {
      BodyChannelTransport::Buffered(chunks) => {
        if err.is_some() {
          chunks.clear();
        }
      }
      BodyChannelTransport::Streaming { tx, pending_permit } => {
        *pending_permit = None;
        if let Some(tx) = tx.take()
          && let Some(err) = err
        {
          let _ = tx.try_send(Err(err));
        }
      }
    }
  }
}

#[derive(Clone)]
enum OutgoingBodySink {
  Response(Arc<Mutex<ResponseBodyBuffer>>),
  Channel(Arc<Mutex<BodyChannel>>),
}

macro_rules! impl_ready_pollable {
  ($($ty:ty),+ $(,)?) => {
    $(impl Pollable for $ty {
      fn ready<'life0, 'async_trait>(&'life0 mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
      where
        'life0: 'async_trait,
        Self: 'async_trait,
      {
        Box::pin(async {})
      }
    })+
  };
}

struct BoundedWasiInputStream {
  data: Bytes,
  offset: usize,
  _token: Arc<()>,
}

impl InputStream for BoundedWasiInputStream {
  fn read(&mut self, size: usize) -> StreamResult<Bytes> {
    if self.offset >= self.data.len() {
      return Err(StreamError::Closed);
    }
    let take = (self.data.len() - self.offset).min(size);
    let chunk = self.data.slice(self.offset..self.offset + take);
    self.offset += take;
    Ok(chunk)
  }
}

#[derive(Debug)]
struct WasiHttpStreamError(ErrorCode);

impl std::fmt::Display for WasiHttpStreamError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match &self.0 {
      ErrorCode::ConnectionReadTimeout => f.write_str("HTTP request body stream timed out"),
      ErrorCode::HttpResponseTimeout => f.write_str("HTTP response body stream timed out"),
      ErrorCode::HttpRequestBodySize(Some(limit)) => write!(f, "HTTP request body exceeds maximum allowed ({limit} bytes)"),
      ErrorCode::HttpRequestBodySize(None) => f.write_str("HTTP request body size limit exceeded"),
      ErrorCode::HttpResponseBodySize(Some(limit)) => write!(f, "HTTP response body exceeds maximum allowed ({limit} bytes)"),
      ErrorCode::HttpResponseBodySize(None) => f.write_str("HTTP response body size limit exceeded"),
      ErrorCode::HttpProtocolError => f.write_str("HTTP stream protocol error"),
      ErrorCode::HttpResponseIncomplete => f.write_str("HTTP response body stream incomplete"),
      ErrorCode::ConnectionTimeout => f.write_str("HTTP connection timed out"),
      ErrorCode::ConnectionRefused => f.write_str("HTTP connection refused"),
      ErrorCode::ConnectionTerminated => f.write_str("HTTP connection terminated"),
      ErrorCode::DnsError(_) => f.write_str("HTTP DNS resolution failed"),
      ErrorCode::TlsCertificateError => f.write_str("HTTP TLS certificate error"),
      ErrorCode::TlsProtocolError => f.write_str("HTTP TLS protocol error"),
      ErrorCode::HttpRequestDenied => f.write_str("HTTP request denied"),
      ErrorCode::LoopDetected => f.write_str("HTTP redirect loop detected"),
      _ => f.write_str("HTTP body stream failed"),
    }
  }
}

impl std::error::Error for WasiHttpStreamError {}

#[inline]
fn stream_error_from_code(code: ErrorCode) -> StreamError {
  StreamError::LastOperationFailed(wasmtime::Error::new(WasiHttpStreamError(code)))
}

#[inline]
fn body_size_error(kind: BodyChannelKind, max_bytes: Option<usize>) -> ErrorCode {
  let limit = max_bytes.map(|n| n as u64);
  match kind {
    BodyChannelKind::Request => ErrorCode::HttpRequestBodySize(limit),
    BodyChannelKind::Response => ErrorCode::HttpResponseBodySize(limit),
  }
}

fn map_stream_http_error(err: &HttpError, kind: BodyChannelKind) -> ErrorCode {
  match err.code() {
    Some(HttpErrorCode::Timeout) => match kind {
      BodyChannelKind::Request => ErrorCode::ConnectionReadTimeout,
      BodyChannelKind::Response => ErrorCode::HttpResponseTimeout,
    },
    Some(HttpErrorCode::RedirectError) => ErrorCode::LoopDetected,
    Some(HttpErrorCode::DecodeError) => ErrorCode::HttpProtocolError,
    Some(HttpErrorCode::Aborted) => match kind {
      BodyChannelKind::Request => ErrorCode::ConnectionTerminated,
      BodyChannelKind::Response => ErrorCode::HttpResponseIncomplete,
    },
    Some(HttpErrorCode::NetworkError) => match map_http_error(err) {
      ErrorCode::InternalError(None) => match kind {
        BodyChannelKind::Request => ErrorCode::ConnectionTerminated,
        BodyChannelKind::Response => ErrorCode::HttpResponseIncomplete,
      },
      other => other,
    },
    Some(HttpErrorCode::ConfigError | HttpErrorCode::StatusError) | None => map_http_error(err),
  }
}

struct StreamingBodyInner {
  kind: BodyChannelKind,
  stream: BoxByteStream,
  cancel_body: Option<ResponseBody>,
  max_bytes: usize,
  between_bytes_timeout: Duration,
  overflowed: Option<Arc<AtomicBool>>,
  _permit: Option<Arc<Mutex<Option<OwnedSemaphorePermit>>>>,
}

impl StreamingBodyInner {
  fn cancel_and_release(&mut self) {
    if let Some(cancel) = &self.cancel_body {
      cancel.cancel();
    }
    self.release_permit();
  }

  fn release_permit(&mut self) {
    if let Some(permit) = &self._permit {
      let _ = lock(permit).take();
    }
  }
}

impl Drop for StreamingBodyInner {
  fn drop(&mut self) {
    self.cancel_and_release();
  }
}

struct StreamingWasiInputStream {
  inner: StreamingBodyInner,
  pending: Bytes,
  bytes_read: usize,
  eof: bool,
  error: Option<ErrorCode>,
  _token: Arc<()>,
}

impl Pollable for StreamingWasiInputStream {
  fn ready<'life0, 'async_trait>(&'life0 mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
  where
    'life0: 'async_trait,
    Self: 'async_trait,
  {
    Box::pin(async move {
      if !self.pending.is_empty() || self.eof || self.error.is_some() {
        return;
      }
      let deadline = tokio::time::Instant::now() + self.inner.between_bytes_timeout;
      let mut empty_chunks = 0usize;
      loop {
        match tokio::time::timeout_at(deadline, self.inner.stream.next()).await {
          Ok(Some(Ok(chunk))) => {
            if chunk.is_empty() {
              empty_chunks = empty_chunks.saturating_add(1);
              if empty_chunks >= MAX_CONSECUTIVE_EMPTY_CHUNKS {
                self.error = Some(ErrorCode::HttpProtocolError);
                self.inner.cancel_and_release();
                return;
              }
              continue;
            }
            let Some(next) = self.bytes_read.checked_add(chunk.len()).filter(|&n| n <= self.inner.max_bytes) else {
              if let Some(flag) = &self.inner.overflowed {
                flag.store(true, Ordering::Release);
              }
              self.error = Some(body_size_error(self.inner.kind, Some(self.inner.max_bytes)));
              self.inner.cancel_and_release();
              return;
            };
            self.bytes_read = next;
            self.pending = chunk;
            return;
          }
          Ok(None) => {
            self.eof = true;
            self.inner.release_permit();
            return;
          }
          Ok(Some(Err(err))) => {
            self.error = Some(map_stream_http_error(&err, self.inner.kind));
            self.inner.cancel_and_release();
            return;
          }
          Err(_) => {
            self.error = Some(match self.inner.kind {
              BodyChannelKind::Request => ErrorCode::ConnectionReadTimeout,
              BodyChannelKind::Response => ErrorCode::HttpResponseTimeout,
            });
            self.inner.cancel_and_release();
            return;
          }
        }
      }
    })
  }
}

impl InputStream for StreamingWasiInputStream {
  fn read(&mut self, size: usize) -> StreamResult<Bytes> {
    if let Some(ref code) = self.error {
      return Err(stream_error_from_code(code.clone()));
    }
    if !self.pending.is_empty() {
      let take = size.min(self.pending.len());
      return Ok(self.pending.split_to(take));
    }
    if self.eof { Err(StreamError::Closed) } else { Ok(Bytes::new()) }
  }
}

fn check_body_sink_open(finished: bool, aborted: bool, overflowed: bool, kind: BodyChannelKind, max_bytes: Option<usize>) -> StreamResult<()> {
  if finished || aborted {
    return Err(StreamError::Closed);
  }
  if overflowed {
    return Err(stream_error_from_code(body_size_error(kind, max_bytes)));
  }
  Ok(())
}

fn check_body_sink_advance(current: usize, add: usize, max_bytes: usize, overflowed: &mut bool, kind: BodyChannelKind) -> StreamResult<usize> {
  match current.checked_add(add) {
    Some(next) if next <= max_bytes => Ok(next),
    Some(_) | None => {
      *overflowed = true;
      Err(stream_error_from_code(body_size_error(kind, Some(max_bytes))))
    }
  }
}

struct BoundedWasiOutputStream {
  sink: OutgoingBodySink,
  _token: Arc<()>,
}

impl BoundedWasiOutputStream {
  fn check_open(&self) -> StreamResult<()> {
    match &self.sink {
      OutgoingBodySink::Response(buf) => {
        let g = lock(buf);
        check_body_sink_open(g.finished, g.aborted, g.overflowed, BodyChannelKind::Response, Some(g.max_bytes))
      }
      OutgoingBodySink::Channel(chan) => {
        let g = lock(chan);
        check_body_sink_open(g.finished, g.aborted, g.overflowed, g.kind, g.max_bytes)
      }
    }
  }
}

impl Pollable for BoundedWasiOutputStream {
  fn ready<'life0, 'async_trait>(&'life0 mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
  where
    'life0: 'async_trait,
    Self: 'async_trait,
  {
    Box::pin(async move {
      let OutgoingBodySink::Channel(ref chan) = self.sink else {
        return;
      };
      let tx = {
        let g = lock(chan);
        if g.finished || g.aborted || g.overflowed {
          return;
        }
        match &g.transport {
          BodyChannelTransport::Buffered(_) => return,
          BodyChannelTransport::Streaming { tx, pending_permit } => {
            if pending_permit.is_some() {
              return;
            }
            tx.clone()
          }
        }
      };
      if let Some(tx) = tx
        && let Ok(permit) = tx.reserve_owned().await
      {
        let mut g = lock(chan);
        if !g.finished
          && !g.aborted
          && !g.overflowed
          && let BodyChannelTransport::Streaming { tx: Some(_), pending_permit } = &mut g.transport
        {
          *pending_permit = Some(permit);
        }
      }
    })
  }
}

impl OutputStream for BoundedWasiOutputStream {
  fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
    if bytes.len() > WASI_HTTP_WRITE_CHUNK_LIMIT {
      if let OutgoingBodySink::Channel(chan) = &self.sink {
        lock(chan).clear_pending_permit();
      }
      return Err(StreamError::Trap(wasmtime::Error::msg(format!("write chunk ({} bytes) exceeds per-chunk limit ({WASI_HTTP_WRITE_CHUNK_LIMIT} bytes)", bytes.len()))));
    }
    match &self.sink {
      OutgoingBodySink::Response(buf) => {
        let mut g = lock(buf);
        let max = g.max_bytes;
        check_body_sink_open(g.finished, g.aborted, g.overflowed, BodyChannelKind::Response, Some(max))?;
        let cur = g.data.len();
        let _ = check_body_sink_advance(cur, bytes.len(), max, &mut g.overflowed, BodyChannelKind::Response)?;
        g.data.extend_from_slice(&bytes);
        Ok(())
      }
      OutgoingBodySink::Channel(chan) => {
        let mut g = lock(chan);
        let (kind, max_bytes) = (g.kind, g.max_bytes);
        if let Err(err) = check_body_sink_open(g.finished, g.aborted, g.overflowed, kind, max_bytes) {
          g.clear_pending_permit();
          return Err(err);
        }
        let next = if let Some(max) = max_bytes {
          let cur = g.bytes_written;
          match check_body_sink_advance(cur, bytes.len(), max, &mut g.overflowed, kind) {
            Ok(next) => next,
            Err(err) => {
              let kind_label = match kind {
                BodyChannelKind::Request => "request",
                BodyChannelKind::Response => "response",
              };
              g.close_transport(Some(HttpError::config_error(format!("HTTP {kind_label} body exceeds maximum allowed ({max} bytes)"))));
              return Err(err);
            }
          }
        } else {
          g.bytes_written.saturating_add(bytes.len())
        };
        if !bytes.is_empty() {
          match &mut g.transport {
            BodyChannelTransport::Buffered(chunks) => {
              chunks.push_back(bytes);
            }
            BodyChannelTransport::Streaming { tx, pending_permit } => {
              if let Some(permit) = pending_permit.take() {
                permit.send(Ok(bytes));
              } else if let Some(tx) = tx.as_ref() {
                match tx.try_send(Ok(bytes)) {
                  Ok(()) => {}
                  Err(mpsc::error::TrySendError::Full(_)) => {
                    return Err(StreamError::Trap(wasmtime::Error::msg("write exceeds check-write budget")));
                  }
                  Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(StreamError::Closed);
                  }
                }
              } else {
                return Err(StreamError::Closed);
              }
            }
          }
        }
        g.bytes_written = next;
        Ok(())
      }
    }
  }

  fn flush(&mut self) -> StreamResult<()> {
    self.check_open()
  }

  fn check_write(&mut self) -> StreamResult<usize> {
    if let Err(err) = self.check_open() {
      if let OutgoingBodySink::Channel(chan) = &self.sink {
        lock(chan).clear_pending_permit();
      }
      return Err(err);
    }
    match &self.sink {
      OutgoingBodySink::Response(_) => Ok(WASI_HTTP_WRITE_CHUNK_LIMIT),
      OutgoingBodySink::Channel(chan) => {
        let mut g = lock(chan);
        match &mut g.transport {
          BodyChannelTransport::Buffered(_) => Ok(WASI_HTTP_WRITE_CHUNK_LIMIT),
          BodyChannelTransport::Streaming { tx, pending_permit } => {
            if pending_permit.is_some() {
              return Ok(WASI_HTTP_WRITE_CHUNK_LIMIT);
            }
            let Some(tx) = tx.as_ref() else {
              return Err(StreamError::Closed);
            };
            match tx.clone().try_reserve_owned() {
              Ok(permit) => {
                *pending_permit = Some(permit);
                Ok(WASI_HTTP_WRITE_CHUNK_LIMIT)
              }
              Err(mpsc::error::TrySendError::Full(_)) => Ok(0),
              Err(mpsc::error::TrySendError::Closed(_)) => Err(StreamError::Closed),
            }
          }
        }
      }
    }
  }
}

enum IncomingBodySource {
  Buffered(Bytes),
  Streaming(StreamingBodyInner),
}

pub struct WasiHttpIncomingBody {
  source: Option<IncomingBodySource>,
  trailers: Option<WasiHttpFields>,
}

pub struct WasiHttpFutureTrailers {
  trailers: Option<Option<WasiHttpFields>>,
  taken: bool,
}

impl_ready_pollable!(BoundedWasiInputStream, WasiHttpFutureTrailers);

pub struct WasiHttpOutgoingBody {
  sink: OutgoingBodySink,
  stream_taken: bool,
  finished: bool,
}

impl Drop for WasiHttpOutgoingBody {
  fn drop(&mut self) {
    if self.finished {
      return;
    }
    match &self.sink {
      OutgoingBodySink::Response(buf) => {
        let mut g = lock(buf);
        if !g.finished {
          g.aborted = true;
        }
      }
      OutgoingBodySink::Channel(chan) => {
        let mut g = lock(chan);
        if !g.finished {
          g.aborted = true;
          let kind = match g.kind {
            BodyChannelKind::Request => "request",
            BodyChannelKind::Response => "response",
          };
          g.close_transport(Some(HttpError::config_error(format!("outgoing {kind} body dropped before finish"))));
        }
      }
    }
  }
}

pub struct WasiHttpIncomingRequest {
  method: Method,
  path_with_query: Option<String>,
  scheme: Option<Scheme>,
  authority: Option<String>,
  headers: WasiHttpFields,
  body: Option<WasiHttpIncomingBody>,
}

pub struct WasiHttpOutgoingRequest {
  method: Method,
  path_with_query: Option<String>,
  scheme: Option<Scheme>,
  authority: Option<String>,
  headers: WasiHttpFields,
  body_channel: Arc<Mutex<BodyChannel>>,
  body_taken: bool,
}

#[derive(Default)]
pub struct WasiHttpRequestOptions {
  connect_timeout: Option<u64>,
  first_byte_timeout: Option<u64>,
  between_bytes_timeout: Option<u64>,
}

enum OutgoingResponseBodyState {
  Buffered(Arc<Mutex<ResponseBodyBuffer>>),
  Streaming { channel: Arc<Mutex<BodyChannel>>, rx: Option<mpsc::Receiver<Result<Bytes, HttpError>>> },
}

pub(super) enum CapturedOutgoingResponse {
  Buffered { status: u16, headers: Vec<(String, Vec<u8>)>, body_buf: Arc<Mutex<ResponseBodyBuffer>>, body_taken: bool },
  Streaming { status: u16, headers: Vec<(String, Vec<u8>)>, channel: Arc<Mutex<BodyChannel>>, rx: Option<mpsc::Receiver<Result<Bytes, HttpError>>> },
}

pub struct WasiHttpOutgoingResponse {
  status_code: u16,
  headers: WasiHttpFields,
  body: OutgoingResponseBodyState,
  body_taken: bool,
}

enum ResponseOutparamTarget {
  Buffered,
  Streaming(oneshot::Sender<Result<CapturedOutgoingResponse, ErrorCode>>),
}

pub struct WasiHttpResponseOutparam {
  target: Option<ResponseOutparamTarget>,
}

impl Drop for WasiHttpResponseOutparam {
  fn drop(&mut self) {
    // Drop `target` without fabricating `HttpResponseIncomplete` so the receiver sees a closed channel
    // and can inspect the background task channel for the real failure (trap, timeout, OOM, disposal).
    let _ = self.target.take();
  }
}

struct IncomingResponseData {
  status: u16,
  headers: Vec<(String, Vec<u8>)>,
  body: StreamingBodyInner,
}

pub struct WasiHttpIncomingResponse {
  status: u16,
  headers: WasiHttpFields,
  body: Option<WasiHttpIncomingBody>,
}

pub struct WasiHttpFutureIncomingResponse {
  rx: Option<oneshot::Receiver<Result<IncomingResponseData, ErrorCode>>>,
  ready_result: Option<Result<IncomingResponseData, ErrorCode>>,
  abort_handle: Option<tokio::task::AbortHandle>,
  permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
  taken: bool,
}

impl Drop for WasiHttpFutureIncomingResponse {
  fn drop(&mut self) {
    if !self.taken {
      if let Some(handle) = self.abort_handle.take() {
        handle.abort();
      }
      let _ = lock(&self.permit).take();
    }
  }
}

impl Pollable for WasiHttpFutureIncomingResponse {
  fn ready<'life0, 'async_trait>(&'life0 mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
  where
    'life0: 'async_trait,
    Self: 'async_trait,
  {
    Box::pin(async move {
      if self.ready_result.is_some() || self.taken {
        return;
      }
      // Cancel-safe: borrow `self.rx` in place rather than `.take()`, so dropping
      // this future during `wasi:io/poll` never loses the pending HTTP response.
      if let Some(rx) = self.rx.as_mut() {
        let res = match rx.await {
          Ok(res) => res,
          Err(_) => {
            let _ = lock(&self.permit).take();
            Err(ErrorCode::HttpResponseIncomplete)
          }
        };
        self.rx = None;
        self.abort_handle = None;
        self.ready_result = Some(res);
      }
    })
  }
}

fn method_from_str(m: &str) -> Method {
  match m {
    "GET" => Method::Get,
    "HEAD" => Method::Head,
    "POST" => Method::Post,
    "PUT" => Method::Put,
    "DELETE" => Method::Delete,
    "CONNECT" => Method::Connect,
    "OPTIONS" => Method::Options,
    "TRACE" => Method::Trace,
    "PATCH" => Method::Patch,
    other => Method::Other(other.to_owned()),
  }
}

fn method_to_string(m: &Method) -> Result<String, ErrorCode> {
  Ok(match m {
    Method::Get => "GET".to_owned(),
    Method::Head => "HEAD".to_owned(),
    Method::Post => "POST".to_owned(),
    Method::Put => "PUT".to_owned(),
    Method::Delete => "DELETE".to_owned(),
    Method::Options => "OPTIONS".to_owned(),
    Method::Patch => "PATCH".to_owned(),
    Method::Connect | Method::Trace => return Err(ErrorCode::HttpRequestMethodInvalid),
    Method::Other(s) => {
      if s.len() > MAX_WASI_HTTP_METHOD_BYTES || !is_valid_http_token(s) || s.eq_ignore_ascii_case("CONNECT") || s.eq_ignore_ascii_case("TRACE") {
        return Err(ErrorCode::HttpRequestMethodInvalid);
      }
      s.clone()
    }
  })
}

fn scheme_from_str(s: &str) -> Scheme {
  if s.eq_ignore_ascii_case("http") {
    Scheme::Http
  } else if s.eq_ignore_ascii_case("https") {
    Scheme::Https
  } else {
    Scheme::Other(s.to_owned())
  }
}

fn map_http_error(err: &HttpError) -> ErrorCode {
  let msg = err.to_string();
  let lower = msg.to_ascii_lowercase();
  if lower.contains("loopback") || lower.contains("private") || lower.contains("blocked") || lower.contains("denied") || lower.contains("not allowed") {
    ErrorCode::HttpRequestDenied
  } else if lower.contains("timed out") || lower.contains("timeout") {
    ErrorCode::ConnectionTimeout
  } else if lower.contains("dns") || lower.contains("failed to lookup") || lower.contains("resolve") {
    ErrorCode::DnsError(wasi::http::types::DnsErrorPayload { rcode: None, info_code: None })
  } else if lower.contains("connection refused") {
    ErrorCode::ConnectionRefused
  } else if lower.contains("certificate") {
    ErrorCode::TlsCertificateError
  } else if lower.contains("tls") {
    ErrorCode::TlsProtocolError
  } else if lower.contains("redirect") {
    ErrorCode::LoopDetected
  } else if lower.contains("request body") && lower.contains("exceed") {
    ErrorCode::HttpRequestBodySize(None)
  } else if lower.contains("max_body_bytes") || (lower.contains("body") && lower.contains("exceed")) {
    ErrorCode::HttpResponseBodySize(None)
  } else if lower.contains("dropped before finish") {
    ErrorCode::HttpProtocolError
  } else {
    // Sanitize internal host error details before returning to guest.
    ErrorCode::InternalError(None)
  }
}

pub(crate) fn is_blocked_host_for_policy(host: &str, allow_loopback: bool, block_private_ips: bool) -> bool {
  let trimmed = host.trim_start_matches('[').trim_end_matches(']').trim_end_matches('.');
  if trimmed.is_empty() {
    return true;
  }
  if let Ok(ip) = trimmed.parse::<IpAddr>() {
    return is_blocked_ip_for_policy(ip, allow_loopback, block_private_ips);
  }
  is_blocked_hostname_for_policy(trimmed, allow_loopback, block_private_ips)
}

fn check_target_url_policy(url: &Url, caller: &super::rpc::WasmRpcCallerContext, allow_loopback: bool, block_private_ips: bool) -> Result<(), ErrorCode> {
  if url.scheme() != "http" && url.scheme() != "https" {
    return Err(ErrorCode::HttpRequestUriInvalid);
  }
  if !url.username().is_empty() || url.password().is_some() {
    return Err(ErrorCode::HttpRequestUriInvalid);
  }
  caller.check_outbound_host(url).map_err(|_| ErrorCode::HttpRequestDenied)?;
  let host = url.host_str().ok_or(ErrorCode::HttpRequestUriInvalid)?;
  if is_blocked_host_for_policy(host, allow_loopback, block_private_ips) {
    return Err(ErrorCode::HttpRequestDenied);
  }
  Ok(())
}

pub(super) type BufferedIncomingRequestHandles = (Resource<WasiHttpIncomingRequest>, Resource<WasiHttpResponseOutparam>);
pub(super) type IncomingRequestHandles = (Resource<WasiHttpIncomingRequest>, Resource<WasiHttpResponseOutparam>, oneshot::Receiver<Result<CapturedOutgoingResponse, ErrorCode>>);

pub(super) fn push_incoming_request_and_outparam(state: &mut WasmStoreState, req: WasiHttpIncomingRequestData) -> Result<BufferedIncomingRequestHandles, wasmtime::Error> {
  state.wasi_http_tasks.set_streaming_response(false);
  state.wasi_http_tasks.buffered_response = None;
  let incoming = WasiHttpIncomingRequest {
    method: method_from_str(&req.method),
    path_with_query: req.path_with_query,
    scheme: req.scheme.as_deref().map(scheme_from_str),
    authority: req.authority,
    headers: WasiHttpFields::from_immutable_entries(req.headers),
    body: Some(WasiHttpIncomingBody { source: Some(IncomingBodySource::Buffered(Bytes::from(req.body))), trailers: None }),
  };
  let outparam = WasiHttpResponseOutparam { target: Some(ResponseOutparamTarget::Buffered) };
  let req_res = state.push_http(incoming)?;
  let out_res = state.push_http(outparam)?;
  Ok((req_res, out_res))
}

pub(super) fn push_streaming_incoming_request_and_outparam(
  state: &mut WasmStoreState, req: WasiHttpStreamingIncomingRequest, effective_max_body_bytes: usize, inbound_overflowed: Arc<AtomicBool>,
) -> Result<IncomingRequestHandles, wasmtime::Error> {
  state.wasi_http_tasks.set_streaming_response(true);
  state.wasi_http_tasks.buffered_response = None;
  let between_bytes_timeout = req.between_bytes_timeout.unwrap_or(DEFAULT_WASI_HTTP_INBOUND_BETWEEN_BYTES_TIMEOUT);
  let incoming = WasiHttpIncomingRequest {
    method: method_from_str(&req.method),
    path_with_query: req.path_with_query,
    scheme: req.scheme.as_deref().map(scheme_from_str),
    authority: req.authority,
    headers: WasiHttpFields::from_immutable_entries(req.headers),
    body: Some(WasiHttpIncomingBody {
      source: Some(IncomingBodySource::Streaming(StreamingBodyInner {
        kind: BodyChannelKind::Request,
        stream: req.body,
        cancel_body: None,
        max_bytes: effective_max_body_bytes,
        between_bytes_timeout,
        overflowed: Some(inbound_overflowed),
        _permit: None,
      })),
      trailers: None,
    }),
  };
  let (tx, rx) = oneshot::channel();
  let outparam = WasiHttpResponseOutparam { target: Some(ResponseOutparamTarget::Streaming(tx)) };
  let req_res = state.push_http(incoming)?;
  let out_res = state.push_http(outparam)?;
  Ok((req_res, out_res, rx))
}

impl WasmStoreState {
  fn push_http<T: Send + 'static>(&mut self, val: T) -> wasmtime::Result<Resource<T>> {
    Ok(self.wasi_http_tasks.push_resource(&mut self.wasi_table, val)?)
  }

  fn delete_http<T: Send + 'static>(&mut self, rep: Resource<T>) -> wasmtime::Result<T> {
    self.wasi_http_tasks.untrack_resource(rep.rep());
    Ok(self.wasi_table.delete(rep)?)
  }

  fn mutate_fields(&mut self, self_: &Resource<WasiHttpFields>, op: impl FnOnce(&mut FieldsInner) -> wasmtime::Result<Result<(), HeaderError>>) -> wasmtime::Result<Result<(), HeaderError>> {
    let f = self.wasi_table.get_mut(self_)?;
    match (&mut f.storage, f.mutable) {
      (FieldsStorage::Owned(inner), true) => op(inner),
      _ => Ok(Err(HeaderError::Immutable)),
    }
  }
}

macro_rules! wasi_http_drop {
  ($ty:ty) => {
    fn drop(&mut self, rep: Resource<$ty>) -> wasmtime::Result<()> {
      let _ = self.delete_http(rep)?;
      Ok(())
    }
  };
}

macro_rules! wasi_http_getters {
  ($ty:ty; $(clone $fn:ident -> $ret:ty),* $(,)?) => {
    $(fn $fn(&mut self, self_: Resource<$ty>) -> wasmtime::Result<$ret> {
      Ok(self.wasi_table.get(&self_)?.$fn.clone())
    })*
  };
  ($ty:ty; $(copy $fn:ident -> $ret:ty),* $(,)?) => {
    $(fn $fn(&mut self, self_: Resource<$ty>) -> wasmtime::Result<$ret> {
      Ok(self.wasi_table.get(&self_)?.$fn)
    })*
  };
}

macro_rules! wasi_http_headers_and_consume {
  ($ty:ty) => {
    fn headers(&mut self, self_: Resource<$ty>) -> wasmtime::Result<Resource<WasiHttpFields>> {
      let h = self.wasi_table.get_mut(&self_)?.headers.share_immutable();
      self.push_http(h)
    }
  };
  (consume $ty:ty) => {
    fn consume(&mut self, self_: Resource<$ty>) -> wasmtime::Result<Result<Resource<WasiHttpIncomingBody>, ()>> {
      let Some(body) = self.wasi_table.get_mut(&self_)?.body.take() else {
        return Ok(Err(()));
      };
      Ok(Ok(self.push_http(body)?))
    }
  };
}

pub(super) fn finalize_captured_response(captured: CapturedOutgoingResponse) -> Result<WasiHttpOutgoingResponseData, String> {
  let CapturedOutgoingResponse::Buffered { status, headers, body_buf, body_taken } = captured else {
    return Err("internal error: expected buffered wasi:http response".to_owned());
  };
  let mut g = lock(&body_buf);
  if g.overflowed {
    return Err(format!("wasi:http response body exceeded maximum allowed ({} bytes)", g.max_bytes));
  }
  if g.aborted || (body_taken && !g.finished) {
    return Err("wasi:http response body dropped before finish (http-response-incomplete)".to_owned());
  }
  let trailers = g.trailers.take();
  Ok(WasiHttpOutgoingResponseData { status, headers, body: std::mem::take(&mut g.data), trailers })
}

pub(super) struct ClientCancelGuard(Option<oneshot::Sender<()>>);

impl ClientCancelGuard {
  pub(super) fn new(tx: oneshot::Sender<()>) -> Self {
    Self(Some(tx))
  }
  pub(super) fn disarm(&mut self) {
    self.0 = None;
  }
}

impl Drop for ClientCancelGuard {
  fn drop(&mut self) {
    if let Some(tx) = self.0.take() {
      let _ = tx.send(());
    }
  }
}

fn body_channel_stream(
  prefix: VecDeque<Bytes>, rx: mpsc::Receiver<Result<Bytes, HttpError>>, channel: Arc<Mutex<BodyChannel>>, kind: &'static str, cancel_guard: Option<ClientCancelGuard>,
) -> impl futures_util::Stream<Item = Result<Bytes, HttpError>> + Send + 'static {
  stream::unfold((prefix, rx, channel, cancel_guard, false), move |(mut prefix, mut rx, chan, mut guard, done)| async move {
    if done {
      return None;
    }
    if let Some(chunk) = prefix.pop_front() {
      return Some((Ok(chunk), (prefix, rx, chan, guard, false)));
    }
    match rx.recv().await {
      Some(item) => {
        let is_err = item.is_err();
        if is_err && let Some(g) = guard.as_mut() {
          g.disarm();
        }
        Some((item, (prefix, rx, chan, guard, is_err)))
      }
      None => {
        let (overflowed, aborted, finished, max) = {
          let g = lock(&chan);
          (g.overflowed, g.aborted, g.finished, g.max_bytes)
        };
        if let Some(g) = guard.as_mut() {
          g.disarm();
        }
        if overflowed {
          let msg = match max {
            Some(m) => format!("HTTP {kind} body exceeds maximum allowed ({m} bytes)"),
            None => format!("HTTP {kind} body size limit exceeded"),
          };
          Some((Err(HttpError::config_error(msg)), (prefix, rx, chan, guard, true)))
        } else if aborted || !finished {
          Some((Err(HttpError::config_error(format!("outgoing {kind} body dropped before finish"))), (prefix, rx, chan, guard, true)))
        } else {
          None
        }
      }
    }
  })
}

pub(super) fn into_streaming_response(captured: CapturedOutgoingResponse, cancel_guard: ClientCancelGuard) -> Result<WasiHttpStreamingOutgoingResponse, String> {
  let CapturedOutgoingResponse::Streaming { status, headers, channel, rx } = captured else {
    return Err("internal error: expected streaming wasi:http response".to_owned());
  };
  let Some(rx) = rx else {
    return Err("internal error: streaming response body receiver already consumed".to_owned());
  };
  let body: BoxByteStream = Box::pin(body_channel_stream(VecDeque::new(), rx, Arc::clone(&channel), "response", Some(cancel_guard)));
  Ok(WasiHttpStreamingOutgoingResponse { status, headers, body, channel })
}

macro_rules! wasi_http_resources {
  ($inst:expr; $($name:literal => $ty:ty),+ $(,)?) => {
    $($inst.resource($name, ResourceType::host::<$ty>(), |mut store, rep| {
      let _ = store.data_mut().delete_http::<$ty>(Resource::new_own(rep))?;
      Ok(())
    })?;)+
  };
}

macro_rules! wasi_http_wrap {
  ($inst:expr, $iface:literal; $(
    $mode:ident $wit:literal => $tr:ident :: $meth:ident ($($arg:ident : $ty:ty),*)
  ),+ $(,)?) => {
    $(wasi_http_wrap!(@one $inst, $iface, $mode, $wit, $tr, $meth, ($($arg : $ty),*));)+
  };
  (@one $inst:expr, $iface:literal, trap, $wit:literal, $tr:ident, $meth:ident, ($($arg:ident : $ty:ty),*)) => {
    $inst.func_wrap($wit, |mut store, ($($arg,)*): ($($ty,)*)| {
      if let Err(err) = charge_host_call(&mut store, concat!($iface, ".", $wit))? {
        return Err(wasmtime::Error::msg(err));
      }
      Ok((<WasmStoreState as $tr>::$meth(store.data_mut(), $($arg),*)?,))
    })?;
  };
  (@one $inst:expr, $iface:literal, void_trap, $wit:literal, $tr:ident, $meth:ident, ($($arg:ident : $ty:ty),*)) => {
    $inst.func_wrap($wit, |mut store, ($($arg,)*): ($($ty,)*)| {
      if let Err(err) = charge_host_call(&mut store, concat!($iface, ".", $wit))? {
        return Err(wasmtime::Error::msg(err));
      }
      <WasmStoreState as $tr>::$meth(store.data_mut(), $($arg),*)
    })?;
  };
  (@one $inst:expr, $iface:literal, err_code_pair, $wit:literal, $tr:ident, $meth:ident, ($a:ident : $ta:ty, $b:ident : $tb:ty)) => {
    $inst.func_wrap($wit, |mut store, ($a, $b): ($ta, $tb)| {
      if charge_host_call(&mut store, concat!($iface, ".", $wit))?.is_err() {
        let _ = store.data_mut().delete_http($a);
        if let Some(opt) = $b {
          let _ = store.data_mut().delete_http(opt);
        }
        return Ok((Err(ErrorCode::HttpRequestDenied),));
      }
      Ok((<WasmStoreState as $tr>::$meth(store.data_mut(), $a, $b)?,))
    })?;
  };
}

pub(super) fn add_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  {
    use wasi::http::types::{
      Host, HostFields, HostFutureIncomingResponse, HostFutureTrailers, HostIncomingBody, HostIncomingRequest, HostIncomingResponse, HostOutgoingBody, HostOutgoingRequest, HostOutgoingResponse,
      HostRequestOptions, HostResponseOutparam,
    };
    let mut inst = linker.instance("wasi:http/types@0.2.0")?;
    wasi_http_resources!(inst;
      "fields" => WasiHttpFields,
      "incoming-request" => WasiHttpIncomingRequest,
      "outgoing-request" => WasiHttpOutgoingRequest,
      "request-options" => WasiHttpRequestOptions,
      "response-outparam" => WasiHttpResponseOutparam,
      "incoming-response" => WasiHttpIncomingResponse,
      "incoming-body" => WasiHttpIncomingBody,
      "future-trailers" => WasiHttpFutureTrailers,
      "outgoing-response" => WasiHttpOutgoingResponse,
      "outgoing-body" => WasiHttpOutgoingBody,
      "future-incoming-response" => WasiHttpFutureIncomingResponse,
    );
    wasi_http_wrap!(inst, "wasi:http/types@0.2.0";
      trap "http-error-code" => Host::http_error_code(err: Resource<wasmtime_wasi::p2::IoError>),
      trap "[constructor]fields" => HostFields::new(),
      trap "[static]fields.from-list" => HostFields::from_list(entries: Vec<(String, Vec<u8>)>),
      trap "[method]fields.get" => HostFields::get(self_: Resource<WasiHttpFields>, name: String),
      trap "[method]fields.has" => HostFields::has(self_: Resource<WasiHttpFields>, name: String),
      trap "[method]fields.set" => HostFields::set(self_: Resource<WasiHttpFields>, name: String, value: Vec<Vec<u8>>),
      trap "[method]fields.delete" => HostFields::delete(self_: Resource<WasiHttpFields>, name: String),
      trap "[method]fields.append" => HostFields::append(self_: Resource<WasiHttpFields>, name: String, value: Vec<u8>),
      trap "[method]fields.entries" => HostFields::entries(self_: Resource<WasiHttpFields>),
      trap "[method]fields.clone" => HostFields::clone(self_: Resource<WasiHttpFields>),
      trap "[method]incoming-request.method" => HostIncomingRequest::method(self_: Resource<WasiHttpIncomingRequest>),
      trap "[method]incoming-request.path-with-query" => HostIncomingRequest::path_with_query(self_: Resource<WasiHttpIncomingRequest>),
      trap "[method]incoming-request.scheme" => HostIncomingRequest::scheme(self_: Resource<WasiHttpIncomingRequest>),
      trap "[method]incoming-request.authority" => HostIncomingRequest::authority(self_: Resource<WasiHttpIncomingRequest>),
      trap "[method]incoming-request.headers" => HostIncomingRequest::headers(self_: Resource<WasiHttpIncomingRequest>),
      trap "[method]incoming-request.consume" => HostIncomingRequest::consume(self_: Resource<WasiHttpIncomingRequest>),
      trap "[constructor]outgoing-request" => HostOutgoingRequest::new(headers: Resource<WasiHttpFields>),
      trap "[method]outgoing-request.body" => HostOutgoingRequest::body(self_: Resource<WasiHttpOutgoingRequest>),
      trap "[method]outgoing-request.method" => HostOutgoingRequest::method(self_: Resource<WasiHttpOutgoingRequest>),
      trap "[method]outgoing-request.set-method" => HostOutgoingRequest::set_method(self_: Resource<WasiHttpOutgoingRequest>, method: Method),
      trap "[method]outgoing-request.path-with-query" => HostOutgoingRequest::path_with_query(self_: Resource<WasiHttpOutgoingRequest>),
      trap "[method]outgoing-request.set-path-with-query" => HostOutgoingRequest::set_path_with_query(self_: Resource<WasiHttpOutgoingRequest>, path_with_query: Option<String>),
      trap "[method]outgoing-request.scheme" => HostOutgoingRequest::scheme(self_: Resource<WasiHttpOutgoingRequest>),
      trap "[method]outgoing-request.set-scheme" => HostOutgoingRequest::set_scheme(self_: Resource<WasiHttpOutgoingRequest>, scheme: Option<Scheme>),
      trap "[method]outgoing-request.authority" => HostOutgoingRequest::authority(self_: Resource<WasiHttpOutgoingRequest>),
      trap "[method]outgoing-request.set-authority" => HostOutgoingRequest::set_authority(self_: Resource<WasiHttpOutgoingRequest>, authority: Option<String>),
      trap "[method]outgoing-request.headers" => HostOutgoingRequest::headers(self_: Resource<WasiHttpOutgoingRequest>),
      trap "[constructor]request-options" => HostRequestOptions::new(),
      trap "[method]request-options.connect-timeout" => HostRequestOptions::connect_timeout(self_: Resource<WasiHttpRequestOptions>),
      trap "[method]request-options.set-connect-timeout" => HostRequestOptions::set_connect_timeout(self_: Resource<WasiHttpRequestOptions>, duration: Option<u64>),
      trap "[method]request-options.first-byte-timeout" => HostRequestOptions::first_byte_timeout(self_: Resource<WasiHttpRequestOptions>),
      trap "[method]request-options.set-first-byte-timeout" => HostRequestOptions::set_first_byte_timeout(self_: Resource<WasiHttpRequestOptions>, duration: Option<u64>),
      trap "[method]request-options.between-bytes-timeout" => HostRequestOptions::between_bytes_timeout(self_: Resource<WasiHttpRequestOptions>),
      trap "[method]request-options.set-between-bytes-timeout" => HostRequestOptions::set_between_bytes_timeout(self_: Resource<WasiHttpRequestOptions>, duration: Option<u64>),
      void_trap "[static]response-outparam.set" => HostResponseOutparam::set(param: Resource<WasiHttpResponseOutparam>, response: Result<Resource<WasiHttpOutgoingResponse>, ErrorCode>),
      trap "[method]incoming-response.status" => HostIncomingResponse::status(self_: Resource<WasiHttpIncomingResponse>),
      trap "[method]incoming-response.headers" => HostIncomingResponse::headers(self_: Resource<WasiHttpIncomingResponse>),
      trap "[method]incoming-response.consume" => HostIncomingResponse::consume(self_: Resource<WasiHttpIncomingResponse>),
      trap "[method]incoming-body.stream" => HostIncomingBody::stream(self_: Resource<WasiHttpIncomingBody>),
      trap "[static]incoming-body.finish" => HostIncomingBody::finish(this: Resource<WasiHttpIncomingBody>),
      trap "[method]future-trailers.subscribe" => HostFutureTrailers::subscribe(self_: Resource<WasiHttpFutureTrailers>),
      trap "[method]future-trailers.get" => HostFutureTrailers::get(self_: Resource<WasiHttpFutureTrailers>),
      trap "[constructor]outgoing-response" => HostOutgoingResponse::new(headers: Resource<WasiHttpFields>),
      trap "[method]outgoing-response.status-code" => HostOutgoingResponse::status_code(self_: Resource<WasiHttpOutgoingResponse>),
      trap "[method]outgoing-response.set-status-code" => HostOutgoingResponse::set_status_code(self_: Resource<WasiHttpOutgoingResponse>, status_code: u16),
      trap "[method]outgoing-response.headers" => HostOutgoingResponse::headers(self_: Resource<WasiHttpOutgoingResponse>),
      trap "[method]outgoing-response.body" => HostOutgoingResponse::body(self_: Resource<WasiHttpOutgoingResponse>),
      trap "[method]outgoing-body.write" => HostOutgoingBody::write(self_: Resource<WasiHttpOutgoingBody>),
      err_code_pair "[static]outgoing-body.finish" => HostOutgoingBody::finish(this: Resource<WasiHttpOutgoingBody>, trailers: Option<Resource<WasiHttpFields>>),
      trap "[method]future-incoming-response.subscribe" => HostFutureIncomingResponse::subscribe(self_: Resource<WasiHttpFutureIncomingResponse>),
      trap "[method]future-incoming-response.get" => HostFutureIncomingResponse::get(self_: Resource<WasiHttpFutureIncomingResponse>),
    );
  }
  {
    use wasi::http::outgoing_handler::Host;
    let mut inst = linker.instance("wasi:http/outgoing-handler@0.2.0")?;
    wasi_http_wrap!(inst, "wasi:http/outgoing-handler@0.2.0";
      err_code_pair "handle" => Host::handle(request: Resource<WasiHttpOutgoingRequest>, options: Option<Resource<WasiHttpRequestOptions>>),
    );
  }
  Ok(())
}

impl wasi::http::types::Host for WasmStoreState {
  fn http_error_code(&mut self, err: Resource<wasmtime_wasi::p2::IoError>) -> wasmtime::Result<Option<ErrorCode>> {
    let io_err = self.wasi_table.get(&err)?;
    Ok(io_err.downcast_ref::<WasiHttpStreamError>().map(|e| e.0.clone()))
  }
}

impl wasi::http::types::HostFields for WasmStoreState {
  fn new(&mut self) -> wasmtime::Result<Resource<WasiHttpFields>> {
    self.push_http(WasiHttpFields::new_mutable())
  }
  fn from_list(&mut self, entries: Vec<(String, Vec<u8>)>) -> wasmtime::Result<Result<Resource<WasiHttpFields>, HeaderError>> {
    let mut inner = FieldsInner::default();
    for (k, v) in entries {
      if let Err(e) = inner.append(k, v)? {
        return Ok(Err(e));
      }
    }
    Ok(Ok(self.push_http(WasiHttpFields::from_sanitized_owned(inner))?))
  }
  fn get(&mut self, self_: Resource<WasiHttpFields>, name: String) -> wasmtime::Result<Vec<Vec<u8>>> {
    Ok(self.wasi_table.get(&self_)?.inner().get(&name))
  }
  fn has(&mut self, self_: Resource<WasiHttpFields>, name: String) -> wasmtime::Result<bool> {
    Ok(self.wasi_table.get(&self_)?.inner().has(&name))
  }
  fn set(&mut self, self_: Resource<WasiHttpFields>, name: String, value: Vec<Vec<u8>>) -> wasmtime::Result<Result<(), HeaderError>> {
    self.mutate_fields(&self_, |g| g.set(name, value))
  }
  fn delete(&mut self, self_: Resource<WasiHttpFields>, name: String) -> wasmtime::Result<Result<(), HeaderError>> {
    self.mutate_fields(&self_, |g| Ok(g.delete(&name)))
  }
  fn append(&mut self, self_: Resource<WasiHttpFields>, name: String, value: Vec<u8>) -> wasmtime::Result<Result<(), HeaderError>> {
    self.mutate_fields(&self_, |g| g.append(name, value))
  }
  fn entries(&mut self, self_: Resource<WasiHttpFields>) -> wasmtime::Result<Vec<(String, Vec<u8>)>> {
    Ok(self.wasi_table.get(&self_)?.snapshot())
  }
  fn clone(&mut self, self_: Resource<WasiHttpFields>) -> wasmtime::Result<Resource<WasiHttpFields>> {
    let cloned = self.wasi_table.get(&self_)?.clone_mutable();
    self.push_http(cloned)
  }
  wasi_http_drop!(WasiHttpFields);
}

impl wasi::http::types::HostIncomingRequest for WasmStoreState {
  wasi_http_getters!(WasiHttpIncomingRequest; clone method -> Method, clone path_with_query -> Option<String>, clone scheme -> Option<Scheme>, clone authority -> Option<String>);
  wasi_http_headers_and_consume!(WasiHttpIncomingRequest);
  wasi_http_headers_and_consume!(consume WasiHttpIncomingRequest);
  wasi_http_drop!(WasiHttpIncomingRequest);
}

impl wasi::http::types::HostOutgoingRequest for WasmStoreState {
  fn new(&mut self, headers: Resource<WasiHttpFields>) -> wasmtime::Result<Resource<WasiHttpOutgoingRequest>> {
    let fields = self.delete_http(headers)?.into_owned_mutable();
    let body_channel = BodyChannel::new_buffered(BodyChannelKind::Request, Some(self.caller_context.max_payload_bytes()));
    self.push_http(WasiHttpOutgoingRequest { method: Method::Get, path_with_query: None, scheme: None, authority: None, headers: fields, body_channel, body_taken: false })
  }
  fn body(&mut self, self_: Resource<WasiHttpOutgoingRequest>) -> wasmtime::Result<Result<Resource<WasiHttpOutgoingBody>, ()>> {
    let req = self.wasi_table.get_mut(&self_)?;
    if req.body_taken {
      return Ok(Err(()));
    }
    req.body_taken = true;
    let chan = Arc::clone(&req.body_channel);
    Ok(Ok(self.push_http(WasiHttpOutgoingBody { sink: OutgoingBodySink::Channel(chan), stream_taken: false, finished: false })?))
  }
  wasi_http_getters!(WasiHttpOutgoingRequest; clone method -> Method, clone path_with_query -> Option<String>, clone scheme -> Option<Scheme>, clone authority -> Option<String>);
  fn set_method(&mut self, self_: Resource<WasiHttpOutgoingRequest>, method: Method) -> wasmtime::Result<Result<(), ()>> {
    if let Method::Other(ref s) = method
      && (s.len() > MAX_WASI_HTTP_METHOD_BYTES || !is_valid_http_token(s))
    {
      return Ok(Err(()));
    }
    self.wasi_table.get_mut(&self_)?.method = method;
    Ok(Ok(()))
  }
  fn set_path_with_query(&mut self, self_: Resource<WasiHttpOutgoingRequest>, path_with_query: Option<String>) -> wasmtime::Result<Result<(), ()>> {
    if let Some(ref p) = path_with_query
      && (p.bytes().any(|b| b <= 0x20 || b == 0x7F) || (!p.starts_with('/') && p != "*"))
    {
      return Ok(Err(()));
    }
    self.wasi_table.get_mut(&self_)?.path_with_query = path_with_query;
    Ok(Ok(()))
  }
  fn set_scheme(&mut self, self_: Resource<WasiHttpOutgoingRequest>, scheme: Option<Scheme>) -> wasmtime::Result<Result<(), ()>> {
    if let Some(Scheme::Other(ref s)) = scheme
      && (s.is_empty() || !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))
    {
      return Ok(Err(()));
    }
    self.wasi_table.get_mut(&self_)?.scheme = scheme;
    Ok(Ok(()))
  }
  fn set_authority(&mut self, self_: Resource<WasiHttpOutgoingRequest>, authority: Option<String>) -> wasmtime::Result<Result<(), ()>> {
    if let Some(ref a) = authority
      && (a.is_empty() || a.contains('@') || a.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b'/' || b == b'?' || b == b'#' || b == b'\\'))
    {
      return Ok(Err(()));
    }
    self.wasi_table.get_mut(&self_)?.authority = authority;
    Ok(Ok(()))
  }
  wasi_http_headers_and_consume!(WasiHttpOutgoingRequest);
  wasi_http_drop!(WasiHttpOutgoingRequest);
}

macro_rules! wasi_http_opt_setters {
  ($ty:ty; $($fn:ident => $field:ident : $val_ty:ty),+ $(,)?) => {
    $(fn $fn(&mut self, self_: Resource<$ty>, val: $val_ty) -> wasmtime::Result<Result<(), ()>> {
      self.wasi_table.get_mut(&self_)?.$field = val;
      Ok(Ok(()))
    })+
  };
}

impl wasi::http::types::HostRequestOptions for WasmStoreState {
  fn new(&mut self) -> wasmtime::Result<Resource<WasiHttpRequestOptions>> {
    self.push_http(WasiHttpRequestOptions::default())
  }
  wasi_http_getters!(WasiHttpRequestOptions; copy connect_timeout -> Option<u64>, copy first_byte_timeout -> Option<u64>, copy between_bytes_timeout -> Option<u64>);
  wasi_http_opt_setters!(WasiHttpRequestOptions; set_connect_timeout => connect_timeout: Option<u64>, set_first_byte_timeout => first_byte_timeout: Option<u64>, set_between_bytes_timeout => between_bytes_timeout: Option<u64>);
  wasi_http_drop!(WasiHttpRequestOptions);
}

impl wasi::http::types::HostResponseOutparam for WasmStoreState {
  fn set(&mut self, param: Resource<WasiHttpResponseOutparam>, response: Result<Resource<WasiHttpOutgoingResponse>, ErrorCode>) -> wasmtime::Result<()> {
    let mut outparam = self.delete_http(param)?;
    let Some(target) = outparam.target.take() else {
      return Ok(());
    };
    let result = match response {
      Ok(resp_res) => {
        let resp = self.delete_http(resp_res)?;
        let captured = match resp.body {
          OutgoingResponseBodyState::Buffered(body_buf) => {
            CapturedOutgoingResponse::Buffered { status: resp.status_code, headers: resp.headers.into_sanitized_entries(), body_buf, body_taken: resp.body_taken }
          }
          OutgoingResponseBodyState::Streaming { channel, rx } => {
            if !resp.body_taken {
              let mut g = lock(&channel);
              g.finished = true;
              g.close_transport(None);
            }
            CapturedOutgoingResponse::Streaming { status: resp.status_code, headers: resp.headers.into_sanitized_entries(), channel, rx }
          }
        };
        Ok(captured)
      }
      Err(code) => Err(code),
    };
    match target {
      ResponseOutparamTarget::Buffered => self.wasi_http_tasks.buffered_response = Some(result),
      ResponseOutparamTarget::Streaming(tx) => {
        let _ = tx.send(result);
      }
    }
    Ok(())
  }
  wasi_http_drop!(WasiHttpResponseOutparam);
}

impl wasi::http::types::HostIncomingResponse for WasmStoreState {
  wasi_http_getters!(WasiHttpIncomingResponse; copy status -> u16);
  wasi_http_headers_and_consume!(WasiHttpIncomingResponse);
  wasi_http_headers_and_consume!(consume WasiHttpIncomingResponse);
  wasi_http_drop!(WasiHttpIncomingResponse);
}

impl wasi::http::types::HostIncomingBody for WasmStoreState {
  fn stream(&mut self, self_: Resource<WasiHttpIncomingBody>) -> wasmtime::Result<Result<Resource<DynInputStream>, ()>> {
    let Some(source) = self.wasi_table.get_mut(&self_)?.source.take() else {
      return Ok(Err(()));
    };
    let token = Arc::new(());
    let stream: DynInputStream = match source {
      IncomingBodySource::Buffered(data) => Box::new(BoundedWasiInputStream { data, offset: 0, _token: Arc::clone(&token) }),
      IncomingBodySource::Streaming(inner) => Box::new(StreamingWasiInputStream { inner, pending: Bytes::new(), bytes_read: 0, eof: false, error: None, _token: Arc::clone(&token) }),
    };
    let res = self.wasi_table.push(stream)?;
    self.wasi_http_tasks.track_input_stream(res.rep(), &token);
    Ok(Ok(res))
  }
  fn finish(&mut self, this: Resource<WasiHttpIncomingBody>) -> wasmtime::Result<Resource<WasiHttpFutureTrailers>> {
    let trailers = self.delete_http(this)?.trailers;
    self.push_http(WasiHttpFutureTrailers { trailers: Some(trailers), taken: false })
  }
  wasi_http_drop!(WasiHttpIncomingBody);
}

impl wasi::http::types::HostFutureTrailers for WasmStoreState {
  fn subscribe(&mut self, self_: Resource<WasiHttpFutureTrailers>) -> wasmtime::Result<Resource<DynPollable>> {
    let parent_rep = self_.rep();
    let pollable = subscribe(&mut self.wasi_table, self_)?;
    self.wasi_http_tasks.track_child_pollable::<WasiHttpFutureTrailers>(pollable.rep(), parent_rep);
    Ok(pollable)
  }
  fn get(&mut self, self_: Resource<WasiHttpFutureTrailers>) -> wasmtime::Result<Option<Result<Result<Option<Resource<WasiHttpFields>>, ErrorCode>, ()>>> {
    let fut = self.wasi_table.get_mut(&self_)?;
    if fut.taken {
      return Ok(Some(Err(())));
    }
    fut.taken = true;
    match fut.trailers.take().flatten() {
      Some(f) => Ok(Some(Ok(Ok(Some(self.push_http(f)?))))),
      None => Ok(Some(Ok(Ok(None)))),
    }
  }
  wasi_http_drop!(WasiHttpFutureTrailers);
}

impl wasi::http::types::HostOutgoingResponse for WasmStoreState {
  fn new(&mut self, headers: Resource<WasiHttpFields>) -> wasmtime::Result<Resource<WasiHttpOutgoingResponse>> {
    let fields = self.delete_http(headers)?.into_owned_mutable();
    let max_bytes = self.caller_context.max_payload_bytes();
    let body = if self.wasi_http_tasks.is_streaming_response() {
      let (channel, rx) = BodyChannel::new(BodyChannelKind::Response, Some(max_bytes), WASI_HTTP_RESP_BODY_CHANNEL_CAPACITY);
      OutgoingResponseBodyState::Streaming { channel, rx: Some(rx) }
    } else {
      OutgoingResponseBodyState::Buffered(ResponseBodyBuffer::new(max_bytes))
    };
    self.push_http(WasiHttpOutgoingResponse { status_code: 200, headers: fields, body, body_taken: false })
  }
  wasi_http_getters!(WasiHttpOutgoingResponse; copy status_code -> u16);
  fn set_status_code(&mut self, self_: Resource<WasiHttpOutgoingResponse>, status_code: u16) -> wasmtime::Result<Result<(), ()>> {
    if !(100..=599).contains(&status_code) {
      return Ok(Err(()));
    }
    self.wasi_table.get_mut(&self_)?.status_code = status_code;
    Ok(Ok(()))
  }
  wasi_http_headers_and_consume!(WasiHttpOutgoingResponse);
  fn body(&mut self, self_: Resource<WasiHttpOutgoingResponse>) -> wasmtime::Result<Result<Resource<WasiHttpOutgoingBody>, ()>> {
    let resp = self.wasi_table.get_mut(&self_)?;
    if resp.body_taken {
      return Ok(Err(()));
    }
    resp.body_taken = true;
    let sink = match &resp.body {
      OutgoingResponseBodyState::Buffered(buf) => OutgoingBodySink::Response(Arc::clone(buf)),
      OutgoingResponseBodyState::Streaming { channel, .. } => OutgoingBodySink::Channel(Arc::clone(channel)),
    };
    Ok(Ok(self.push_http(WasiHttpOutgoingBody { sink, stream_taken: false, finished: false })?))
  }
  wasi_http_drop!(WasiHttpOutgoingResponse);
}

impl wasi::http::types::HostOutgoingBody for WasmStoreState {
  fn write(&mut self, self_: Resource<WasiHttpOutgoingBody>) -> wasmtime::Result<Result<Resource<DynOutputStream>, ()>> {
    let body = self.wasi_table.get_mut(&self_)?;
    if body.stream_taken {
      return Ok(Err(()));
    }
    body.stream_taken = true;
    let sink = body.sink.clone();
    let token = Arc::new(());
    let stream: DynOutputStream = Box::new(BoundedWasiOutputStream { sink, _token: Arc::clone(&token) });
    let res = self.wasi_table.push_child(stream, &self_)?;
    self.wasi_http_tasks.track_output_stream(res.rep(), &token);
    Ok(Ok(res))
  }
  fn finish(&mut self, this: Resource<WasiHttpOutgoingBody>, trailers: Option<Resource<WasiHttpFields>>) -> wasmtime::Result<Result<(), ErrorCode>> {
    let mut body = self.delete_http(this)?;
    let trailer_entries = match trailers {
      Some(t) => Some(self.delete_http(t)?.into_sanitized_entries()),
      None => None,
    };
    body.finished = true;
    match &body.sink {
      OutgoingBodySink::Response(buf) => {
        let mut g = lock(buf);
        g.finished = true;
        g.trailers = trailer_entries;
        if g.overflowed {
          return Ok(Err(ErrorCode::HttpResponseBodySize(Some(g.max_bytes as u64))));
        }
      }
      OutgoingBodySink::Channel(chan) => {
        let mut g = lock(chan);
        g.finished = true;
        g.trailers = trailer_entries;
        let overflow_err = g.overflowed.then(|| {
          let kind = match g.kind {
            BodyChannelKind::Request => "request",
            BodyChannelKind::Response => "response",
          };
          let max = g.max_bytes.unwrap_or(0);
          HttpError::config_error(format!("HTTP {kind} body exceeds maximum allowed ({max} bytes)"))
        });
        g.close_transport(overflow_err);
        if g.overflowed {
          let max = g.max_bytes.map(|m| m as u64);
          return Ok(Err(match g.kind {
            BodyChannelKind::Request => ErrorCode::HttpRequestBodySize(max),
            BodyChannelKind::Response => ErrorCode::HttpResponseBodySize(max),
          }));
        }
      }
    }
    Ok(Ok(()))
  }
  wasi_http_drop!(WasiHttpOutgoingBody);
}

impl wasi::http::types::HostFutureIncomingResponse for WasmStoreState {
  fn subscribe(&mut self, self_: Resource<WasiHttpFutureIncomingResponse>) -> wasmtime::Result<Resource<DynPollable>> {
    let parent_rep = self_.rep();
    let pollable = subscribe(&mut self.wasi_table, self_)?;
    self.wasi_http_tasks.track_child_pollable::<WasiHttpFutureIncomingResponse>(pollable.rep(), parent_rep);
    Ok(pollable)
  }
  fn get(&mut self, self_: Resource<WasiHttpFutureIncomingResponse>) -> wasmtime::Result<Option<Result<Result<Resource<WasiHttpIncomingResponse>, ErrorCode>, ()>>> {
    let ready_opt = {
      let fut = self.wasi_table.get_mut(&self_)?;
      if fut.taken {
        return Ok(Some(Err(())));
      }
      if fut.ready_result.is_none()
        && let Some(ref mut rx) = fut.rx
      {
        match rx.try_recv() {
          Ok(res) => {
            fut.ready_result = Some(res);
            fut.rx = None;
            fut.abort_handle = None;
          }
          Err(oneshot::error::TryRecvError::Empty) => return Ok(None),
          Err(oneshot::error::TryRecvError::Closed) => {
            let _ = lock(&fut.permit).take();
            fut.ready_result = Some(Err(ErrorCode::HttpResponseIncomplete));
            fut.rx = None;
            fut.abort_handle = None;
          }
        }
      }
      let Some(res) = fut.ready_result.take() else {
        return Ok(None);
      };
      fut.taken = true;
      res
    };
    match ready_opt {
      Ok(resp) => {
        let incoming = WasiHttpIncomingResponse {
          status: resp.status,
          headers: WasiHttpFields::from_immutable_entries(resp.headers),
          body: Some(WasiHttpIncomingBody { source: Some(IncomingBodySource::Streaming(resp.body)), trailers: None }),
        };
        Ok(Some(Ok(Ok(self.push_http(incoming)?))))
      }
      Err(code) => Ok(Some(Ok(Err(code)))),
    }
  }
  wasi_http_drop!(WasiHttpFutureIncomingResponse);
}

fn ns_to_clamped_ms(ns: Option<u64>, host_cap_ms: u64) -> Option<u64> {
  ns.map(|n| (n / 1_000_000).max(1).min(host_cap_ms))
}

impl wasi::http::outgoing_handler::Host for WasmStoreState {
  fn handle(&mut self, request: Resource<WasiHttpOutgoingRequest>, options: Option<Resource<WasiHttpRequestOptions>>) -> wasmtime::Result<Result<Resource<WasiHttpFutureIncomingResponse>, ErrorCode>> {
    let req = self.delete_http(request)?;
    let opts = match options {
      Some(o) => self.delete_http(o)?,
      None => WasiHttpRequestOptions::default(),
    };
    let scheme_str = match req.scheme {
      Some(Scheme::Http) => "http",
      Some(Scheme::Https) => "https",
      _ => return Ok(Err(ErrorCode::HttpRequestUriInvalid)),
    };
    let Some(authority) = req.authority.as_deref().filter(|a| !a.is_empty()) else {
      return Ok(Err(ErrorCode::HttpRequestUriInvalid));
    };
    let path_and_query = req.path_with_query.as_deref().unwrap_or("/");
    if !path_and_query.starts_with('/') {
      return Ok(Err(ErrorCode::HttpRequestUriInvalid));
    }
    let url_str = format!("{scheme_str}://{authority}{path_and_query}");
    let Ok(parsed) = Url::parse(&url_str) else {
      return Ok(Err(ErrorCode::HttpRequestUriInvalid));
    };

    let allow_loopback = self.wasi_http.allow_loopback;
    let block_private_ips = self.wasi_http.block_private_ips;
    if let Err(code) = check_target_url_policy(&parsed, &self.caller_context, allow_loopback, block_private_ips) {
      return Ok(Err(code));
    }

    let method = match method_to_string(&req.method) {
      Ok(m) => m,
      Err(code) => return Ok(Err(code)),
    };

    let Ok(permit) = Arc::clone(self.wasi_http.outbound_semaphore()).try_acquire_owned() else {
      return Ok(Err(ErrorCode::ConnectionLimitReached));
    };

    let host_cap_ms = self.caller_context.max_outbound_http_timeout_ms().max(1);
    let default_timeout_ms = DEFAULT_WASI_HTTP_TIMEOUT_MS.clamp(1, host_cap_ms);
    let connect_ms = ns_to_clamped_ms(opts.connect_timeout, host_cap_ms);
    let first_byte_ms = ns_to_clamped_ms(opts.first_byte_timeout, host_cap_ms);
    let between_bytes_ms = ns_to_clamped_ms(opts.between_bytes_timeout, host_cap_ms);
    let (overall_timeout_ms, effective_connect_ms) = match (connect_ms, first_byte_ms) {
      (Some(c), Some(fb)) => (c.saturating_add(fb), Some(c)),
      (Some(c), None) => (c.saturating_add(default_timeout_ms), Some(c)),
      (None, Some(fb)) => (default_timeout_ms.saturating_add(fb), Some(default_timeout_ms)),
      (None, None) => (default_timeout_ms, None),
    };
    let overall_timeout_ms = overall_timeout_ms.clamp(1, host_cap_ms);
    let between_bytes_timeout = Duration::from_millis(between_bytes_ms.unwrap_or(default_timeout_ms));
    let max_resp_bytes = self.caller_context.max_payload_bytes();

    let mut cfg = RequestConfig::new()
      .method(method)
      .redirect(if self.wasi_http.max_redirects > 0 { RedirectMode::Follow } else { RedirectMode::Manual })
      .block_private_ips(block_private_ips)
      .allow_loopback(allow_loopback)
      .max_body_bytes(max_resp_bytes.max(1))
      .timeout(overall_timeout_ms);
    if let Some(ms) = effective_connect_ms {
      cfg = cfg.connect_timeout(ms);
    }
    if let Some(ms) = first_byte_ms {
      cfg = cfg.headers_timeout(ms);
    }
    if let Some(ms) = between_bytes_ms {
      cfg = cfg.body_timeout(ms);
    }

    for (k, v) in &req.headers.inner().entries {
      if !req.headers.sanitized && (validate_header_name(k).is_err() || !is_valid_header_value_within_limit(v)) {
        return Ok(Err(ErrorCode::HttpProtocolError));
      }
      let Ok(v_str) = std::str::from_utf8(v) else {
        return Ok(Err(ErrorCode::HttpProtocolError));
      };
      if !is_valid_http_field_value(v_str) {
        return Ok(Err(ErrorCode::HttpProtocolError));
      }
      cfg.config.headers.push_append(k.clone(), v_str.to_owned());
    }

    let redirect_caller = Arc::clone(&self.caller_context);
    let max_redirects = self.wasi_http.max_redirects;
    cfg.on_redirect = Some(Arc::new(move |hop| {
      let rc = Arc::clone(&redirect_caller);
      Box::pin(async move {
        if hop.hop > max_redirects {
          return Err(HttpError::config_error(format!("redirect limit exceeded ({max_redirects})")));
        }
        check_target_url_policy(&hop.to, &rc, allow_loopback, block_private_ips).map_err(|_| HttpError::config_error("redirect target denied by policy"))?;
        Ok(RedirectAction::default())
      })
    }));

    if req.body_taken {
      enum AttachedRequestBody {
        Finished(VecDeque<Bytes>),
        Streaming { prefix: VecDeque<Bytes>, rx: mpsc::Receiver<Result<Bytes, HttpError>> },
      }
      let attached = {
        let mut g = lock(&req.body_channel);
        if g.overflowed {
          return Ok(Err(ErrorCode::HttpRequestBodySize(g.max_bytes.map(|m| m as u64))));
        }
        if g.aborted {
          return Ok(Err(ErrorCode::HttpProtocolError));
        }
        let prefix = match &mut g.transport {
          BodyChannelTransport::Buffered(chunks) => std::mem::take(chunks),
          BodyChannelTransport::Streaming { .. } => VecDeque::new(),
        };
        if g.finished {
          AttachedRequestBody::Finished(prefix)
        } else {
          let (tx, rx) = mpsc::channel(WASI_HTTP_REQ_BODY_CHANNEL_CAPACITY);
          g.transport = BodyChannelTransport::Streaming { tx: Some(tx), pending_permit: None };
          AttachedRequestBody::Streaming { prefix, rx }
        }
      };
      match attached {
        AttachedRequestBody::Finished(mut chunks) => {
          if chunks.len() == 1 {
            cfg.body = RequestBody::from(chunks.pop_front().unwrap_or_default());
          } else if !chunks.is_empty() {
            let total: usize = chunks.iter().map(Bytes::len).sum();
            let mut merged = Vec::with_capacity(total);
            for c in chunks {
              merged.extend_from_slice(&c);
            }
            cfg.body = RequestBody::from(merged);
          }
        }
        AttachedRequestBody::Streaming { prefix, rx } => {
          let chan_ref = Arc::clone(&req.body_channel);
          cfg.body = RequestBody::stream(body_channel_stream(prefix, rx, chan_ref, "request", None), None);
        }
      }
    }

    let http_client = match self.wasi_http.resolve_isolated_client() {
      Ok(c) => c,
      Err(code) => return Ok(Err(code)),
    };
    let (tx, rx) = oneshot::channel();
    let shared_permit = Arc::new(Mutex::new(Some(permit)));
    let task_permit = Arc::clone(&shared_permit);

    let join = tokio::spawn(async move {
      let _permit_guard = &task_permit;
      let resp = match http_client.request(&url_str, cfg).await {
        Ok(r) => r,
        Err(e) => {
          let _ = lock(&task_permit).take();
          let _ = tx.send(Err(map_http_error(&e)));
          return;
        }
      };
      if resp.content_length().is_some_and(|len| len > max_resp_bytes as u64) {
        resp.cancel();
        let _ = lock(&task_permit).take();
        let _ = tx.send(Err(ErrorCode::HttpResponseBodySize(Some(max_resp_bytes as u64))));
        return;
      }
      let status = resp.status;
      let headers: Vec<(String, Vec<u8>)> = resp.headers.iter().map(|(k, v)| (k.to_owned(), v.as_bytes().to_vec())).collect();
      let cancel_body = resp.body.clone();
      let body_stream = resp.stream();
      let _ = tx.send(Ok(IncomingResponseData {
        status,
        headers,
        body: StreamingBodyInner {
          kind: BodyChannelKind::Response,
          stream: body_stream,
          cancel_body: Some(cancel_body),
          max_bytes: max_resp_bytes,
          between_bytes_timeout,
          overflowed: None,
          _permit: Some(task_permit),
        },
      }));
    });
    let abort_handle = join.abort_handle();
    let future_permit = Arc::clone(&shared_permit);
    self.wasi_http_tasks.register(abort_handle.clone(), shared_permit);

    let fut = WasiHttpFutureIncomingResponse { rx: Some(rx), ready_result: None, abort_handle: Some(abort_handle), permit: future_permit, taken: false };
    Ok(Ok(self.push_http(fut)?))
  }
}
