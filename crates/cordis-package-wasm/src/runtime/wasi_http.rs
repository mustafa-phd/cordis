use super::{
  handle::{MAX_GUEST_ERROR_BYTES, WasmPluginHandle, current_active_plugin_stack, with_inherited_plugin_stack},
  http_policy::{UrlPolicyError, WasmHttpPolicy, build_outbound_request_config, check_target_url_policy_with_local},
  store::{HostHeapBudget, HostHeapReservation, WasmStoreState, charge_host_call},
};
use crate::wire::services::http::{
  MAX_HTTP_HEADER_NAME_BYTES, MAX_HTTP_HEADER_VALUE_BYTES, MAX_HTTP_HEADERS, MAX_HTTP_TOTAL_HEADER_BYTES, is_forbidden_http_header, is_forbidden_http_trailer, is_valid_http_field_value_bytes,
};
use cordis_core::lock::{lock, read, write};
use cordis_http::{BoxByteStream, Bytes, Http, HttpConfig, HttpError, HttpErrorCode, RequestBody, ResponseBody, is_valid_http_field_value, is_valid_http_token};
use cordis_integrity::fxhash::{FxBuildHasher, FxHashMap, FxHashSet};
use futures_util::{FutureExt, StreamExt};
use std::{
  collections::VecDeque,
  fmt::{self, Write as _},
  future::Future,
  pin::Pin,
  sync::atomic::{AtomicBool, AtomicUsize, Ordering},
  sync::{Arc, Mutex, Weak},
  task::{Context as TaskContext, Poll, Waker},
  time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use url::Url;
use wasmtime::component::{Linker, Resource, ResourceType, WasmList, WasmStr};
use wasmtime_wasi::{
  ResourceTable,
  p2::{DynInputStream, DynOutputStream, DynPollable, InputStream, OutputStream, Pollable, StreamError, StreamResult, subscribe},
};
const MAX_WASI_HTTP_HEADERS: usize = MAX_HTTP_HEADERS;
const MAX_WASI_HTTP_HEADER_NAME_BYTES: usize = MAX_HTTP_HEADER_NAME_BYTES;
const MAX_WASI_HTTP_HEADER_VALUE_BYTES: usize = MAX_HTTP_HEADER_VALUE_BYTES;
const MAX_WASI_HTTP_TOTAL_HEADER_BYTES: usize = MAX_HTTP_TOTAL_HEADER_BYTES;
const MAX_WASI_HTTP_METHOD_BYTES: usize = 32;
const MAX_WASI_HTTP_PATH_WITH_QUERY_BYTES: usize = 8 * 1024;
const MAX_WASI_HTTP_AUTHORITY_BYTES: usize = 256;
const MAX_WASI_HTTP_SCHEME_BYTES: usize = 16;
const WASI_HTTP_WRITE_CHUNK_LIMIT: usize = 64 * 1024;
const WASI_HTTP_REQ_BODY_CHANNEL_CAPACITY: usize = 4;
const WASI_HTTP_RESP_BODY_CHANNEL_CAPACITY: usize = 8;
const MAX_CONSECUTIVE_EMPTY_CHUNKS: usize = 8;
const DEFAULT_WASI_HTTP_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_WASI_HTTP_INBOUND_BETWEEN_BYTES_TIMEOUT: Duration = Duration::from_secs(30);
const HOST_HEAP_BUDGET_ERR: &str = "WASI HTTP host heap budget exceeded";
pub const LOCAL_HTTP_SERVICE_DOMAIN: &str = ".cordis.internal";
pub const DEFAULT_MAX_HTTP_CHAIN_DEPTH: u8 = 8;
pub const MAX_HTTP_CHAIN_DEPTH_CAP: u8 = 32;
tokio::task_local! {
  static ACTIVE_HTTP_CHAIN_DEPTH: u8;
}
#[inline]
fn current_http_chain_depth() -> u8 {
  ACTIVE_HTTP_CHAIN_DEPTH.try_with(|d| *d).unwrap_or(0)
}
pub fn ready_wasi_http_trailers_receiver(trailers: Option<Vec<(String, Vec<u8>)>>) -> WasiHttpTrailersReceiver {
  let (tx, rx) = oneshot::channel();
  let _ = tx.send(Ok(trailers));
  rx
}
fn normalize_local_service_name(name: &str) -> Result<String, crate::error::WasmHostError> {
  let trimmed = name.trim();
  if trimmed.is_empty() || trimmed.len() > 63 || trimmed.starts_with('-') || trimmed.ends_with('-') || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
    return Err(crate::error::WasmHostError::InvalidManifest(format!("invalid local HTTP service name {name:?}: expected a non-empty ASCII DNS label")));
  }
  Ok(trimmed.to_ascii_lowercase())
}
fn parse_local_service_host(host: &str) -> Option<String> {
  let trimmed = host.trim_end_matches('.');
  if trimmed.len() <= LOCAL_HTTP_SERVICE_DOMAIN.len() {
    return None;
  }
  let split = trimmed.len() - LOCAL_HTTP_SERVICE_DOMAIN.len();
  if !trimmed[split..].eq_ignore_ascii_case(LOCAL_HTTP_SERVICE_DOMAIN) {
    return None;
  }
  let label = &trimmed[..split];
  if label.is_empty() || label.contains('.') {
    return None;
  }
  Some(label.to_ascii_lowercase())
}
pub type WasiHttpTrailersReceiver = oneshot::Receiver<Result<Option<Vec<(String, Vec<u8>)>>, ErrorCode>>;
pub struct WasiHttpOutboundHookRequest {
  pub method: String,
  pub url: String,
  pub scheme: Option<String>,
  pub authority: Option<String>,
  pub path_with_query: Option<String>,
  pub headers: Vec<(String, Vec<u8>)>,
  pub body: BoxByteStream,
  pub trailers: Option<WasiHttpTrailersReceiver>,
  pub max_response_bytes: usize,
  pub timeout: Duration,
  pub between_bytes_timeout: Duration,
}
pub struct WasiHttpOutboundHookResponse {
  pub status: u16,
  pub headers: Vec<(String, Vec<u8>)>,
  pub body: BoxByteStream,
  pub trailers: Option<WasiHttpTrailersReceiver>,
}
impl WasiHttpOutboundHookResponse {
  pub fn buffered(status: u16, headers: Vec<(String, Vec<u8>)>, body: Vec<u8>) -> Self {
    let body: BoxByteStream = if body.is_empty() {
      Box::pin(futures_util::stream::empty())
    } else {
      let b = Bytes::from(body);
      Box::pin(futures_util::stream::once(async move { Ok(b) }))
    };
    Self { status, headers, body, trailers: None }
  }
  pub fn with_trailers(mut self, trailers: Vec<(String, Vec<u8>)>) -> Self {
    self.trailers = Some(ready_wasi_http_trailers_receiver(Some(trailers)));
    self
  }
}
pub enum WasiHttpOutboundHookOutcome {
  Handled(Result<WasiHttpOutboundHookResponse, ErrorCode>),
  Passthrough(WasiHttpOutboundHookRequest),
}
pub type WasiHttpOutboundHook = Arc<dyn Fn(WasiHttpOutboundHookRequest) -> Pin<Box<dyn Future<Output = WasiHttpOutboundHookOutcome> + Send>> + Send + Sync>;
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
    "wasi:http/types.future-incoming-response": WasiHttpFutureIncomingResponse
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
  #[doc(hidden)]
  pub trailers: Option<WasiHttpTrailersReceiver>,
}
pub struct WasiHttpStreamingOutgoingResponse {
  pub status: u16,
  pub headers: Vec<(String, Vec<u8>)>,
  pub body: BoxByteStream,
  channel: Arc<Mutex<BodyChannel>>,
}
#[derive(Clone, Default)]
pub(super) struct WasiHttpHostState {
  http_client_fast: IsolatedHttpClientFast,
  http_client_init: Arc<Mutex<()>>,
  outbound_semaphore: Arc<std::sync::OnceLock<Arc<Semaphore>>>,
  max_open_streams: usize,
  pub(super) allow_loopback: bool,
  pub(super) block_private_ips: bool,
  pub(super) max_redirects: usize,
  local_services: Arc<std::sync::RwLock<FxHashMap<String, WasmPluginHandle>>>,
  outbound_hook: Arc<std::sync::RwLock<Option<WasiHttpOutboundHook>>>,
  has_outbound_hook: Arc<AtomicBool>,
  pub(super) max_chain_depth: u8,
}
impl WasiHttpStreamingOutgoingResponse {
  /// Returns any sanitized HTTP trailers delivered when the streaming response body finished.
  pub fn trailers(&self) -> Option<Vec<(String, Vec<u8>)>> {
    lock(&self.channel).trailers.as_ref().map(|(t, _)| t.clone())
  }
  /// Attaches an async receiver that resolves with any sanitized HTTP trailers once the body finishes.
  pub fn take_trailers_receiver(&self) -> WasiHttpTrailersReceiver {
    lock(&self.channel).attach_trailers_receiver()
  }
}
type IsolatedHttpClientFast = Arc<std::sync::OnceLock<(cordis_core::Context, Arc<Http>)>>;
impl WasiHttpHostState {
  pub(super) fn new() -> Self {
    Self { max_open_streams: crate::limits::DEFAULT_MAX_OPEN_HTTP_STREAMS, block_private_ips: true, max_redirects: 5, max_chain_depth: DEFAULT_MAX_HTTP_CHAIN_DEPTH, ..Self::default() }
  }
  pub(super) fn register_local_service(&self, service_name: &str, handle: WasmPluginHandle) -> Result<(), crate::error::WasmHostError> {
    write(&self.local_services).insert(normalize_local_service_name(service_name)?, handle);
    Ok(())
  }
  pub(super) fn unregister_local_service(&self, service_name: &str) -> bool {
    write(&self.local_services).remove(&service_name.trim().to_ascii_lowercase()).is_some()
  }
  fn lookup_local_service(&self, service_name: &str) -> Option<WasmPluginHandle> {
    read(&self.local_services).get(service_name).cloned()
  }
  pub(super) fn set_outbound_hook(&self, hook: Option<WasiHttpOutboundHook>) {
    self.has_outbound_hook.store(hook.is_some(), Ordering::Release);
    *write(&self.outbound_hook) = hook;
  }
  fn outbound_hook(&self) -> Option<WasiHttpOutboundHook> {
    self.has_outbound_hook.load(Ordering::Acquire).then(|| read(&self.outbound_hook).clone()).flatten()
  }
  pub(super) fn for_plugin(&self, max_open_streams: usize) -> Self {
    Self { outbound_semaphore: Arc::default(), max_open_streams: max_open_streams.max(1), ..self.clone() }
  }
  fn policy(&self) -> WasmHttpPolicy {
    WasmHttpPolicy {
      allow_loopback: self.allow_loopback,
      block_private_ips: self.block_private_ips,
      max_redirects: self.max_redirects,
      default_timeout_ms: DEFAULT_WASI_HTTP_TIMEOUT_MS,
      max_timeout_ms: u64::MAX,
    }
  }
  fn outbound_semaphore(&self) -> &Arc<Semaphore> {
    let max = self.max_open_streams.max(1);
    self.outbound_semaphore.get_or_init(|| Arc::new(Semaphore::new(max)))
  }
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
type ReservedHeaderEntries = (Vec<(String, Vec<u8>)>, HostHeapReservation);
fn delete_typed_resource<T: Send + 'static>(table: &mut ResourceTable, rep: u32) -> bool {
  matches!(table.delete(Resource::<T>::new_own(rep)), Err(wasmtime_wasi::ResourceTableError::HasChildren))
}
fn collect_child_pollables<T: Send + 'static>(table: &ResourceTable, parent_rep: u32, out: &mut FxHashSet<usize>) {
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
struct TrackedChildPollable {
  pollable_rep: u32,
  parent_rep: u32,
  has_exact_child: fn(&ResourceTable, u32, u32) -> bool,
}
struct TrackedStream {
  rep: u32,
  alive: Weak<()>,
  is_output: bool,
}
struct TrackedTypedResource {
  rep: u32,
  delete: fn(&mut ResourceTable, u32) -> bool,
}
struct TaskEntry {
  handle: Option<tokio::task::AbortHandle>,
  permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
}
struct TaskSlab {
  entries: FxHashMap<usize, TaskEntry>,
  next_id: usize,
  active: Arc<AtomicUsize>,
}
struct TaskSlotGuard {
  slab: Arc<Mutex<TaskSlab>>,
  slot_idx: Option<usize>,
}
pub(super) struct WasiHttpTaskTracker {
  task_slab: Option<(Arc<Mutex<TaskSlab>>, Arc<AtomicUsize>)>,
  child_pollables: FxHashMap<u32, TrackedChildPollable>,
  parent_children: FxHashMap<u32, Vec<u32>>,
  streams: FxHashMap<u32, TrackedStream>,
  resources: FxHashMap<u32, TrackedTypedResource>,
  heap_budget: HostHeapBudget,
  buffered_response: Option<Result<CapturedOutgoingResponse, CapturedResponseError>>,
  peak_tracked: usize,
  streaming_response: bool,
  chain_depth: u8,
}
impl TrackedChildPollable {
  fn delete_from(&self, table: &mut ResourceTable) {
    if (self.has_exact_child)(table, self.parent_rep, self.pollable_rep) {
      let _ = delete_typed_resource::<DynPollable>(table, self.pollable_rep);
    }
  }
}
impl TrackedStream {
  fn delete_from(&self, table: &mut ResourceTable) -> bool {
    if self.alive.strong_count() == 0 {
      return false;
    }
    if self.is_output { delete_typed_resource::<DynOutputStream>(table, self.rep) } else { delete_typed_resource::<DynInputStream>(table, self.rep) }
  }
  fn collect_child_pollables(&self, table: &ResourceTable, out: &mut FxHashSet<usize>) {
    if self.alive.strong_count() == 0 {
      return;
    }
    if self.is_output { collect_child_pollables::<DynOutputStream>(table, self.rep, out) } else { collect_child_pollables::<DynInputStream>(table, self.rep, out) }
  }
}
impl TaskSlab {
  fn new(active: Arc<AtomicUsize>) -> Self {
    Self { entries: FxHashMap::default(), next_id: 0, active }
  }
  fn reserve(&mut self, permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>) -> usize {
    let id = self.next_id;
    self.next_id = self.next_id.wrapping_add(1);
    self.entries.insert(id, TaskEntry { handle: None, permit });
    self.active.fetch_add(1, Ordering::Release);
    id
  }
  fn set_handle(&mut self, id: usize, handle: tokio::task::AbortHandle) {
    if let Some(entry) = self.entries.get_mut(&id) {
      entry.handle = Some(handle);
    }
  }
  fn release(&mut self, id: usize) {
    if self.entries.remove(&id).is_some() {
      let _ = self.active.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| Some(cur.saturating_sub(1)));
    }
  }
  fn abort_all(&mut self) {
    for (_, entry) in self.entries.drain() {
      if let Some(handle) = entry.handle {
        handle.abort();
      }
      let _ = lock(&entry.permit).take();
    }
    self.active.store(0, Ordering::Release);
  }
}
impl Drop for TaskSlotGuard {
  fn drop(&mut self) {
    if let Some(idx) = self.slot_idx.take() {
      lock(&self.slab).release(idx);
    }
  }
}
impl WasiHttpTaskTracker {
  pub(super) fn new(heap_budget: HostHeapBudget) -> Self {
    Self {
      task_slab: None,
      child_pollables: FxHashMap::default(),
      parent_children: FxHashMap::default(),
      streams: FxHashMap::default(),
      resources: FxHashMap::default(),
      heap_budget,
      buffered_response: None,
      peak_tracked: 0,
      streaming_response: false,
      chain_depth: 0,
    }
  }
  #[inline]
  fn budget(&self) -> &HostHeapBudget {
    &self.heap_budget
  }
  #[inline]
  fn has_active_tasks(&self) -> bool {
    self.task_slab.as_ref().is_some_and(|(_, active)| active.load(Ordering::Acquire) > 0)
  }
  #[inline]
  pub(super) fn is_active(&self) -> bool {
    self.streaming_response || self.buffered_response.is_some() || !self.child_pollables.is_empty() || !self.streams.is_empty() || !self.resources.is_empty() || self.has_active_tasks()
  }
  #[inline]
  fn is_streaming_response(&self) -> bool {
    self.streaming_response
  }
  pub(super) fn peak_tracked(&self) -> usize {
    self.peak_tracked
  }
  #[inline]
  pub(super) fn take_buffered_response(&mut self) -> Option<Result<CapturedOutgoingResponse, CapturedResponseError>> {
    self.buffered_response.take()
  }
  #[inline]
  fn record_peak(&mut self) {
    self.peak_tracked = self.peak_tracked.max(self.resources.len() + self.streams.len() + self.child_pollables.len())
  }
  fn reserve_task_slot(&mut self, permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>) -> (usize, TaskSlotGuard) {
    let (slab, _) = self.task_slab.get_or_insert_with(|| {
      let active = Arc::new(AtomicUsize::new(0));
      (Arc::new(Mutex::new(TaskSlab::new(Arc::clone(&active)))), active)
    });
    let idx = lock(slab).reserve(permit);
    (idx, TaskSlotGuard { slab: Arc::clone(slab), slot_idx: Some(idx) })
  }
  fn bind_task_handle(&self, idx: usize, handle: tokio::task::AbortHandle) {
    if let Some((slab, _)) = &self.task_slab {
      lock(slab).set_handle(idx, handle);
    }
  }
  #[inline]
  fn untrack_resource(&mut self, rep: u32) {
    self.remove_rep_from_maps(rep);
    if !self.parent_children.is_empty() {
      self.parent_children.remove(&rep);
    }
  }
  pub(super) fn abort_all(&mut self) {
    if let Some((slab, active)) = &self.task_slab
      && active.load(Ordering::Acquire) > 0
    {
      lock(slab).abort_all();
    }
  }
  fn remove_rep_from_maps(&mut self, rep: u32) {
    if !self.child_pollables.is_empty() {
      self.child_pollables.remove(&rep);
    }
    if !self.streams.is_empty() {
      self.streams.remove(&rep);
    }
    if !self.resources.is_empty() {
      self.resources.remove(&rep);
    }
  }
  fn track_stream(&mut self, rep: u32, token: &Arc<()>, is_output: bool) {
    self.remove_rep_from_maps(rep);
    self.streams.insert(rep, TrackedStream { rep, alive: Arc::downgrade(token), is_output });
    self.record_peak();
  }
  /// Aborts all in-flight outbound HTTP tasks and deletes only transient per-call
  /// `wasi:http` resources from `table` in topological order (child pollables -> streams -> parents),
  /// preserving persistent WASI stdio and preopen handles.
  pub(super) fn reset(&mut self, table: &mut ResourceTable) {
    (self.streaming_response, self.buffered_response) = (false, None);
    let has_tasks = self.has_active_tasks();
    if !has_tasks && self.child_pollables.is_empty() && self.streams.is_empty() && self.resources.is_empty() {
      return;
    }
    if has_tasks {
      self.abort_all();
    }
    self.parent_children.clear();
    self.child_pollables.drain().for_each(|(_, e)| e.delete_from(table));
    let deferred: Vec<_> = self.streams.drain().filter_map(|(_, e)| e.delete_from(table).then_some(e)).collect();
    if !deferred.is_empty() {
      let mut child_ptrs = FxHashSet::default();
      deferred.iter().for_each(|e| e.collect_child_pollables(table, &mut child_ptrs));
      if !child_ptrs.is_empty() {
        let reps: Vec<u32> = table.iter_mut().filter_map(|(r, e)| child_ptrs.contains(&(std::ptr::from_ref(e.downcast_ref::<DynPollable>()?) as usize)).then_some(r)).collect();
        reps.into_iter().for_each(|r| {
          let _ = delete_typed_resource::<DynPollable>(table, r);
        });
      }
      deferred.into_iter().for_each(|e| {
        let _ = e.delete_from(table);
      });
    }
    self.resources.drain().for_each(|(_, e)| {
      let _ = (e.delete)(table, e.rep);
    });
  }
  fn push_resource<T: Send + 'static>(&mut self, table: &mut ResourceTable, val: T) -> Result<Resource<T>, wasmtime_wasi::ResourceTableError> {
    let res = table.push(val)?;
    self.remove_rep_from_maps(res.rep());
    self.resources.insert(res.rep(), TrackedTypedResource { rep: res.rep(), delete: delete_typed_resource::<T> });
    self.record_peak();
    Ok(res)
  }
  fn track_child_pollable<P: Send + 'static>(&mut self, pollable_rep: u32, parent_rep: u32) {
    self.remove_rep_from_maps(pollable_rep);
    self.child_pollables.insert(pollable_rep, TrackedChildPollable { pollable_rep, parent_rep, has_exact_child: parent_has_exact_child::<P> });
    self.parent_children.entry(parent_rep).or_default().push(pollable_rep);
    self.record_peak();
  }
}
impl Drop for WasiHttpTaskTracker {
  fn drop(&mut self) {
    self.abort_all()
  }
}
#[derive(Clone)]
enum FieldValues {
  Single(Vec<u8>),
  Multi(Vec<Vec<u8>>),
}
impl FieldValues {
  #[inline]
  fn len(&self) -> usize {
    match self {
      Self::Single(_) => 1,
      Self::Multi(v) => v.len(),
    }
  }
  #[inline]
  fn as_slice(&self) -> &[Vec<u8>] {
    match self {
      Self::Single(v) => std::slice::from_ref(v),
      Self::Multi(v) => v.as_slice(),
    }
  }
  fn from_vec(v: Vec<Vec<u8>>) -> Self {
    let mut v = v;
    if v.len() == 1 { Self::Single(v.swap_remove(0)) } else { Self::Multi(v) }
  }
  #[inline]
  fn push(&mut self, val: Vec<u8>) {
    match self {
      Self::Single(first) => *self = Self::Multi(vec![std::mem::take(first), val]),
      Self::Multi(v) => v.push(val),
    }
  }
}
#[derive(Clone)]
struct FieldBucket {
  values: FieldValues,
  bytes: usize,
}
struct FieldsInner {
  buckets: FxHashMap<String, FieldBucket>,
  entry_count: usize,
  total_bytes: usize,
  reservation: HostHeapReservation,
}
#[inline]
fn with_lower_header_name<R>(name: &str, f: impl FnOnce(&str) -> R) -> Option<R> {
  if name.len() > MAX_WASI_HTTP_HEADER_NAME_BYTES {
    return None;
  }
  if !name.bytes().any(|b| b.is_ascii_uppercase()) {
    return Some(f(name));
  }
  let mut buf = [0u8; MAX_WASI_HTTP_HEADER_NAME_BYTES];
  let slice = &mut buf[..name.len()];
  slice.copy_from_slice(name.as_bytes());
  slice.make_ascii_lowercase();
  std::str::from_utf8(slice).ok().map(f)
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
#[inline]
fn is_valid_method_other(s: &str) -> bool {
  s.len() <= MAX_WASI_HTTP_METHOD_BYTES && is_valid_http_token(s)
}
#[inline]
fn is_valid_scheme_str(s: &str) -> bool {
  !s.is_empty() && s.len() <= MAX_WASI_HTTP_SCHEME_BYTES && s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}
#[inline]
fn is_valid_path_with_query(p: &str) -> bool {
  p.len() <= MAX_WASI_HTTP_PATH_WITH_QUERY_BYTES && !p.bytes().any(|b| b <= 0x20 || b == 0x7F) && (p.starts_with('/') || p == "*")
}
#[inline]
fn is_valid_authority(a: &str) -> bool {
  !a.is_empty() && a.len() <= MAX_WASI_HTTP_AUTHORITY_BYTES && !a.contains('@') && !a.bytes().any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'/' | b'?' | b'#' | b'\\'))
}
impl FieldsInner {
  fn new(budget: &HostHeapBudget) -> Self {
    Self { buckets: FxHashMap::default(), entry_count: 0, total_bytes: 0, reservation: budget.empty_reservation() }
  }
  fn with_capacity(cap: usize, budget: &HostHeapBudget) -> Self {
    Self { buckets: FxHashMap::with_capacity_and_hasher(cap, FxBuildHasher::new()), entry_count: 0, total_bytes: 0, reservation: budget.empty_reservation() }
  }
  fn check_header_limits(count: usize, total: usize) -> wasmtime::Result<()> {
    if count > MAX_WASI_HTTP_HEADERS {
      return Err(wasmtime::Error::msg(format!("header count exceeds limit ({MAX_WASI_HTTP_HEADERS})")));
    }
    if total > MAX_WASI_HTTP_TOTAL_HEADER_BYTES {
      return Err(wasmtime::Error::msg(format!("header section exceeds limit ({MAX_WASI_HTTP_TOTAL_HEADER_BYTES} bytes)")));
    }
    Ok(())
  }
  fn append_borrowed(&mut self, name: &str, value: &[u8]) -> wasmtime::Result<Result<(), HeaderError>> {
    if let Err(err) = validate_header_name(name) {
      return Ok(Err(err));
    }
    if let Err(err) = validate_header_value(value)? {
      return Ok(Err(err));
    }
    self.append_validated_lower(name.to_ascii_lowercase(), value.to_vec())
  }
  fn delete_validated_lower(&mut self, lower: &str) {
    if let Some(bucket) = self.buckets.remove(lower) {
      self.entry_count = self.entry_count.saturating_sub(bucket.values.len());
      self.total_bytes = self.total_bytes.saturating_sub(bucket.bytes);
      self.reservation.shrink(bucket.bytes);
    }
  }
  fn get(&self, name: &str) -> Vec<Vec<u8>> {
    with_lower_header_name(name, |l| self.buckets.get(l).map(|b| b.values.as_slice().to_vec())).flatten().unwrap_or_default()
  }
  fn has(&self, name: &str) -> bool {
    with_lower_header_name(name, |l| self.buckets.contains_key(l)).unwrap_or(false)
  }
  fn clone_exact(&self, budget: &HostHeapBudget) -> wasmtime::Result<Self> {
    Ok(Self {
      buckets: self.buckets.clone(),
      entry_count: self.entry_count,
      total_bytes: self.total_bytes,
      reservation: budget.try_reserve(self.total_bytes).ok_or_else(|| wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))?,
    })
  }
  fn push_bucket(&mut self, key: String, val: Vec<u8>, add: usize) {
    match self.buckets.entry(key) {
      std::collections::hash_map::Entry::Occupied(mut occ) => {
        let b = occ.get_mut();
        b.values.push(val);
        b.bytes = b.bytes.saturating_add(add);
      }
      std::collections::hash_map::Entry::Vacant(vac) => {
        vac.insert(FieldBucket { values: FieldValues::Single(val), bytes: add });
      }
    }
    self.entry_count += 1;
    self.total_bytes = self.total_bytes.saturating_add(add);
  }
  fn from_entries_unchecked_immutable(entries: Vec<(String, Vec<u8>)>, budget: &HostHeapBudget) -> Self {
    let (mut inner, mut planned_count, mut planned_bytes) = (Self::with_capacity(entries.len().min(MAX_WASI_HTTP_HEADERS), budget), 0usize, 0usize);
    for (k, v) in &entries {
      let next = planned_bytes.saturating_add(k.len().saturating_add(v.len()));
      if planned_count >= MAX_WASI_HTTP_HEADERS || next > MAX_WASI_HTTP_TOTAL_HEADER_BYTES {
        break;
      }
      (planned_count, planned_bytes) = (planned_count + 1, next);
    }
    let batch_reserved = inner.reservation.try_grow(planned_bytes);
    inner.push_lower_entries(entries.into_iter().take(planned_count), !batch_reserved);
    inner
  }
  fn from_reserved_entries_immutable(entries: Vec<(String, Vec<u8>)>, reservation: HostHeapReservation) -> Self {
    let mut inner = Self { buckets: FxHashMap::with_capacity_and_hasher(entries.len().min(MAX_WASI_HTTP_HEADERS), FxBuildHasher::new()), entry_count: 0, total_bytes: 0, reservation };
    inner.push_lower_entries(entries, false);
    inner
  }
  fn append_validated_lower(&mut self, lower: String, value: Vec<u8>) -> wasmtime::Result<Result<(), HeaderError>> {
    let add = lower.len().saturating_add(value.len());
    let next = self.total_bytes.checked_add(add).ok_or_else(|| wasmtime::Error::msg("header section size overflow"))?;
    Self::check_header_limits(self.entry_count + 1, next)?;
    if !self.reservation.try_grow(add) {
      return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
    }
    self.push_bucket(lower, value, add);
    Ok(Ok(()))
  }
  fn set_validated_lower(&mut self, lower: String, values: Vec<Vec<u8>>, added_bytes: usize) -> wasmtime::Result<Result<(), HeaderError>> {
    let (rc, rb) = self.buckets.get(&lower).map_or((0, 0), |b| (b.values.len(), b.bytes));
    let (nc, nt) = (self.entry_count.saturating_sub(rc).saturating_add(values.len()), self.total_bytes.saturating_sub(rb).saturating_add(added_bytes));
    Self::check_header_limits(nc, nt)?;
    if !self.reservation.try_resize(nt) {
      return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
    }
    if values.is_empty() {
      self.buckets.remove(&lower);
    } else {
      self.buckets.insert(lower, FieldBucket { values: FieldValues::from_vec(values), bytes: added_bytes });
    }
    (self.entry_count, self.total_bytes) = (nc, nt);
    Ok(Ok(()))
  }
  fn clone_sanitized(&self, budget: &HostHeapBudget) -> wasmtime::Result<Self> {
    let mut out = Self::with_capacity(self.buckets.len().min(MAX_WASI_HTTP_HEADERS), budget);
    self.for_each_valid_entry(true, |k, v| {
      if out.entry_count >= MAX_WASI_HTTP_HEADERS {
        return Ok(false);
      }
      let add = k.len().saturating_add(v.len());
      if out.total_bytes.checked_add(add).is_none_or(|n| n > MAX_WASI_HTTP_TOTAL_HEADER_BYTES) {
        return Ok(true);
      }
      if !out.reservation.try_grow(add) {
        return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
      }
      out.push_bucket(k.to_owned(), v.to_vec(), add);
      Ok(true)
    })?;
    Ok(out)
  }
  fn into_entries(self, already_sanitized: bool) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::with_capacity(self.entry_count);
    let _ = self.drain_entries::<()>(|k, v| {
      if already_sanitized || (validate_header_name(&k).is_ok() && is_valid_header_value_within_limit(&v)) {
        out.push((k, v));
      }
      Ok(())
    });
    out
  }
  fn snapshot_entries(&self, sanitize: bool) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::with_capacity(self.entry_count);
    let _ = self.for_each_valid_entry::<()>(sanitize, |k, v| {
      out.push((k.to_owned(), v.to_vec()));
      Ok(true)
    });
    out
  }
  fn push_lower_entries(&mut self, entries: impl IntoIterator<Item = (String, Vec<u8>)>, reserve_each: bool) {
    for (mut k, v) in entries {
      let add = k.len().saturating_add(v.len());
      if reserve_each && !self.reservation.try_grow(add) {
        break;
      }
      if k.bytes().any(|b| b.is_ascii_uppercase()) {
        k.make_ascii_lowercase();
      }
      self.push_bucket(k, v, add);
    }
  }
  fn for_each_valid_entry<'a, E>(&'a self, sanitize: bool, mut visit: impl FnMut(&'a str, &'a [u8]) -> Result<bool, E>) -> Result<(), E> {
    for (k, bucket) in &self.buckets {
      if sanitize && validate_header_name(k).is_err() {
        continue;
      }
      for v in bucket.values.as_slice() {
        if sanitize && !is_valid_header_value_within_limit(v) {
          continue;
        }
        if !visit(k, v)? {
          return Ok(());
        }
      }
    }
    Ok(())
  }
  fn drain_entries<E>(self, mut visit: impl FnMut(String, Vec<u8>) -> Result<(), E>) -> Result<(), E> {
    for (k, bucket) in self.buckets {
      match bucket.values {
        FieldValues::Single(v) => visit(k, v)?,
        FieldValues::Multi(vals) => {
          let (mut key, mut it) = (Some(k), vals.into_iter().peekable());
          while let Some(v) = it.next() {
            if let Some(k_owned) = if it.peek().is_some() { key.clone() } else { key.take() } {
              visit(k_owned, v)?;
            }
          }
        }
      }
    }
    Ok(())
  }
}
enum FieldsStorage {
  Owned(FieldsInner),
  Shared(Arc<FieldsInner>),
}
impl FieldsStorage {
  fn into_owned_or_arc(self) -> Result<FieldsInner, Arc<FieldsInner>> {
    match self {
      Self::Owned(inner) => Ok(inner),
      Self::Shared(arc) => Arc::try_unwrap(arc),
    }
  }
}
pub struct WasiHttpFields {
  storage: FieldsStorage,
  mutable: bool,
  sanitized: bool,
}
impl WasiHttpFields {
  fn new_mutable(budget: &HostHeapBudget) -> Self {
    Self::from_sanitized_owned(FieldsInner::new(budget))
  }
  fn from_sanitized_owned(inner: FieldsInner) -> Self {
    Self { storage: FieldsStorage::Owned(inner), mutable: true, sanitized: true }
  }
  fn from_immutable_entries(entries: Vec<(String, Vec<u8>)>, budget: &HostHeapBudget) -> Self {
    Self { storage: FieldsStorage::Owned(FieldsInner::from_entries_unchecked_immutable(entries, budget)), mutable: false, sanitized: false }
  }
  fn from_reserved_immutable_entries(entries: Vec<(String, Vec<u8>)>, reservation: HostHeapReservation) -> Self {
    Self { storage: FieldsStorage::Owned(FieldsInner::from_reserved_entries_immutable(entries, reservation)), mutable: false, sanitized: false }
  }
  fn inner(&self) -> &FieldsInner {
    match &self.storage {
      FieldsStorage::Owned(i) => i,
      FieldsStorage::Shared(a) => a,
    }
  }
  fn clone_mutable(&self, budget: &HostHeapBudget) -> wasmtime::Result<Self> {
    Ok(Self::from_sanitized_owned(if self.sanitized { self.inner().clone_exact(budget)? } else { self.inner().clone_sanitized(budget)? }))
  }
  fn into_owned_mutable(self, budget: &HostHeapBudget) -> wasmtime::Result<Self> {
    match self.storage {
      FieldsStorage::Owned(i) if self.sanitized => Ok(Self::from_sanitized_owned(i)),
      _ => self.clone_mutable(budget),
    }
  }
  fn snapshot(&self) -> Vec<(String, Vec<u8>)> {
    self.inner().snapshot_entries(false)
  }
  fn share_immutable(&mut self, budget: &HostHeapBudget) -> Self {
    let arc = match &mut self.storage {
      FieldsStorage::Shared(arc) => Arc::clone(arc),
      FieldsStorage::Owned(inner) => {
        let arc = Arc::new(std::mem::replace(inner, FieldsInner::new(budget)));
        self.storage = FieldsStorage::Shared(Arc::clone(&arc));
        self.mutable = false;
        arc
      }
    };
    Self { storage: FieldsStorage::Shared(arc), mutable: false, sanitized: self.sanitized }
  }
  fn into_sanitized_entries(self, budget: &HostHeapBudget) -> wasmtime::Result<ReservedHeaderEntries> {
    match self.storage.into_owned_or_arc() {
      Ok(mut inner) => {
        let mut reservation = inner.reservation.take();
        let entries = inner.into_entries(self.sanitized);
        if !self.sanitized {
          let kept: usize = entries.iter().map(|(k, v)| k.len().saturating_add(v.len())).sum();
          reservation.shrink(reservation.bytes().saturating_sub(kept));
        }
        Ok((entries, reservation))
      }
      Err(arc) => {
        let entries = arc.snapshot_entries(!self.sanitized);
        let kept: usize = entries.iter().map(|(k, v)| k.len().saturating_add(v.len())).sum();
        let reservation = budget.try_reserve(kept).ok_or_else(|| wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))?;
        Ok((entries, reservation))
      }
    }
  }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum BodyChannelKind {
  Request,
  Response,
}
impl BodyChannelKind {
  #[inline]
  const fn label(self) -> &'static str {
    if matches!(self, Self::Request) { "request" } else { "response" }
  }
  #[inline]
  const fn timeout_err(self) -> ErrorCode {
    if matches!(self, Self::Request) { ErrorCode::ConnectionReadTimeout } else { ErrorCode::HttpResponseTimeout }
  }
  #[inline]
  const fn aborted_err(self) -> ErrorCode {
    if matches!(self, Self::Request) { ErrorCode::ConnectionTerminated } else { ErrorCode::HttpResponseIncomplete }
  }
}
pub(super) struct BudgetedChunk {
  bytes: Bytes,
  _reservation: HostHeapReservation,
}
enum BodyChannelTransport {
  Buffered(Vec<u8>),
  Streaming { queue: VecDeque<Result<BudgetedChunk, HttpError>>, capacity: usize, receiver_dropped: bool, reader_waker: Option<Waker>, writer_waker: Option<Waker> },
}
pub(super) struct BodyChannel {
  kind: BodyChannelKind,
  transport: BodyChannelTransport,
  reservation: HostHeapReservation,
  bytes_written: usize,
  max_bytes: Option<usize>,
  finished: bool,
  aborted: bool,
  overflowed: bool,
  disallow_trailers: bool,
  trailers: Option<ReservedHeaderEntries>,
  trailers_tx: Option<oneshot::Sender<TrailersOutcome>>,
}
impl BodyChannel {
  fn streaming_transport(capacity: usize) -> BodyChannelTransport {
    BodyChannelTransport::Streaming { queue: VecDeque::with_capacity(capacity), capacity, receiver_dropped: false, reader_waker: None, writer_waker: None }
  }
  fn new(kind: BodyChannelKind, max_bytes: Option<usize>, transport: BodyChannelTransport, budget: &HostHeapBudget) -> Arc<Mutex<Self>> {
    Arc::new(Mutex::new(Self {
      kind,
      transport,
      reservation: budget.empty_reservation(),
      bytes_written: 0,
      max_bytes,
      finished: false,
      aborted: false,
      overflowed: false,
      disallow_trailers: false,
      trailers: None,
      trailers_tx: None,
    }))
  }
  fn new_streaming(kind: BodyChannelKind, max_bytes: Option<usize>, capacity: usize, budget: &HostHeapBudget) -> Arc<Mutex<Self>> {
    Self::new(kind, max_bytes, Self::streaming_transport(capacity), budget)
  }
  fn new_buffered(kind: BodyChannelKind, max_bytes: Option<usize>, budget: &HostHeapBudget) -> Arc<Mutex<Self>> {
    Self::new(kind, max_bytes, BodyChannelTransport::Buffered(Vec::new()), budget)
  }
  fn is_streaming(&self) -> bool {
    matches!(self.transport, BodyChannelTransport::Streaming { .. })
  }
  fn notify_trailers(&mut self, outcome: TrailersOutcome) {
    if let Some(tx) = self.trailers_tx.take() {
      let _ = tx.send(outcome);
    }
  }
  fn fail_and_close(&mut self, abort: bool, err_code: ErrorCode, msg: String) {
    if abort {
      self.aborted = true;
    }
    self.notify_trailers(Err(err_code));
    self.close_transport(Some(HttpError::config_error(msg)));
  }
  fn take_buffered_bytes(&mut self) -> (Vec<u8>, HostHeapReservation) {
    (
      match &mut self.transport {
        BodyChannelTransport::Buffered(buf) => std::mem::take(buf),
        BodyChannelTransport::Streaming { .. } => Vec::new(),
      },
      self.reservation.take(),
    )
  }
  fn attach_trailers_receiver(&mut self) -> WasiHttpTrailersReceiver {
    let (tx, rx) = oneshot::channel();
    if self.finished {
      let _ = tx.send(if self.overflowed { Err(body_size_error(self.kind, self.max_bytes)) } else { Ok(self.trailers.as_ref().map(|(t, _)| t.clone())) });
    } else if self.aborted {
      let _ = tx.send(Err(self.kind.aborted_err()));
    } else {
      self.trailers_tx = Some(tx);
    }
    rx
  }
  fn close_transport(&mut self, err: Option<HttpError>) {
    match &mut self.transport {
      BodyChannelTransport::Buffered(buf) if err.is_some() => {
        buf.clear();
        buf.shrink_to_fit();
        self.reservation.release_all();
      }
      BodyChannelTransport::Buffered(_) => {}
      BodyChannelTransport::Streaming { queue, reader_waker, writer_waker, .. } => {
        if let Some(err) = err {
          queue.push_back(Err(err));
        }
        [reader_waker.take(), writer_waker.take()].into_iter().flatten().for_each(Waker::wake);
      }
    }
  }
}
macro_rules! impl_pollable {
  ($ty:ty => |$self:ident| $body:expr) => {
    impl Pollable for $ty {
      fn ready<'life0, 'async_trait>(&'life0 mut $self) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
      where
        'life0: 'async_trait,
        Self: 'async_trait,
      {
        $body
      }
    }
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
      ErrorCode::HttpRequestBodySize(Some(limit)) => write!(f, "HTTP request body exceeds maximum allowed ({limit} bytes)"),
      ErrorCode::HttpResponseBodySize(Some(limit)) => write!(f, "HTTP response body exceeds maximum allowed ({limit} bytes)"),
      other => f.write_str(match other {
        ErrorCode::ConnectionReadTimeout => "HTTP request body stream timed out",
        ErrorCode::HttpResponseTimeout => "HTTP response body stream timed out",
        ErrorCode::HttpRequestBodySize(None) => "HTTP request body size limit exceeded",
        ErrorCode::HttpResponseBodySize(None) => "HTTP response body size limit exceeded",
        ErrorCode::HttpProtocolError => "HTTP stream protocol error",
        ErrorCode::HttpResponseIncomplete => "HTTP response body stream incomplete",
        ErrorCode::ConnectionTimeout => "HTTP connection timed out",
        ErrorCode::ConnectionRefused => "HTTP connection refused",
        ErrorCode::ConnectionTerminated => "HTTP connection terminated",
        ErrorCode::DnsError(_) => "HTTP DNS resolution failed",
        ErrorCode::TlsCertificateError => "HTTP TLS certificate error",
        ErrorCode::TlsProtocolError => "HTTP TLS protocol error",
        ErrorCode::HttpRequestDenied => "HTTP request denied",
        ErrorCode::LoopDetected => "HTTP redirect loop detected",
        _ => "HTTP body stream failed",
      }),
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
  let l = max_bytes.map(|n| n as u64);
  if matches!(kind, BodyChannelKind::Request) { ErrorCode::HttpRequestBodySize(l) } else { ErrorCode::HttpResponseBodySize(l) }
}
fn body_size_err_msg(label: &str, max_bytes: Option<usize>) -> String {
  match max_bytes {
    Some(m) => format!("HTTP {label} body exceeds maximum allowed ({m} bytes)"),
    None => format!("HTTP {label} body size limit exceeded"),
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
    _ => {
      *overflowed = true;
      Err(stream_error_from_code(body_size_error(kind, Some(max_bytes))))
    }
  }
}
fn map_stream_http_error(err: &HttpError, kind: BodyChannelKind) -> ErrorCode {
  match err.code() {
    Some(HttpErrorCode::Timeout) => kind.timeout_err(),
    Some(HttpErrorCode::RedirectError) => ErrorCode::LoopDetected,
    Some(HttpErrorCode::DecodeError) => ErrorCode::HttpProtocolError,
    Some(HttpErrorCode::Aborted) => kind.aborted_err(),
    Some(HttpErrorCode::NetworkError) => match map_http_error(err) {
      ErrorCode::InternalError(None) => kind.aborted_err(),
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
    self.cancel_and_release()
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
impl StreamingWasiInputStream {
  fn fail(&mut self, code: ErrorCode) {
    self.error = Some(code);
    self.inner.cancel_and_release();
  }
}
impl_pollable!(StreamingWasiInputStream => |self| Box::pin(async move {
  if !self.pending.is_empty() || self.eof || self.error.is_some() { return; }
  let (mut deadline, mut empty_chunks) = (None, 0usize);
  loop {
    let next_item = if let Some(ready) = self.inner.stream.next().now_or_never() {
      Ok(ready)
    } else {
      let dl = *deadline.get_or_insert_with(|| tokio::time::Instant::now() + self.inner.between_bytes_timeout);
      tokio::time::timeout_at(dl, self.inner.stream.next()).await
    };
    match next_item {
      Ok(Some(Ok(chunk))) if chunk.is_empty() => {
        empty_chunks = empty_chunks.saturating_add(1);
        if empty_chunks >= MAX_CONSECUTIVE_EMPTY_CHUNKS { return self.fail(ErrorCode::HttpProtocolError); }
      }
      Ok(Some(Ok(chunk))) => {
        let Some(next) = self.bytes_read.checked_add(chunk.len()).filter(|&n| n <= self.inner.max_bytes) else {
          if let Some(flag) = &self.inner.overflowed { flag.store(true, Ordering::Release); }
          return self.fail(body_size_error(self.inner.kind, Some(self.inner.max_bytes)));
        };
        self.bytes_read = next;
        self.pending = chunk;
        return;
      }
      Ok(None) => {
        self.eof = true;
        return self.inner.release_permit();
      }
      Ok(Some(Err(err))) => return self.fail(map_stream_http_error(&err, self.inner.kind)),
      Err(_) => return self.fail(self.inner.kind.timeout_err()),
    }
  }
}));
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
struct BoundedWasiOutputStream {
  channel: Arc<Mutex<BodyChannel>>,
  _token: Arc<()>,
}
impl BoundedWasiOutputStream {
  fn check_open(&self) -> StreamResult<()> {
    let g = lock(&self.channel);
    check_body_sink_open(g.finished, g.aborted, g.overflowed, g.kind, g.max_bytes)
  }
}
impl_pollable!(BoundedWasiOutputStream => |self| {
  let channel = Arc::clone(&self.channel);
  Box::pin(std::future::poll_fn(move |cx| {
    let mut g = lock(&channel);
    if g.finished || g.aborted || g.overflowed { return Poll::Ready(()); }
    match &mut g.transport {
      BodyChannelTransport::Buffered(_) => Poll::Ready(()),
      BodyChannelTransport::Streaming { queue, capacity, receiver_dropped, writer_waker, .. } => {
        if *receiver_dropped || queue.len() < *capacity {
          Poll::Ready(())
        } else {
          *writer_waker = Some(cx.waker().clone());
          Poll::Pending
        }
      }
    }
  }))
});
impl OutputStream for BoundedWasiOutputStream {
  fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
    if bytes.len() > WASI_HTTP_WRITE_CHUNK_LIMIT {
      return Err(StreamError::Trap(wasmtime::Error::msg(format!("write chunk ({} bytes) exceeds per-chunk limit ({WASI_HTTP_WRITE_CHUNK_LIMIT} bytes)", bytes.len()))));
    }
    let mut g = lock(&self.channel);
    let (kind, max_bytes) = (g.kind, g.max_bytes);
    check_body_sink_open(g.finished, g.aborted, g.overflowed, kind, max_bytes)?;
    let next = if let Some(max) = max_bytes {
      let cur = g.bytes_written;
      match check_body_sink_advance(cur, bytes.len(), max, &mut g.overflowed, kind) {
        Ok(next) => next,
        Err(err) => {
          g.close_transport(Some(HttpError::config_error(body_size_err_msg(kind.label(), Some(max)))));
          return Err(err);
        }
      }
    } else {
      g.bytes_written.saturating_add(bytes.len())
    };
    let mut wake_reader = None;
    let abort_budget = |g: &mut BodyChannel| {
      g.aborted = true;
      g.close_transport(Some(HttpError::config_error(HOST_HEAP_BUDGET_ERR)));
      StreamError::Trap(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))
    };
    if !bytes.is_empty() {
      match &mut g.transport {
        BodyChannelTransport::Buffered(_) => {
          if !g.reservation.try_grow(bytes.len()) {
            return Err(abort_budget(&mut g));
          }
          if let BodyChannelTransport::Buffered(buf) = &mut g.transport {
            buf.extend_from_slice(&bytes);
          }
        }
        BodyChannelTransport::Streaming { .. } => {
          let Some(chunk_reservation) = g.reservation.budget().try_reserve(bytes.len()) else { return Err(abort_budget(&mut g)) };
          let chunk = BudgetedChunk { bytes, _reservation: chunk_reservation };
          if let BodyChannelTransport::Streaming { queue, capacity, receiver_dropped, reader_waker, .. } = &mut g.transport {
            if *receiver_dropped {
              return Err(StreamError::Closed);
            }
            if queue.len() >= *capacity {
              return Err(StreamError::Trap(wasmtime::Error::msg("write exceeds check-write budget")));
            }
            queue.push_back(Ok(chunk));
            wake_reader = reader_waker.take();
          }
        }
      }
    }
    g.bytes_written = next;
    drop(g);
    if let Some(w) = wake_reader {
      w.wake();
    }
    Ok(())
  }
  fn flush(&mut self) -> StreamResult<()> {
    self.check_open()
  }
  fn check_write(&mut self) -> StreamResult<usize> {
    let g = lock(&self.channel);
    check_body_sink_open(g.finished, g.aborted, g.overflowed, g.kind, g.max_bytes)?;
    match &g.transport {
      BodyChannelTransport::Buffered(_) => Ok(WASI_HTTP_WRITE_CHUNK_LIMIT),
      BodyChannelTransport::Streaming { receiver_dropped: true, .. } => Err(StreamError::Closed),
      BodyChannelTransport::Streaming { queue, capacity, .. } => Ok(if queue.len() < *capacity { WASI_HTTP_WRITE_CHUNK_LIMIT } else { 0 }),
    }
  }
}
enum IncomingBodySource {
  Buffered(Bytes),
  Streaming(StreamingBodyInner),
}
enum ResponseOutparamTarget {
  Buffered,
  Streaming(StreamingOutparamSlot),
}
enum OneShotFuture<T> {
  Pending(oneshot::Receiver<T>),
  Ready(T),
  Taken,
}
impl<T> OneShotFuture<T> {
  async fn poll_ready(&mut self, on_closed: impl FnOnce() -> T) {
    // Cancel-safe: borrow `rx` in place so dropping during `wasi:io/poll` never loses the result.
    if let Self::Pending(rx) = self {
      *self = Self::Ready(rx.await.unwrap_or_else(|_| on_closed()));
    }
  }
  fn try_take(&mut self, on_closed: impl FnOnce() -> T) -> Option<Result<T, ()>> {
    match self {
      Self::Taken => Some(Err(())),
      Self::Pending(rx) => match rx.try_recv() {
        Ok(res) => {
          *self = Self::Taken;
          Some(Ok(res))
        }
        Err(oneshot::error::TryRecvError::Empty) => None,
        Err(oneshot::error::TryRecvError::Closed) => {
          *self = Self::Taken;
          Some(Ok(on_closed()))
        }
      },
      Self::Ready(_) => {
        if let Self::Ready(res) = std::mem::replace(self, Self::Taken) {
          Some(Ok(res))
        } else {
          Some(Err(()))
        }
      }
    }
  }
}
type TrailersOutcome = Result<Option<Vec<(String, Vec<u8>)>>, ErrorCode>;
pub struct WasiHttpIncomingBody {
  source: Option<IncomingBodySource>,
  trailers: Option<WasiHttpTrailersReceiver>,
}
pub struct WasiHttpFutureTrailers {
  state: OneShotFuture<TrailersOutcome>,
  budget: HostHeapBudget,
}
pub struct WasiHttpOutgoingBody {
  channel: Arc<Mutex<BodyChannel>>,
  stream_taken: bool,
  finished: bool,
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
  string_reservation: HostHeapReservation,
  headers: WasiHttpFields,
  body_channel: Option<Arc<Mutex<BodyChannel>>>,
  body_taken: bool,
}
#[derive(Default)]
pub struct WasiHttpRequestOptions {
  connect_timeout: Option<u64>,
  first_byte_timeout: Option<u64>,
  between_bytes_timeout: Option<u64>,
}
pub(super) struct CapturedOutgoingResponse {
  status: u16,
  headers: Vec<(String, Vec<u8>)>,
  _headers_reservation: HostHeapReservation,
  channel: Arc<Mutex<BodyChannel>>,
  body_taken: bool,
  streaming: bool,
}
pub(super) struct CapturedResponseError {
  message: String,
  is_incomplete: bool,
  _reservation: HostHeapReservation,
}
pub(super) struct StreamingOutparamSlot {
  slot: Arc<Mutex<Option<Result<CapturedOutgoingResponse, CapturedResponseError>>>>,
}
pub struct WasiHttpOutgoingResponse {
  status_code: u16,
  headers: WasiHttpFields,
  channel: Arc<Mutex<BodyChannel>>,
  body_taken: bool,
}
pub struct WasiHttpResponseOutparam {
  target: Option<ResponseOutparamTarget>,
}
struct IncomingResponseData {
  status: u16,
  headers: Vec<(String, Vec<u8>)>,
  headers_reservation: HostHeapReservation,
  body: StreamingBodyInner,
  trailers: Option<WasiHttpTrailersReceiver>,
}
pub struct WasiHttpIncomingResponse {
  status: u16,
  headers: WasiHttpFields,
  body: Option<WasiHttpIncomingBody>,
}
pub struct WasiHttpFutureIncomingResponse {
  state: OneShotFuture<Result<IncomingResponseData, ErrorCode>>,
  abort_handle: Option<tokio::task::AbortHandle>,
  permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
}
impl_pollable!(BoundedWasiInputStream => |self| Box::pin(async {}));
impl_pollable!(WasiHttpFutureTrailers => |self| Box::pin(self.state.poll_ready(|| Ok(None))));
impl Drop for WasiHttpOutgoingBody {
  fn drop(&mut self) {
    if self.finished {
      return;
    }
    let mut g = lock(&self.channel);
    if !g.finished {
      let (kind, err_code) = (g.kind.label(), g.kind.aborted_err());
      g.fail_and_close(true, err_code, format!("outgoing {kind} body dropped before finish"));
    }
  }
}
fn method_other_len(m: &Method) -> usize {
  match m {
    Method::Other(s) => s.len(),
    _ => 0,
  }
}
fn scheme_other_len(s: &Option<Scheme>) -> usize {
  match s {
    Some(Scheme::Other(s)) => s.len(),
    _ => 0,
  }
}
impl WasiHttpOutgoingRequest {
  fn update_field<T>(&mut self, old_len: usize, new_len: usize, assign: impl FnOnce(&mut Self, T), owned: T) -> wasmtime::Result<()> {
    let tracked = method_other_len(&self.method) + self.path_with_query.as_ref().map_or(0, String::len) + scheme_other_len(&self.scheme) + self.authority.as_ref().map_or(0, String::len);
    if !self.string_reservation.try_resize(tracked.saturating_sub(old_len).saturating_add(new_len)) {
      return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
    }
    assign(self, owned);
    Ok(())
  }
  fn apply_method(&mut self, owned: Method) -> wasmtime::Result<()> {
    self.update_field(method_other_len(&self.method), method_other_len(&owned), |s, v| s.method = v, owned)
  }
  fn apply_path_with_query(&mut self, owned: Option<String>) -> wasmtime::Result<()> {
    self.update_field(self.path_with_query.as_ref().map_or(0, String::len), owned.as_ref().map_or(0, String::len), |s, v| s.path_with_query = v, owned)
  }
  fn apply_scheme(&mut self, owned: Option<Scheme>) -> wasmtime::Result<()> {
    self.update_field(scheme_other_len(&self.scheme), scheme_other_len(&owned), |s, v| s.scheme = v, owned)
  }
  fn apply_authority(&mut self, owned: Option<String>) -> wasmtime::Result<()> {
    self.update_field(self.authority.as_ref().map_or(0, String::len), owned.as_ref().map_or(0, String::len), |s, v| s.authority = v, owned)
  }
}
impl CapturedResponseError {
  #[inline]
  pub(super) fn is_incomplete(&self) -> bool {
    self.is_incomplete
  }
  #[inline]
  pub(super) fn into_message(self) -> String {
    self.message
  }
}
impl StreamingOutparamSlot {
  fn new() -> Self {
    Self { slot: Arc::new(Mutex::new(None)) }
  }
  fn clone_handle(&self) -> Self {
    Self { slot: Arc::clone(&self.slot) }
  }
  fn set(&self, val: Result<CapturedOutgoingResponse, CapturedResponseError>) {
    *lock(&self.slot) = Some(val)
  }
  pub(super) fn take(&self) -> Option<Result<CapturedOutgoingResponse, CapturedResponseError>> {
    lock(&self.slot).take()
  }
}
impl Drop for WasiHttpFutureIncomingResponse {
  fn drop(&mut self) {
    if !matches!(self.state, OneShotFuture::Taken) {
      if let Some(handle) = self.abort_handle.take() {
        handle.abort();
      }
      let _ = lock(&self.permit).take();
    }
  }
}
impl_pollable!(WasiHttpFutureIncomingResponse => |self| Box::pin(async move {
  let permit = &self.permit;
  self.state.poll_ready(|| {
    let _ = lock(permit).take();
    Err(ErrorCode::HttpResponseIncomplete)
  }).await;
  if matches!(self.state, OneShotFuture::Ready(_)) { self.abort_handle = None; }
}));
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
fn map_policy_error(err: UrlPolicyError) -> ErrorCode {
  match err {
    UrlPolicyError::InvalidScheme { .. } | UrlPolicyError::UserinfoNotAllowed { .. } | UrlPolicyError::MissingHost { .. } => ErrorCode::HttpRequestUriInvalid,
    UrlPolicyError::HostDenied(_) | UrlPolicyError::BlockedAddress { .. } => ErrorCode::HttpRequestDenied,
  }
}
fn map_http_error(err: &HttpError) -> ErrorCode {
  let l = err.to_string().to_ascii_lowercase();
  let any = |xs: &[&str]| xs.iter().any(|k| l.contains(k));
  if any(&["loopback", "private", "blocked", "denied", "not allowed"]) {
    ErrorCode::HttpRequestDenied
  } else if any(&["timed out", "timeout"]) {
    ErrorCode::ConnectionTimeout
  } else if any(&["dns", "failed to lookup", "resolve"]) {
    ErrorCode::DnsError(wasi::http::types::DnsErrorPayload { rcode: None, info_code: None })
  } else if l.contains("connection refused") {
    ErrorCode::ConnectionRefused
  } else if l.contains("certificate") {
    ErrorCode::TlsCertificateError
  } else if l.contains("tls") {
    ErrorCode::TlsProtocolError
  } else if l.contains("redirect") {
    ErrorCode::LoopDetected
  } else if l.contains("request body") && l.contains("exceed") {
    ErrorCode::HttpRequestBodySize(None)
  } else if l.contains("max_body_bytes") || (l.contains("body") && l.contains("exceed")) {
    ErrorCode::HttpResponseBodySize(None)
  } else if any(&["header", "head"]) && any(&["too large", "exceed", "limit", "max"]) {
    ErrorCode::HttpResponseHeaderSectionSize(None)
  } else if l.contains("dropped before finish") {
    ErrorCode::HttpProtocolError
  } else {
    ErrorCode::InternalError(None)
  }
}
pub(super) type BufferedIncomingRequestHandles = (Resource<WasiHttpIncomingRequest>, Resource<WasiHttpResponseOutparam>);
pub(super) type IncomingRequestHandles = (Resource<WasiHttpIncomingRequest>, Resource<WasiHttpResponseOutparam>, StreamingOutparamSlot);
type IncomingRequestMeta<'a> = (&'a str, Option<String>, Option<&'a str>, Option<String>, Vec<(String, Vec<u8>)>);
fn push_incoming_common(
  state: &mut WasmStoreState, streaming: bool, meta: IncomingRequestMeta<'_>, body: WasiHttpIncomingBody, target: ResponseOutparamTarget,
) -> Result<BufferedIncomingRequestHandles, wasmtime::Error> {
  let (method, path_with_query, scheme, authority, headers) = meta;
  (state.wasi_http_tasks.streaming_response, state.wasi_http_tasks.buffered_response, state.wasi_http_tasks.chain_depth) = (streaming, None, current_http_chain_depth());
  let budget = state.wasi_http_tasks.budget().clone();
  let incoming = WasiHttpIncomingRequest {
    method: method_from_str(method),
    path_with_query,
    scheme: scheme.map(scheme_from_str),
    authority,
    headers: WasiHttpFields::from_immutable_entries(headers, &budget),
    body: Some(body),
  };
  Ok((state.push_http(incoming)?, state.push_http(WasiHttpResponseOutparam { target: Some(target) })?))
}
pub(super) fn push_incoming_request_and_outparam(state: &mut WasmStoreState, req: WasiHttpIncomingRequestData) -> Result<BufferedIncomingRequestHandles, wasmtime::Error> {
  push_incoming_common(
    state,
    false,
    (&req.method, req.path_with_query, req.scheme.as_deref(), req.authority, req.headers),
    WasiHttpIncomingBody { source: Some(IncomingBodySource::Buffered(Bytes::from(req.body))), trailers: None },
    ResponseOutparamTarget::Buffered,
  )
}
pub(super) fn push_streaming_incoming_request_and_outparam(
  state: &mut WasmStoreState, req: WasiHttpStreamingIncomingRequest, max_bytes: usize, overflowed: Arc<AtomicBool>,
) -> Result<IncomingRequestHandles, wasmtime::Error> {
  let body = WasiHttpIncomingBody {
    source: Some(IncomingBodySource::Streaming(StreamingBodyInner {
      kind: BodyChannelKind::Request,
      stream: req.body,
      cancel_body: None,
      max_bytes,
      between_bytes_timeout: req.between_bytes_timeout.unwrap_or(DEFAULT_WASI_HTTP_INBOUND_BETWEEN_BYTES_TIMEOUT),
      overflowed: Some(overflowed),
      _permit: None,
    })),
    trailers: req.trailers,
  };
  let slot = StreamingOutparamSlot::new();
  let (inc, out) =
    push_incoming_common(state, true, (&req.method, req.path_with_query, req.scheme.as_deref(), req.authority, req.headers), body, ResponseOutparamTarget::Streaming(slot.clone_handle()))?;
  Ok((inc, out, slot))
}
impl WasmStoreState {
  fn push_http<T: Send + 'static>(&mut self, val: T) -> wasmtime::Result<Resource<T>> {
    Ok(self.wasi_http_tasks.push_resource(&mut self.wasi_table, val)?)
  }
  fn delete_http<T: Send + 'static>(&mut self, rep: Resource<T>) -> wasmtime::Result<T> {
    self.wasi_http_tasks.untrack_resource(rep.rep());
    Ok(self.wasi_table.delete(rep)?)
  }
  fn subscribe_http<T: Pollable + Send + 'static>(&mut self, self_: Resource<T>) -> wasmtime::Result<Resource<DynPollable>> {
    let parent_rep = self_.rep();
    let pollable = subscribe(&mut self.wasi_table, self_)?;
    self.wasi_http_tasks.track_child_pollable::<T>(pollable.rep(), parent_rep);
    Ok(pollable)
  }
  fn mutate_fields(&mut self, self_: &Resource<WasiHttpFields>, op: impl FnOnce(&mut FieldsInner) -> wasmtime::Result<Result<(), HeaderError>>) -> wasmtime::Result<Result<(), HeaderError>> {
    let f = self.wasi_table.get_mut(self_)?;
    match (&mut f.storage, f.mutable) {
      (FieldsStorage::Owned(inner), true) => op(inner),
      _ => Ok(Err(HeaderError::Immutable)),
    }
  }
  fn share_headers_of<T: Send + 'static>(&mut self, self_: Resource<T>, fields: fn(&mut T) -> &mut WasiHttpFields) -> wasmtime::Result<Resource<WasiHttpFields>> {
    let budget = self.wasi_http_tasks.budget().clone();
    let h = fields(self.wasi_table.get_mut(&self_)?).share_immutable(&budget);
    self.push_http(h)
  }
  fn consume_body_of<T: Send + 'static>(&mut self, self_: Resource<T>, body: fn(&mut T) -> &mut Option<WasiHttpIncomingBody>) -> wasmtime::Result<Result<Resource<WasiHttpIncomingBody>, ()>> {
    let Some(b) = body(self.wasi_table.get_mut(&self_)?).take() else {
      return Ok(Err(()));
    };
    Ok(Ok(self.push_http(b)?))
  }
}
pub(super) fn finalize_captured_response(captured: CapturedOutgoingResponse) -> Result<WasiHttpOutgoingResponseData, String> {
  let CapturedOutgoingResponse { status, headers, _headers_reservation, channel, body_taken, streaming } = captured;
  if streaming {
    return Err("internal error: expected buffered wasi:http response".to_owned());
  }
  let mut g = lock(&channel);
  if g.overflowed {
    return Err(format!("wasi:http response body exceeded maximum allowed ({} bytes)", g.max_bytes.unwrap_or(0)));
  }
  if g.aborted || (body_taken && !g.finished) {
    return Err("wasi:http response body dropped before finish (http-response-incomplete)".to_owned());
  }
  let (trailers, (body, _body_reservation)) = (g.trailers.take().map(|(t, _)| t), g.take_buffered_bytes());
  Ok(WasiHttpOutgoingResponseData { status, headers, body, trailers })
}
pub(super) struct ClientCancelGuard(Option<oneshot::Sender<()>>);
impl ClientCancelGuard {
  pub(super) fn new(tx: oneshot::Sender<()>) -> Self {
    Self(Some(tx))
  }
  pub(super) fn disarm(&mut self) {
    self.0 = None
  }
}
impl Drop for ClientCancelGuard {
  fn drop(&mut self) {
    if let Some(tx) = self.0.take() {
      let _ = tx.send(());
    }
  }
}
struct BodyChannelStream {
  prefix: Option<BudgetedChunk>,
  channel: Arc<Mutex<BodyChannel>>,
  kind: &'static str,
  cancel_guard: Option<ClientCancelGuard>,
  done: bool,
}
impl futures_util::Stream for BodyChannelStream {
  type Item = Result<Bytes, HttpError>;
  fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
    if self.done {
      return Poll::Ready(None);
    }
    if let Some(chunk) = self.prefix.take() {
      return Poll::Ready(Some(Ok(chunk.bytes)));
    }
    let mut g = lock(&self.channel);
    if let BodyChannelTransport::Streaming { queue, writer_waker, .. } = &mut g.transport
      && let Some(item) = queue.pop_front()
    {
      let wake_writer = writer_waker.take();
      drop(g);
      if let Some(w) = wake_writer {
        w.wake();
      }
      let is_err = item.is_err();
      if is_err {
        self.done = true;
        if let Some(guard) = self.cancel_guard.as_mut() {
          guard.disarm();
        }
      }
      return Poll::Ready(Some(item.map(|c| c.bytes)));
    }
    let (overflowed, aborted, finished, max) = (g.overflowed, g.aborted, g.finished, g.max_bytes);
    if overflowed || aborted || finished {
      drop(g);
      self.done = true;
      if let Some(guard) = self.cancel_guard.as_mut() {
        guard.disarm();
      }
      return if overflowed {
        Poll::Ready(Some(Err(HttpError::config_error(body_size_err_msg(self.kind, max)))))
      } else if aborted || !finished {
        Poll::Ready(Some(Err(HttpError::config_error(format!("outgoing {} body dropped before finish", self.kind)))))
      } else {
        Poll::Ready(None)
      };
    }
    if let BodyChannelTransport::Streaming { reader_waker, .. } = &mut g.transport {
      *reader_waker = Some(cx.waker().clone());
    }
    Poll::Pending
  }
}
impl Drop for BodyChannelStream {
  fn drop(&mut self) {
    let wake_writer = if let BodyChannelTransport::Streaming { receiver_dropped, writer_waker, reader_waker, .. } = &mut lock(&self.channel).transport {
      *receiver_dropped = true;
      *reader_waker = None;
      writer_waker.take()
    } else {
      None
    };
    if let Some(w) = wake_writer {
      w.wake();
    }
  }
}
fn body_channel_stream(prefix: Option<BudgetedChunk>, channel: Arc<Mutex<BodyChannel>>, kind: &'static str, cancel_guard: Option<ClientCancelGuard>) -> BodyChannelStream {
  BodyChannelStream { prefix, channel, kind, cancel_guard, done: false }
}
pub(super) fn into_streaming_response(captured: CapturedOutgoingResponse, cancel_guard: Option<ClientCancelGuard>) -> Result<WasiHttpStreamingOutgoingResponse, String> {
  let CapturedOutgoingResponse { status, headers, _headers_reservation, channel, streaming, .. } = captured;
  if !streaming {
    return Err("internal error: expected streaming wasi:http response".to_owned());
  }
  Ok(WasiHttpStreamingOutgoingResponse { status, headers, body: Box::pin(body_channel_stream(None, Arc::clone(&channel), "response", cancel_guard)), channel })
}
macro_rules! wasi_http_resources {
  ($inst:expr; $($name:literal => $ty:ty),+ $(,)?) => {
    $($inst.resource($name, ResourceType::host::<$ty>(), |mut store, rep| {
      let _ = store.data_mut().delete_http::<$ty>(Resource::new_own(rep))?;
      Ok(())
    })?;)+
  };
}
#[inline]
fn charge_http(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, name: &str) -> wasmtime::Result<()> {
  if let Err(e) = charge_host_call(store, name)? {
    return Err(wasmtime::Error::msg(e));
  }
  Ok(())
}
macro_rules! wasi_http_fn {
  ($inst:expr, $iface:literal; $(
    trap $wit:literal => |$s:ident $(, $a:ident : $t:ty)*| $body:expr;
  )+) => {
    $($inst.func_wrap($wit, |mut store, ($($a,)*): ($($t,)*)| {
      charge_http(&mut store, concat!($iface, ".", $wit))?;
      let $s = store.data_mut();
      Ok(($body?,))
    })?;)+
  };
  (method $inst:expr, $res:literal, $wit:literal => |$s:ident $(, $a:ident : $t:ty)*| $body:expr) => {
    $inst.func_wrap(concat!("[method]", $res, ".", $wit), |mut store, ($($a,)*): ($($t,)*)| {
      charge_http(&mut store, concat!("wasi:http/types.[method]", $res, ".", $wit))?;
      let $s = store.data_mut();
      Ok(($body?,))
    })?;
  };
  (err_code_pair $inst:expr, $iface:literal, $wit:literal => |$s:ident, $a:ident : $ta:ty, $b:ident : $tb:ty| $body:expr) => {
    $inst.func_wrap($wit, |mut store, ($a, $b): ($ta, $tb)| {
      if charge_host_call(&mut store, concat!($iface, ".", $wit))?.is_err() {
        let _ = store.data_mut().delete_http($a);
        if let Some(opt) = $b { let _ = store.data_mut().delete_http(opt); }
        return Ok((Err(ErrorCode::HttpRequestDenied),));
      }
      let $s = store.data_mut();
      Ok(($body?,))
    })?;
  };
}
macro_rules! wasi_http_field_ops {
  ($inst:expr, $res:literal, $rty:ty; $($op:tt)+) => {
    wasi_http_field_ops!(@items $inst, $res, $rty; $($op)+);
  };
  (@items $inst:expr, $res:literal, $rty:ty;) => {};
  (@items $inst:expr, $res:literal, $rty:ty; clone $wit:literal => $field:ident; $($rest:tt)*) => {
    wasi_http_fn!(method $inst, $res, $wit => |s, this: Resource<$rty>| Ok::<_, wasmtime::Error>(s.wasi_table.get(&this)?.$field.clone()));
    wasi_http_field_ops!(@items $inst, $res, $rty; $($rest)*);
  };
  (@items $inst:expr, $res:literal, $rty:ty; copy $wit:literal => $field:ident; $($rest:tt)*) => {
    wasi_http_fn!(method $inst, $res, $wit => |s, this: Resource<$rty>| Ok::<_, wasmtime::Error>(s.wasi_table.get(&this)?.$field));
    wasi_http_field_ops!(@items $inst, $res, $rty; $($rest)*);
  };
  (@items $inst:expr, $res:literal, $rty:ty; set $wit:literal => $field:ident : $vty:ty; $($rest:tt)*) => {
    wasi_http_fn!(method $inst, $res, $wit => |s, this: Resource<$rty>, v: $vty| { s.wasi_table.get_mut(&this)?.$field = v; Ok::<_, wasmtime::Error>(Ok::<(), ()>(())) });
    wasi_http_field_ops!(@items $inst, $res, $rty; $($rest)*);
  };
  (@items $inst:expr, $res:literal, $rty:ty; headers; $($rest:tt)*) => {
    wasi_http_fn!(method $inst, $res, "headers" => |s, this: Resource<$rty>| s.share_headers_of(this, |r| &mut r.headers));
    wasi_http_field_ops!(@items $inst, $res, $rty; $($rest)*);
  };
  (@items $inst:expr, $res:literal, $rty:ty; consume; $($rest:tt)*) => {
    wasi_http_fn!(method $inst, $res, "consume" => |s, this: Resource<$rty>| s.consume_body_of(this, |r| &mut r.body));
    wasi_http_field_ops!(@items $inst, $res, $rty; $($rest)*);
  };
  (@items $inst:expr, $res:literal, $rty:ty; call $wit:literal => $meth:ident ($($a:ident : $t:ty),*); $($rest:tt)*) => {
    wasi_http_fn!(method $inst, $res, $wit => |s, this: Resource<$rty> $(, $a : $t)*| s.$meth(this $(, $a)*));
    wasi_http_field_ops!(@items $inst, $res, $rty; $($rest)*);
  };
}
const WASI_HTTP_IFACE_VERSIONS: [(&str, &str, &str); 7] = [
  ("wasi:http/types@0.2.0", "wasi:http/outgoing-handler@0.2.0", "wasi:http/incoming-handler@0.2.0"),
  ("wasi:http/types@0.2.1", "wasi:http/outgoing-handler@0.2.1", "wasi:http/incoming-handler@0.2.1"),
  ("wasi:http/types@0.2.2", "wasi:http/outgoing-handler@0.2.2", "wasi:http/incoming-handler@0.2.2"),
  ("wasi:http/types@0.2.3", "wasi:http/outgoing-handler@0.2.3", "wasi:http/incoming-handler@0.2.3"),
  ("wasi:http/types@0.2.4", "wasi:http/outgoing-handler@0.2.4", "wasi:http/incoming-handler@0.2.4"),
  ("wasi:http/types@0.2.5", "wasi:http/outgoing-handler@0.2.5", "wasi:http/incoming-handler@0.2.5"),
  ("wasi:http/types@0.2.6", "wasi:http/outgoing-handler@0.2.6", "wasi:http/incoming-handler@0.2.6"),
];
pub(super) fn find_incoming_handler_export(component: &wasmtime::component::Component) -> Option<(&'static str, wasmtime::component::ComponentExportIndex)> {
  WASI_HTTP_IFACE_VERSIONS.iter().find_map(|&(_, _, iface)| {
    let iface_idx = component.get_export_index(None, iface)?;
    let handle_idx = component.get_export_index(Some(&iface_idx), "handle")?;
    Some((iface, handle_idx))
  })
}
pub(super) struct WasiHttpProxyPre {
  instance_pre: wasmtime::component::InstancePre<WasmStoreState>,
  handle_index: wasmtime::component::ComponentExportIndex,
}
impl WasiHttpProxyPre {
  pub(super) fn new(instance_pre: wasmtime::component::InstancePre<WasmStoreState>, handle_index: wasmtime::component::ComponentExportIndex) -> Self {
    Self { instance_pre, handle_index }
  }
  pub(super) async fn instantiate_async(&self, store: &mut wasmtime::Store<WasmStoreState>) -> wasmtime::Result<WasiHttpProxy> {
    let instance = self.instance_pre.instantiate_async(&mut *store).await?;
    Ok(WasiHttpProxy { handle: instance.get_typed_func::<(Resource<WasiHttpIncomingRequest>, Resource<WasiHttpResponseOutparam>), ()>(&mut *store, &self.handle_index)? })
  }
}
pub(super) struct WasiHttpProxy {
  handle: wasmtime::component::TypedFunc<(Resource<WasiHttpIncomingRequest>, Resource<WasiHttpResponseOutparam>), ()>,
}
impl WasiHttpProxy {
  pub(super) async fn call_handle(&self, store: &mut wasmtime::Store<WasmStoreState>, req: Resource<WasiHttpIncomingRequest>, out: Resource<WasiHttpResponseOutparam>) -> wasmtime::Result<()> {
    self.handle.call_async(store, (req, out)).await
  }
}
#[derive(wasmtime::component::ComponentType, wasmtime::component::Lift)]
#[component(variant)]
enum BorrowedMethod {
  #[component(name = "get")]
  Get,
  #[component(name = "head")]
  Head,
  #[component(name = "post")]
  Post,
  #[component(name = "put")]
  Put,
  #[component(name = "delete")]
  Delete,
  #[component(name = "connect")]
  Connect,
  #[component(name = "options")]
  Options,
  #[component(name = "trace")]
  Trace,
  #[component(name = "patch")]
  Patch,
  #[component(name = "other")]
  Other(WasmStr),
}
#[derive(wasmtime::component::ComponentType, wasmtime::component::Lift)]
#[component(variant)]
enum BorrowedScheme {
  #[component(name = "HTTP")]
  Http,
  #[component(name = "HTTPS")]
  Https,
  #[component(name = "other")]
  Other(WasmStr),
}
#[derive(wasmtime::component::ComponentType, wasmtime::component::Lift)]
#[component(variant)]
enum BorrowedErrorCode {
  #[component(name = "DNS-timeout")]
  DnsTimeout,
  #[component(name = "DNS-error")]
  DnsError(BorrowedDnsErrorPayload),
  #[component(name = "destination-not-found")]
  DestinationNotFound,
  #[component(name = "destination-unavailable")]
  DestinationUnavailable,
  #[component(name = "destination-IP-prohibited")]
  DestinationIpProhibited,
  #[component(name = "destination-IP-unroutable")]
  DestinationIpUnroutable,
  #[component(name = "connection-refused")]
  ConnectionRefused,
  #[component(name = "connection-terminated")]
  ConnectionTerminated,
  #[component(name = "connection-timeout")]
  ConnectionTimeout,
  #[component(name = "connection-read-timeout")]
  ConnectionReadTimeout,
  #[component(name = "connection-write-timeout")]
  ConnectionWriteTimeout,
  #[component(name = "connection-limit-reached")]
  ConnectionLimitReached,
  #[component(name = "TLS-protocol-error")]
  TlsProtocolError,
  #[component(name = "TLS-certificate-error")]
  TlsCertificateError,
  #[component(name = "TLS-alert-received")]
  TlsAlertReceived(BorrowedTlsAlertReceivedPayload),
  #[component(name = "HTTP-request-denied")]
  HttpRequestDenied,
  #[component(name = "HTTP-request-length-required")]
  HttpRequestLengthRequired,
  #[component(name = "HTTP-request-body-size")]
  HttpRequestBodySize(Option<u64>),
  #[component(name = "HTTP-request-method-invalid")]
  HttpRequestMethodInvalid,
  #[component(name = "HTTP-request-URI-invalid")]
  HttpRequestUriInvalid,
  #[component(name = "HTTP-request-URI-too-long")]
  HttpRequestUriTooLong,
  #[component(name = "HTTP-request-header-section-size")]
  HttpRequestHeaderSectionSize(Option<u32>),
  #[component(name = "HTTP-request-header-size")]
  HttpRequestHeaderSize(Option<BorrowedFieldSizePayload>),
  #[component(name = "HTTP-request-trailer-section-size")]
  HttpRequestTrailerSectionSize(Option<u32>),
  #[component(name = "HTTP-request-trailer-size")]
  HttpRequestTrailerSize(BorrowedFieldSizePayload),
  #[component(name = "HTTP-response-incomplete")]
  HttpResponseIncomplete,
  #[component(name = "HTTP-response-header-section-size")]
  HttpResponseHeaderSectionSize(Option<u32>),
  #[component(name = "HTTP-response-header-size")]
  HttpResponseHeaderSize(BorrowedFieldSizePayload),
  #[component(name = "HTTP-response-body-size")]
  HttpResponseBodySize(Option<u64>),
  #[component(name = "HTTP-response-trailer-section-size")]
  HttpResponseTrailerSectionSize(Option<u32>),
  #[component(name = "HTTP-response-trailer-size")]
  HttpResponseTrailerSize(BorrowedFieldSizePayload),
  #[component(name = "HTTP-response-transfer-coding")]
  HttpResponseTransferCoding(Option<WasmStr>),
  #[component(name = "HTTP-response-content-coding")]
  HttpResponseContentCoding(Option<WasmStr>),
  #[component(name = "HTTP-response-timeout")]
  HttpResponseTimeout,
  #[component(name = "HTTP-upgrade-failed")]
  HttpUpgradeFailed,
  #[component(name = "HTTP-protocol-error")]
  HttpProtocolError,
  #[component(name = "loop-detected")]
  LoopDetected,
  #[component(name = "configuration-error")]
  ConfigurationError,
  #[component(name = "internal-error")]
  InternalError(Option<WasmStr>),
}
#[derive(wasmtime::component::ComponentType, wasmtime::component::Lift)]
#[component(record)]
struct BorrowedDnsErrorPayload {
  rcode: Option<WasmStr>,
  #[component(name = "info-code")]
  info_code: Option<u16>,
}
#[derive(wasmtime::component::ComponentType, wasmtime::component::Lift)]
#[component(record)]
struct BorrowedTlsAlertReceivedPayload {
  #[component(name = "alert-id")]
  alert_id: Option<u8>,
  #[component(name = "alert-message")]
  alert_message: Option<WasmStr>,
}
#[derive(wasmtime::component::ComponentType, wasmtime::component::Lift)]
#[component(record)]
struct BorrowedFieldSizePayload {
  #[component(name = "field-name")]
  field_name: Option<WasmStr>,
  #[component(name = "field-size")]
  field_size: Option<u32>,
}
struct BoundedErrorWriter {
  buf: String,
  limit: usize,
}
impl BorrowedMethod {
  fn into_method(self, store: &wasmtime::StoreContextMut<'_, WasmStoreState>) -> wasmtime::Result<Result<Method, ()>> {
    Ok(Ok(match self {
      Self::Get => Method::Get,
      Self::Head => Method::Head,
      Self::Post => Method::Post,
      Self::Put => Method::Put,
      Self::Delete => Method::Delete,
      Self::Connect => Method::Connect,
      Self::Options => Method::Options,
      Self::Trace => Method::Trace,
      Self::Patch => Method::Patch,
      Self::Other(s) => {
        let s_str = s.to_str(store)?;
        if !is_valid_method_other(&s_str) {
          return Ok(Err(()));
        }
        Method::Other(s_str.into_owned())
      }
    }))
  }
}
impl BorrowedScheme {
  fn into_scheme(self, store: &wasmtime::StoreContextMut<'_, WasmStoreState>) -> wasmtime::Result<Result<Scheme, ()>> {
    Ok(Ok(match self {
      Self::Http => Scheme::Http,
      Self::Https => Scheme::Https,
      Self::Other(s) => {
        let s_str = s.to_str(store)?;
        if !is_valid_scheme_str(&s_str) {
          return Ok(Err(()));
        }
        Scheme::Other(s_str.into_owned())
      }
    }))
  }
}
impl BoundedErrorWriter {
  fn new(limit: usize) -> Self {
    Self { buf: String::new(), limit }
  }
  #[inline]
  fn remaining(&self) -> usize {
    self.limit.saturating_sub(self.buf.len())
  }
  fn into_string(self) -> String {
    self.buf
  }
}
impl fmt::Write for BoundedErrorWriter {
  fn write_str(&mut self, s: &str) -> fmt::Result {
    let avail = self.remaining();
    if avail == 0 {
      return Ok(());
    }
    self.buf.push_str(if s.len() <= avail { s } else { &s[..s.floor_char_boundary(avail)] });
    Ok(())
  }
}
fn write_bounded_opt_wasm_str(w: &mut BoundedErrorWriter, store: &wasmtime::StoreContextMut<'_, WasmStoreState>, val: Option<WasmStr>) -> wasmtime::Result<()> {
  match val {
    None => {
      let _ = w.write_str("None");
    }
    Some(s) => {
      let b = s.to_str(store)?;
      let _ = write!(w, "Some({:?})", &b[..b.floor_char_boundary(w.remaining())]);
    }
  }
  Ok(())
}
fn write_bounded_field_size(w: &mut BoundedErrorWriter, store: &wasmtime::StoreContextMut<'_, WasmStoreState>, p: BorrowedFieldSizePayload) -> wasmtime::Result<()> {
  let _ = w.write_str("FieldSizePayload { field_name: ");
  write_bounded_opt_wasm_str(w, store, p.field_name)?;
  let _ = write!(w, ", field_size: {:?} }}", p.field_size);
  Ok(())
}
fn format_borrowed_error_code(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, code: BorrowedErrorCode) -> wasmtime::Result<String> {
  use BorrowedErrorCode as E;
  let mut w = BoundedErrorWriter::new(MAX_GUEST_ERROR_BYTES);
  let _ = w.write_str("wasi:http response error: ");
  let wf = |w: &mut BoundedErrorWriter, l: &str, p| -> wasmtime::Result<()> {
    let _ = write!(w, "{l}(");
    write_bounded_field_size(w, store, p)?;
    let _ = w.write_str(")");
    Ok(())
  };
  let wo = |w: &mut BoundedErrorWriter, l: &str, s| -> wasmtime::Result<()> {
    let _ = write!(w, "{l}(");
    write_bounded_opt_wasm_str(w, store, s)?;
    let _ = w.write_str(")");
    Ok(())
  };
  match code {
    E::DnsTimeout => _ = w.write_str("DnsTimeout"),
    E::DestinationNotFound => _ = w.write_str("DestinationNotFound"),
    E::DestinationUnavailable => _ = w.write_str("DestinationUnavailable"),
    E::DestinationIpProhibited => _ = w.write_str("DestinationIpProhibited"),
    E::DestinationIpUnroutable => _ = w.write_str("DestinationIpUnroutable"),
    E::ConnectionRefused => _ = w.write_str("ConnectionRefused"),
    E::ConnectionTerminated => _ = w.write_str("ConnectionTerminated"),
    E::ConnectionTimeout => _ = w.write_str("ConnectionTimeout"),
    E::ConnectionReadTimeout => _ = w.write_str("ConnectionReadTimeout"),
    E::ConnectionWriteTimeout => _ = w.write_str("ConnectionWriteTimeout"),
    E::ConnectionLimitReached => _ = w.write_str("ConnectionLimitReached"),
    E::TlsProtocolError => _ = w.write_str("TlsProtocolError"),
    E::TlsCertificateError => _ = w.write_str("TlsCertificateError"),
    E::HttpRequestDenied => _ = w.write_str("HttpRequestDenied"),
    E::HttpRequestLengthRequired => _ = w.write_str("HttpRequestLengthRequired"),
    E::HttpRequestMethodInvalid => _ = w.write_str("HttpRequestMethodInvalid"),
    E::HttpRequestUriInvalid => _ = w.write_str("HttpRequestUriInvalid"),
    E::HttpRequestUriTooLong => _ = w.write_str("HttpRequestUriTooLong"),
    E::HttpResponseIncomplete => _ = w.write_str("HttpResponseIncomplete"),
    E::HttpResponseTimeout => _ = w.write_str("HttpResponseTimeout"),
    E::HttpUpgradeFailed => _ = w.write_str("HttpUpgradeFailed"),
    E::HttpProtocolError => _ = w.write_str("HttpProtocolError"),
    E::LoopDetected => _ = w.write_str("LoopDetected"),
    E::ConfigurationError => _ = w.write_str("ConfigurationError"),
    E::HttpRequestHeaderSize(None) => _ = w.write_str("HttpRequestHeaderSize(None)"),
    E::HttpRequestHeaderSize(Some(p)) => {
      let _ = w.write_str("HttpRequestHeaderSize(Some(");
      write_bounded_field_size(&mut w, store, p)?;
      let _ = w.write_str("))");
    }
    E::DnsError(p) => {
      let _ = w.write_str("DnsError(DnsErrorPayload { rcode: ");
      write_bounded_opt_wasm_str(&mut w, store, p.rcode)?;
      let _ = write!(w, ", info_code: {:?} }})", p.info_code);
    }
    E::TlsAlertReceived(p) => {
      let _ = write!(w, "TlsAlertReceived(TlsAlertReceivedPayload {{ alert_id: {:?}, alert_message: ", p.alert_id);
      write_bounded_opt_wasm_str(&mut w, store, p.alert_message)?;
      let _ = w.write_str(" })");
    }
    E::HttpRequestBodySize(v) => _ = write!(w, "HttpRequestBodySize({v:?})"),
    E::HttpRequestHeaderSectionSize(v) => _ = write!(w, "HttpRequestHeaderSectionSize({v:?})"),
    E::HttpRequestTrailerSectionSize(v) => _ = write!(w, "HttpRequestTrailerSectionSize({v:?})"),
    E::HttpResponseHeaderSectionSize(v) => _ = write!(w, "HttpResponseHeaderSectionSize({v:?})"),
    E::HttpResponseBodySize(v) => _ = write!(w, "HttpResponseBodySize({v:?})"),
    E::HttpResponseTrailerSectionSize(v) => _ = write!(w, "HttpResponseTrailerSectionSize({v:?})"),
    E::HttpRequestTrailerSize(p) => wf(&mut w, "HttpRequestTrailerSize", p)?,
    E::HttpResponseHeaderSize(p) => wf(&mut w, "HttpResponseHeaderSize", p)?,
    E::HttpResponseTrailerSize(p) => wf(&mut w, "HttpResponseTrailerSize", p)?,
    E::HttpResponseTransferCoding(s) => wo(&mut w, "HttpResponseTransferCoding", s)?,
    E::HttpResponseContentCoding(s) => wo(&mut w, "HttpResponseContentCoding", s)?,
    E::InternalError(s) => wo(&mut w, "InternalError", s)?,
  }
  Ok(w.into_string())
}
type CollectedResponseHeaders = (Vec<(String, Vec<u8>)>, HostHeapReservation);
fn collect_response_headers<'a>(iter: impl IntoIterator<Item = (&'a str, &'a [u8])>, budget: &HostHeapBudget) -> Result<CollectedResponseHeaders, ErrorCode> {
  let mut headers_reservation = budget.empty_reservation();
  let mut headers = Vec::new();
  let mut total_header_bytes = 0usize;
  for (k, v) in iter {
    let add = k.len().saturating_add(v.len());
    if k.len() > MAX_WASI_HTTP_HEADER_NAME_BYTES || v.len() > MAX_WASI_HTTP_HEADER_VALUE_BYTES {
      let field_name = if k.len() <= MAX_WASI_HTTP_HEADER_NAME_BYTES { Some(k.to_owned()) } else { Some(k.chars().take(MAX_WASI_HTTP_HEADER_NAME_BYTES).collect()) };
      return Err(ErrorCode::HttpResponseHeaderSize(wasi::http::types::FieldSizePayload { field_name, field_size: Some(add.min(u32::MAX as usize) as u32) }));
    }
    let next_total = total_header_bytes.saturating_add(add);
    if headers.len() >= MAX_WASI_HTTP_HEADERS || next_total > MAX_WASI_HTTP_TOTAL_HEADER_BYTES {
      return Err(ErrorCode::HttpResponseHeaderSectionSize(Some(next_total.min(u32::MAX as usize) as u32)));
    }
    if !headers_reservation.try_grow(add) {
      return Err(ErrorCode::InternalError(Some(HOST_HEAP_BUDGET_ERR.to_owned())));
    }
    total_header_bytes = next_total;
    headers.push((k.to_owned(), v.to_vec()));
  }
  Ok((headers, headers_reservation))
}
pub(super) fn add_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  for &(types_iface, outgoing_iface, _) in &WASI_HTTP_IFACE_VERSIONS {
    {
      let mut inst = linker.instance(types_iface)?;
      wasi_http_resources!(inst;
        "fields" => WasiHttpFields, "incoming-request" => WasiHttpIncomingRequest, "outgoing-request" => WasiHttpOutgoingRequest, "request-options" => WasiHttpRequestOptions,
        "response-outparam" => WasiHttpResponseOutparam, "incoming-response" => WasiHttpIncomingResponse, "incoming-body" => WasiHttpIncomingBody, "future-trailers" => WasiHttpFutureTrailers,
        "outgoing-response" => WasiHttpOutgoingResponse, "outgoing-body" => WasiHttpOutgoingBody, "future-incoming-response" => WasiHttpFutureIncomingResponse,
      );
      wasi_http_fn!(inst, "wasi:http/types";
        trap "[constructor]outgoing-request" => |s, headers: Resource<WasiHttpFields>| s.http_outgoing_request_new(headers);
        trap "[constructor]request-options" => |s| s.push_http(WasiHttpRequestOptions::default());
        trap "[static]incoming-body.finish" => |s, this: Resource<WasiHttpIncomingBody>| s.http_incoming_body_finish(this);
        trap "[constructor]outgoing-response" => |s, headers: Resource<WasiHttpFields>| s.http_outgoing_response_new(headers);
        trap "http-error-code" => |s, err: Resource<wasmtime_wasi::p2::IoError>| Ok::<_, wasmtime::Error>(s.wasi_table.get(&err)?.downcast_ref::<WasiHttpStreamError>().map(|e| e.0.clone()));
        trap "[constructor]fields" => |s| { let f = WasiHttpFields::new_mutable(s.wasi_http_tasks.budget()); s.push_http(f) };
        trap "[method]fields.entries" => |s, self_: Resource<WasiHttpFields>| Ok::<_, wasmtime::Error>(s.wasi_table.get(&self_)?.snapshot());
        trap "[method]fields.clone" => |s, self_: Resource<WasiHttpFields>| { let c = s.wasi_table.get(&self_)?.clone_mutable(s.wasi_http_tasks.budget())?; s.push_http(c) };
      );
      wasi_http_fn!(err_code_pair inst, "wasi:http/types", "[static]outgoing-body.finish" => |s, this: Resource<WasiHttpOutgoingBody>, trailers: Option<Resource<WasiHttpFields>>| s.http_outgoing_body_finish(this, trailers));
      inst.func_wrap("[static]response-outparam.set", |mut store, (param, response): (Resource<WasiHttpResponseOutparam>, Result<Resource<WasiHttpOutgoingResponse>, BorrowedErrorCode>)| {
        charge_http(&mut store, "wasi:http/types.[static]response-outparam.set")?;
        let Some(target) = store.data_mut().delete_http(param)?.target.take() else {
          return Ok(());
        };
        let result = match response {
          Ok(resp_res) => Ok(store.data_mut().capture_outgoing_response(resp_res)?),
          Err(code) => {
            let (is_incomplete, message) = (matches!(code, BorrowedErrorCode::HttpResponseIncomplete), format_borrowed_error_code(&store, code)?);
            let _reservation = store.data().wasi_http_tasks.budget().try_reserve(message.len()).ok_or_else(|| wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))?;
            Err(CapturedResponseError { message, is_incomplete, _reservation })
          }
        };
        match target {
          ResponseOutparamTarget::Buffered => store.data_mut().wasi_http_tasks.buffered_response = Some(result),
          ResponseOutparamTarget::Streaming(slot) => slot.set(result),
        }
        Ok(())
      })?;
      inst.func_wrap("[static]fields.from-list", |mut store, (entries,): (WasmList<(WasmStr, WasmList<u8>)>,)| {
        charge_http(&mut store, "wasi:http/types.[static]fields.from-list")?;
        FieldsInner::check_header_limits(entries.len(), 0)?;
        let budget = store.data().wasi_http_tasks.budget().clone();
        let mut inner = FieldsInner::with_capacity(entries.len(), &budget);
        for i in 0..entries.len() {
          let Some(item) = entries.get(&mut store, i) else {
            break;
          };
          let (k, v) = item?;
          let k_str = k.to_str(&store)?;
          if let Err(e) = inner.append_borrowed(&k_str, v.as_le_slice(&store))? {
            return Ok((Err(e),));
          }
        }
        Ok((Ok(store.data_mut().push_http(WasiHttpFields::from_sanitized_owned(inner))?),))
      })?;
      fn check_mutable_field_name(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, self_: &Resource<WasiHttpFields>, name: &WasmStr) -> wasmtime::Result<Result<String, HeaderError>> {
        let f = store.data().wasi_table.get(self_)?;
        if !f.mutable || !matches!(f.storage, FieldsStorage::Owned(_)) {
          return Ok(Err(HeaderError::Immutable));
        }
        let k_str = name.to_str(store)?;
        if let Err(e) = validate_header_name(&k_str) {
          return Ok(Err(e));
        }
        Ok(Ok(k_str.to_ascii_lowercase()))
      }
      inst.func_wrap("[method]fields.get", |mut store, (self_, name): (Resource<WasiHttpFields>, WasmStr)| {
        charge_http(&mut store, "wasi:http/types.[method]fields.get")?;
        Ok((store.data().wasi_table.get(&self_)?.inner().get(&name.to_str(&store)?),))
      })?;
      inst.func_wrap("[method]fields.has", |mut store, (self_, name): (Resource<WasiHttpFields>, WasmStr)| {
        charge_http(&mut store, "wasi:http/types.[method]fields.has")?;
        Ok((store.data().wasi_table.get(&self_)?.inner().has(&name.to_str(&store)?),))
      })?;
      inst.func_wrap("[method]fields.delete", |mut store, (self_, name): (Resource<WasiHttpFields>, WasmStr)| {
        charge_http(&mut store, "wasi:http/types.[method]fields.delete")?;
        let lower = match check_mutable_field_name(&store, &self_, &name)? {
          Ok(k) => k,
          Err(e) => return Ok((Err(e),)),
        };
        Ok((store.data_mut().mutate_fields(&self_, |g| {
          g.delete_validated_lower(&lower);
          Ok(Ok(()))
        })?,))
      })?;
      inst.func_wrap("[method]fields.append", |mut store, (self_, name, value): (Resource<WasiHttpFields>, WasmStr, WasmList<u8>)| {
        charge_http(&mut store, "wasi:http/types.[method]fields.append")?;
        let k_lower = match check_mutable_field_name(&store, &self_, &name)? {
          Ok(k) => k,
          Err(e) => return Ok((Err(e),)),
        };
        let v_owned = {
          let v_slice = value.as_le_slice(&store);
          if let Err(e) = validate_header_value(v_slice)? {
            return Ok((Err(e),));
          }
          let inner = store.data().wasi_table.get(&self_)?.inner();
          let next_total = inner.total_bytes.checked_add(k_lower.len().saturating_add(v_slice.len())).ok_or_else(|| wasmtime::Error::msg("header section size overflow"))?;
          FieldsInner::check_header_limits(inner.entry_count + 1, next_total)?;
          v_slice.to_vec()
        };
        Ok((store.data_mut().mutate_fields(&self_, |g| g.append_validated_lower(k_lower, v_owned))?,))
      })?;
      inst.func_wrap("[method]fields.set", |mut store, (self_, name, value): (Resource<WasiHttpFields>, WasmStr, WasmList<WasmList<u8>>)| {
        charge_http(&mut store, "wasi:http/types.[method]fields.set")?;
        FieldsInner::check_header_limits(value.len(), 0)?;
        let k_lower = match check_mutable_field_name(&store, &self_, &name)? {
          Ok(k) => k,
          Err(e) => return Ok((Err(e),)),
        };
        let (base_count, base_bytes) = {
          let inner = store.data().wasi_table.get(&self_)?.inner();
          let (rc, rb) = inner.buckets.get(&k_lower).map_or((0, 0), |b| (b.values.len(), b.bytes));
          let (bc, bb) = (inner.entry_count.saturating_sub(rc), inner.total_bytes.saturating_sub(rb));
          FieldsInner::check_header_limits(bc.saturating_add(value.len()), bb)?;
          (bc, bb)
        };
        let (mut added_bytes, mut values_owned) = (0usize, Vec::with_capacity(value.len()));
        for i in 0..value.len() {
          let Some(item) = value.get(&mut store, i) else {
            break;
          };
          let v = item?;
          let v_slice = v.as_le_slice(&store);
          if let Err(e) = validate_header_value(v_slice)? {
            return Ok((Err(e),));
          }
          added_bytes = added_bytes.checked_add(k_lower.len().saturating_add(v_slice.len())).ok_or_else(|| wasmtime::Error::msg("header section size overflow"))?;
          FieldsInner::check_header_limits(base_count.saturating_add(values_owned.len() + 1), base_bytes.saturating_add(added_bytes))?;
          values_owned.push(v_slice.to_vec());
        }
        Ok((store.data_mut().mutate_fields(&self_, |g| g.set_validated_lower(k_lower, values_owned, added_bytes))?,))
      })?;
      wasi_http_field_ops!(inst, "incoming-request", WasiHttpIncomingRequest;
        clone "method" => method; clone "path-with-query" => path_with_query; clone "scheme" => scheme; clone "authority" => authority; headers; consume;
      );
      type LiftFn<A, V> = fn(&wasmtime::StoreContextMut<'_, WasmStoreState>, A) -> wasmtime::Result<Result<V, ()>>;
      fn wrap_outgoing_req_setter<A: wasmtime::component::ComponentType + wasmtime::component::Lift + 'static, V: 'static>(
        inst: &mut wasmtime::component::LinkerInstance<'_, WasmStoreState>, wit: &'static str, metric: &'static str, convert: LiftFn<A, V>,
        apply: fn(&mut WasiHttpOutgoingRequest, V) -> wasmtime::Result<()>,
      ) -> wasmtime::Result<()> {
        inst.func_wrap(wit, move |mut store, (self_, val): (Resource<WasiHttpOutgoingRequest>, A)| {
          charge_http(&mut store, metric)?;
          let Ok(owned) = convert(&store, val)? else {
            return Ok((Err(()),));
          };
          apply(store.data_mut().wasi_table.get_mut(&self_)?, owned)?;
          Ok((Ok(()),))
        })
      }
      fn lift_opt_str(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, val: Option<WasmStr>, validate: fn(&str) -> bool) -> wasmtime::Result<Result<Option<String>, ()>> {
        let Some(s) = val else {
          return Ok(Ok(None));
        };
        let s_str = s.to_str(store)?;
        if !validate(&s_str) {
          return Ok(Err(()));
        }
        Ok(Ok(Some(s_str.into_owned())))
      }
      wrap_outgoing_req_setter(
        &mut inst,
        "[method]outgoing-request.set-path-with-query",
        "wasi:http/types.[method]outgoing-request.set-path-with-query",
        |s, v| lift_opt_str(s, v, is_valid_path_with_query),
        WasiHttpOutgoingRequest::apply_path_with_query,
      )?;
      wrap_outgoing_req_setter(
        &mut inst,
        "[method]outgoing-request.set-authority",
        "wasi:http/types.[method]outgoing-request.set-authority",
        |s, v| lift_opt_str(s, v, is_valid_authority),
        WasiHttpOutgoingRequest::apply_authority,
      )?;
      wrap_outgoing_req_setter(
        &mut inst,
        "[method]outgoing-request.set-method",
        "wasi:http/types.[method]outgoing-request.set-method",
        |s, m: BorrowedMethod| m.into_method(s),
        WasiHttpOutgoingRequest::apply_method,
      )?;
      wrap_outgoing_req_setter(
        &mut inst,
        "[method]outgoing-request.set-scheme",
        "wasi:http/types.[method]outgoing-request.set-scheme",
        |s, sc: Option<BorrowedScheme>| Ok(sc.map(|x| x.into_scheme(s)).transpose()?.transpose()),
        WasiHttpOutgoingRequest::apply_scheme,
      )?;
      wasi_http_field_ops!(inst, "outgoing-request", WasiHttpOutgoingRequest;
        call "body" => http_outgoing_request_body(); clone "method" => method; clone "path-with-query" => path_with_query; clone "scheme" => scheme; clone "authority" => authority; headers;
      );
      wasi_http_field_ops!(inst, "request-options", WasiHttpRequestOptions;
        copy "connect-timeout" => connect_timeout; set "set-connect-timeout" => connect_timeout: Option<u64>;
        copy "first-byte-timeout" => first_byte_timeout; set "set-first-byte-timeout" => first_byte_timeout: Option<u64>;
        copy "between-bytes-timeout" => between_bytes_timeout; set "set-between-bytes-timeout" => between_bytes_timeout: Option<u64>;
      );
      wasi_http_field_ops!(inst, "incoming-response", WasiHttpIncomingResponse; copy "status" => status; headers; consume;);
      wasi_http_field_ops!(inst, "incoming-body", WasiHttpIncomingBody; call "stream" => http_incoming_body_stream(););
      wasi_http_field_ops!(inst, "future-trailers", WasiHttpFutureTrailers; call "subscribe" => subscribe_http(); call "get" => http_future_trailers_get(););
      wasi_http_field_ops!(inst, "outgoing-response", WasiHttpOutgoingResponse;
        copy "status-code" => status_code; call "set-status-code" => http_outgoing_response_set_status_code(s: u16); headers; call "body" => http_outgoing_response_body();
      );
      wasi_http_field_ops!(inst, "outgoing-body", WasiHttpOutgoingBody; call "write" => http_outgoing_body_write(););
      wasi_http_field_ops!(inst, "future-incoming-response", WasiHttpFutureIncomingResponse; call "subscribe" => subscribe_http(); call "get" => http_future_incoming_response_get(););
    }
    {
      let mut inst = linker.instance(outgoing_iface)?;
      wasi_http_fn!(err_code_pair inst, "wasi:http/outgoing-handler", "handle" => |s, request: Resource<WasiHttpOutgoingRequest>, options: Option<Resource<WasiHttpRequestOptions>>| s.http_outgoing_handle(request, options));
    }
  }
  Ok(())
}
fn sanitize_inbound_trailers(raw: Vec<(String, Vec<u8>)>, budget: &HostHeapBudget) -> wasmtime::Result<Option<WasiHttpFields>> {
  let mut reservation = budget.empty_reservation();
  let mut kept = Vec::with_capacity(raw.len().min(MAX_WASI_HTTP_HEADERS));
  let mut total_bytes = 0usize;
  for (k, v) in raw {
    if validate_header_name(&k).is_err() || is_forbidden_http_trailer(&k) || !is_valid_header_value_within_limit(&v) {
      continue;
    }
    let add = k.len().saturating_add(v.len());
    let next_total = total_bytes.saturating_add(add);
    if kept.len() >= MAX_WASI_HTTP_HEADERS || next_total > MAX_WASI_HTTP_TOTAL_HEADER_BYTES {
      break;
    }
    if !reservation.try_grow(add) {
      return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
    }
    total_bytes = next_total;
    kept.push((k, v));
  }
  if kept.is_empty() {
    return Ok(None);
  }
  Ok(Some(WasiHttpFields::from_reserved_immutable_entries(kept, reservation)))
}
impl WasmStoreState {
  fn http_outgoing_request_new(&mut self, headers: Resource<WasiHttpFields>) -> wasmtime::Result<Resource<WasiHttpOutgoingRequest>> {
    if !self.caller_context.has_outbound_http_capability() {
      return Err(wasmtime::Error::msg(format!("HttpRequestDenied: {}", self.caller_context.deny("outbound HTTP", "outgoing-request", "allowed_outbound_hosts"))));
    }
    let budget = self.wasi_http_tasks.budget().clone();
    let headers = self.delete_http(headers)?.into_owned_mutable(&budget)?;
    self.push_http(WasiHttpOutgoingRequest {
      method: Method::Get,
      path_with_query: None,
      scheme: None,
      authority: None,
      string_reservation: budget.empty_reservation(),
      headers,
      body_channel: None,
      body_taken: false,
    })
  }
  fn http_outgoing_request_body(&mut self, self_: Resource<WasiHttpOutgoingRequest>) -> wasmtime::Result<Result<Resource<WasiHttpOutgoingBody>, ()>> {
    if !self.caller_context.has_outbound_http_capability() {
      return Err(wasmtime::Error::msg(format!("HttpRequestDenied: {}", self.caller_context.deny("outbound HTTP", "outgoing-request.body", "allowed_outbound_hosts"))));
    }
    let (max_payload, budget, req) = (self.caller_context.max_payload_bytes(), self.wasi_http_tasks.budget().clone(), self.wasi_table.get_mut(&self_)?);
    if req.body_taken {
      return Ok(Err(()));
    }
    req.body_taken = true;
    let channel = Arc::clone(req.body_channel.get_or_insert_with(|| BodyChannel::new_buffered(BodyChannelKind::Request, Some(max_payload), &budget)));
    Ok(Ok(self.push_http(WasiHttpOutgoingBody { channel, stream_taken: false, finished: false })?))
  }
  fn http_incoming_body_finish(&mut self, this: Resource<WasiHttpIncomingBody>) -> wasmtime::Result<Resource<WasiHttpFutureTrailers>> {
    let state = match self.delete_http(this)?.trailers {
      None => OneShotFuture::Ready(Ok(None)),
      Some(rx) => OneShotFuture::Pending(rx),
    };
    let budget = self.wasi_http_tasks.budget().clone();
    self.push_http(WasiHttpFutureTrailers { state, budget })
  }
  fn http_outgoing_response_new(&mut self, headers: Resource<WasiHttpFields>) -> wasmtime::Result<Resource<WasiHttpOutgoingResponse>> {
    let budget = self.wasi_http_tasks.budget().clone();
    let (headers, max_bytes) = (self.delete_http(headers)?.into_owned_mutable(&budget)?, self.caller_context.max_payload_bytes());
    let channel = if self.wasi_http_tasks.is_streaming_response() {
      BodyChannel::new_streaming(BodyChannelKind::Response, Some(max_bytes), WASI_HTTP_RESP_BODY_CHANNEL_CAPACITY, &budget)
    } else {
      BodyChannel::new_buffered(BodyChannelKind::Response, Some(max_bytes), &budget)
    };
    self.push_http(WasiHttpOutgoingResponse { status_code: 200, headers, channel, body_taken: false })
  }
  fn http_outgoing_response_set_status_code(&mut self, self_: Resource<WasiHttpOutgoingResponse>, status_code: u16) -> wasmtime::Result<Result<(), ()>> {
    if !(100..=599).contains(&status_code) {
      return Ok(Err(()));
    }
    self.wasi_table.get_mut(&self_)?.status_code = status_code;
    Ok(Ok(()))
  }
  fn http_outgoing_response_body(&mut self, self_: Resource<WasiHttpOutgoingResponse>) -> wasmtime::Result<Result<Resource<WasiHttpOutgoingBody>, ()>> {
    let resp = self.wasi_table.get_mut(&self_)?;
    if resp.body_taken {
      return Ok(Err(()));
    }
    resp.body_taken = true;
    let channel = Arc::clone(&resp.channel);
    Ok(Ok(self.push_http(WasiHttpOutgoingBody { channel, stream_taken: false, finished: false })?))
  }
  fn http_outgoing_body_write(&mut self, self_: Resource<WasiHttpOutgoingBody>) -> wasmtime::Result<Result<Resource<DynOutputStream>, ()>> {
    let body = self.wasi_table.get_mut(&self_)?;
    if body.stream_taken {
      return Ok(Err(()));
    }
    body.stream_taken = true;
    let (channel, token) = (Arc::clone(&body.channel), Arc::new(()));
    let stream: DynOutputStream = Box::new(BoundedWasiOutputStream { channel, _token: Arc::clone(&token) });
    let res = self.wasi_table.push_child(stream, &self_)?;
    self.wasi_http_tasks.track_stream(res.rep(), &token, true);
    Ok(Ok(res))
  }
  fn capture_outgoing_response(&mut self, resp_res: Resource<WasiHttpOutgoingResponse>) -> wasmtime::Result<CapturedOutgoingResponse> {
    let budget = self.wasi_http_tasks.budget().clone();
    let resp = self.delete_http(resp_res)?;
    let (headers, _headers_reservation) = resp.headers.into_sanitized_entries(&budget)?;
    let streaming = {
      let mut g = lock(&resp.channel);
      let streaming = g.is_streaming();
      if streaming && !resp.body_taken {
        g.finished = true;
        g.close_transport(None);
      }
      streaming
    };
    Ok(CapturedOutgoingResponse { status: resp.status_code, headers, _headers_reservation, channel: resp.channel, body_taken: resp.body_taken, streaming })
  }
  fn http_incoming_body_stream(&mut self, self_: Resource<WasiHttpIncomingBody>) -> wasmtime::Result<Result<Resource<DynInputStream>, ()>> {
    let Some(source) = self.wasi_table.get_mut(&self_)?.source.take() else {
      return Ok(Err(()));
    };
    let token = Arc::new(());
    let stream: DynInputStream = match source {
      IncomingBodySource::Buffered(data) => Box::new(BoundedWasiInputStream { data, offset: 0, _token: Arc::clone(&token) }),
      IncomingBodySource::Streaming(inner) => Box::new(StreamingWasiInputStream { inner, pending: Bytes::new(), bytes_read: 0, eof: false, error: None, _token: Arc::clone(&token) }),
    };
    let res = self.wasi_table.push_child(stream, &self_)?;
    self.wasi_http_tasks.track_stream(res.rep(), &token, false);
    Ok(Ok(res))
  }
  fn http_future_trailers_get(&mut self, self_: Resource<WasiHttpFutureTrailers>) -> FutureTrailersGetResult {
    let (res, budget) = {
      let fut = self.wasi_table.get_mut(&self_)?;
      let Some(taken) = fut.state.try_take(|| Ok(None)) else {
        return Ok(None);
      };
      let Ok(res) = taken else {
        return Ok(Some(Err(())));
      };
      (res, fut.budget.clone())
    };
    match res {
      Ok(Some(raw)) => Ok(Some(Ok(Ok(sanitize_inbound_trailers(raw, &budget)?.map(|f| self.push_http(f)).transpose()?)))),
      Ok(None) => Ok(Some(Ok(Ok(None)))),
      Err(code) => Ok(Some(Ok(Err(code)))),
    }
  }
  fn http_outgoing_body_finish(&mut self, this: Resource<WasiHttpOutgoingBody>, trailers: Option<Resource<WasiHttpFields>>) -> wasmtime::Result<Result<(), ErrorCode>> {
    let mut body = self.delete_http(this)?;
    let budget = self.wasi_http_tasks.budget().clone();
    let trailer_entries = trailers.map(|t| self.delete_http(t)?.into_sanitized_entries(&budget)).transpose()?;
    body.finished = true;
    if trailer_entries.as_ref().is_some_and(|(e, _)| e.iter().any(|(k, _)| is_forbidden_http_trailer(k))) {
      drop(trailer_entries);
      lock(&body.channel).fail_and_close(true, ErrorCode::HttpProtocolError, "forbidden HTTP trailer".to_owned());
      return Ok(Err(ErrorCode::HttpProtocolError));
    }
    let mut g = lock(&body.channel);
    g.finished = true;
    if g.overflowed {
      drop(trailer_entries);
      let err_code = body_size_error(g.kind, g.max_bytes);
      let msg = body_size_err_msg(g.kind.label(), g.max_bytes);
      g.fail_and_close(false, err_code.clone(), msg);
      return Ok(Err(err_code));
    }
    if g.disallow_trailers && trailer_entries.as_ref().is_some_and(|(t, _)| !t.is_empty()) {
      drop(trailer_entries);
      g.fail_and_close(true, ErrorCode::HttpProtocolError, "request trailers are not supported on external HTTP requests".to_owned());
      return Ok(Err(ErrorCode::HttpProtocolError));
    }
    g.notify_trailers(Ok(trailer_entries.as_ref().map(|(t, _)| t.clone())));
    g.trailers = trailer_entries;
    g.close_transport(None);
    Ok(Ok(()))
  }
  fn http_future_incoming_response_get(&mut self, self_: Resource<WasiHttpFutureIncomingResponse>) -> FutureResponseGetResult {
    let res = {
      let fut = self.wasi_table.get_mut(&self_)?;
      let permit = &fut.permit;
      let Some(taken) = fut.state.try_take(|| {
        let _ = lock(permit).take();
        Err(ErrorCode::HttpResponseIncomplete)
      }) else {
        return Ok(None);
      };
      fut.abort_handle = None;
      let Ok(res) = taken else {
        return Ok(Some(Err(())));
      };
      res
    };
    match res {
      Ok(resp) => {
        let incoming = WasiHttpIncomingResponse {
          status: resp.status,
          headers: WasiHttpFields::from_reserved_immutable_entries(resp.headers, resp.headers_reservation),
          body: Some(WasiHttpIncomingBody { source: Some(IncomingBodySource::Streaming(resp.body)), trailers: resp.trailers }),
        };
        Ok(Some(Ok(Ok(self.push_http(incoming)?))))
      }
      Err(code) => Ok(Some(Ok(Err(code)))),
    }
  }
}
struct ReservedBytesStream {
  bytes: Option<Bytes>,
  _reservation: HostHeapReservation,
}
impl futures_util::Stream for ReservedBytesStream {
  type Item = Result<Bytes, HttpError>;
  fn poll_next(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
    Poll::Ready(self.bytes.take().map(Ok))
  }
}
fn validate_outgoing_header(k: &str, v: &[u8], check_syntax: bool) -> Result<(), ErrorCode> {
  if check_syntax && (validate_header_name(k).is_err() || !is_valid_header_value_within_limit(v)) {
    return Err(ErrorCode::HttpProtocolError);
  }
  if std::str::from_utf8(v).ok().is_none_or(|s| !is_valid_http_field_value(s)) {
    return Err(ErrorCode::HttpProtocolError);
  }
  Ok(())
}
fn validate_passthrough_headers(headers: &[(String, Vec<u8>)]) -> Result<(), ErrorCode> {
  if headers.len() > MAX_WASI_HTTP_HEADERS {
    return Err(ErrorCode::HttpProtocolError);
  }
  let mut total = 0usize;
  for (k, v) in headers {
    validate_outgoing_header(k, v, true)?;
    total = total.checked_add(k.len().saturating_add(v.len())).ok_or(ErrorCode::HttpProtocolError)?;
    if total > MAX_WASI_HTTP_TOTAL_HEADER_BYTES {
      return Err(ErrorCode::HttpProtocolError);
    }
  }
  Ok(())
}
fn ns_to_clamped_ms(ns: Option<u64>, host_cap_ms: u64) -> Option<u64> {
  ns.map(|n| (n / 1_000_000).max(1).min(host_cap_ms))
}
fn resolve_outbound_target(
  parsed: &Url, caller_context: &super::rpc::WasmRpcCallerContext, policy: &WasmHttpPolicy, wasi_http: &WasiHttpHostState, current_chain_depth: u8, lookup_local: bool,
) -> Result<Option<(WasmPluginHandle, u8)>, ErrorCode> {
  let local_service_name = parsed.host_str().and_then(parse_local_service_host);
  check_target_url_policy_with_local(parsed, caller_context, policy, "HTTP", local_service_name.is_some()).map_err(map_policy_error)?;
  let Some(ref svc_name) = local_service_name.filter(|_| lookup_local) else {
    return Ok(None);
  };
  let handle = wasi_http.lookup_local_service(svc_name).ok_or(ErrorCode::DestinationNotFound)?;
  if current_chain_depth >= wasi_http.max_chain_depth {
    return Err(ErrorCode::LoopDetected);
  }
  Ok(Some((handle, current_chain_depth.saturating_add(1))))
}
type FutureTrailersGetResult = wasmtime::Result<Option<Result<Result<Option<Resource<WasiHttpFields>>, ErrorCode>, ()>>>;
type FutureResponseGetResult = wasmtime::Result<Option<Result<Result<Resource<WasiHttpIncomingResponse>, ErrorCode>, ()>>>;
type OutgoingHeadersResult = wasmtime::Result<Result<Vec<(String, Vec<u8>)>, ErrorCode>>;
fn extract_outgoing_headers(headers: WasiHttpFields, request_reservation: &mut HostHeapReservation) -> OutgoingHeadersResult {
  let (sanitized, mut raw_headers) = (headers.sanitized, Vec::new());
  let mut push_hdr = |k: String, v: Vec<u8>| -> Result<(), ErrorCode> {
    validate_outgoing_header(&k, &v, !sanitized)?;
    raw_headers.push((k, v));
    Ok(())
  };
  match headers.storage.into_owned_or_arc() {
    Ok(mut inner) => {
      request_reservation.absorb(inner.reservation.take());
      if let Err(e) = inner.drain_entries(&mut push_hdr) {
        return Ok(Err(e));
      }
    }
    Err(arc) => {
      if !request_reservation.try_grow(arc.total_bytes) {
        return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
      }
      if let Err(e) = arc.for_each_valid_entry(false, |k, v| push_hdr(k.to_owned(), v.to_vec()).map(|()| true)) {
        return Ok(Err(e));
      }
    }
  }
  Ok(Ok(raw_headers))
}
struct OutboundTimeouts {
  overall_ms: u64,
  connect_ms: Option<u64>,
  first_byte_ms: Option<u64>,
  between_bytes_ms: Option<u64>,
  between_bytes: Duration,
}
impl OutboundTimeouts {
  fn from_opts(opts: WasiHttpRequestOptions, host_cap_ms: u64) -> Self {
    let default_ms = DEFAULT_WASI_HTTP_TIMEOUT_MS.clamp(1, host_cap_ms);
    let (c, fb, bb) = (ns_to_clamped_ms(opts.connect_timeout, host_cap_ms), ns_to_clamped_ms(opts.first_byte_timeout, host_cap_ms), ns_to_clamped_ms(opts.between_bytes_timeout, host_cap_ms));
    let (overall, connect_ms) = match (c, fb) {
      (Some(c), Some(fb)) => (c.saturating_add(fb), Some(c)),
      (Some(c), None) => (c.saturating_add(default_ms), Some(c)),
      (None, Some(fb)) => (default_ms.saturating_add(fb), Some(default_ms)),
      (None, None) => (default_ms, None),
    };
    Self { overall_ms: overall.clamp(1, host_cap_ms), connect_ms, first_byte_ms: fb, between_bytes_ms: bb, between_bytes: Duration::from_millis(bb.unwrap_or(default_ms)) }
  }
  fn overall(&self) -> Duration {
    Duration::from_millis(self.overall_ms)
  }
}
struct OutboundDispatchTask {
  req: WasiHttpOutboundHookRequest,
  buffered_body: Option<Vec<u8>>,
  has_stream_body: bool,
  streaming_body_channel: Option<Arc<Mutex<BodyChannel>>>,
  local_target: Option<(WasmPluginHandle, u8)>,
  outbound_hook: Option<WasiHttpOutboundHook>,
  request_reservation: Option<HostHeapReservation>,
  budget: HostHeapBudget,
  wasi_http: WasiHttpHostState,
  policy: WasmHttpPolicy,
  caller_context: Arc<super::rpc::WasmRpcCallerContext>,
  inherited_stack: Option<super::handle::ActivePluginStack>,
  current_chain_depth: u8,
  timeouts: OutboundTimeouts,
  task_permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
}
async fn execute_outbound_request(mut t: OutboundDispatchTask) -> Result<IncomingResponseData, ErrorCode> {
  let max_resp_bytes = t.req.max_response_bytes;
  let make_resp = |status, hdrs: Result<CollectedResponseHeaders, ErrorCode>, stream, cancel_body: Option<ResponseBody>, trailers| match hdrs {
    Ok((headers, headers_reservation)) => Ok(IncomingResponseData {
      status,
      headers,
      headers_reservation,
      trailers,
      body: StreamingBodyInner {
        kind: BodyChannelKind::Response,
        stream,
        cancel_body,
        max_bytes: max_resp_bytes,
        between_bytes_timeout: t.timeouts.between_bytes,
        overflowed: None,
        _permit: Some(Arc::clone(&t.task_permit)),
      },
    }),
    Err(code) => {
      if let Some(cancel) = cancel_body {
        cancel.cancel();
      }
      Err(code)
    }
  };
  if let Some(hook) = t.outbound_hook.take() {
    match tokio::time::timeout(t.timeouts.overall(), hook(t.req)).await {
      Err(_) => return Err(ErrorCode::HttpResponseTimeout),
      Ok(WasiHttpOutboundHookOutcome::Handled(Err(code))) => return Err(code),
      Ok(WasiHttpOutboundHookOutcome::Handled(Ok(resp))) => {
        t.request_reservation = None;
        return make_resp(resp.status, collect_response_headers(resp.headers.iter().map(|(k, v)| (k.as_str(), v.as_slice())), &t.budget), resp.body, None, resp.trailers);
      }
      Ok(WasiHttpOutboundHookOutcome::Passthrough(mut ret)) => {
        ret.method = method_to_string(&method_from_str(&ret.method))?;
        validate_passthrough_headers(&ret.headers)?;
        let next_url =
          if !ret.url.is_empty() { ret.url } else { format!("{}://{}{}", ret.scheme.as_deref().unwrap_or(""), ret.authority.as_deref().unwrap_or(""), ret.path_with_query.as_deref().unwrap_or("/")) };
        let parsed = Url::parse(&next_url).map_err(|_| ErrorCode::HttpRequestUriInvalid)?;
        t.local_target = resolve_outbound_target(&parsed, &t.caller_context, &t.policy, &t.wasi_http, t.current_chain_depth, true)?;
        (ret.url, ret.scheme) = (parsed.to_string(), Some(parsed.scheme().to_owned()));
        ret.authority = parsed.host_str().map(|h| parsed.port().map_or_else(|| h.to_owned(), |p| format!("{h}:{p}")));
        ret.path_with_query = Some(parsed.query().map_or_else(|| parsed.path().to_owned(), |q| format!("{}?{q}", parsed.path())));
        (t.req, t.has_stream_body) = (ret, true);
      }
    }
  }
  if let Some((target_handle, next_depth)) = t.local_target.take() {
    let incoming = WasiHttpStreamingIncomingRequest {
      method: t.req.method,
      scheme: t.req.scheme,
      authority: t.req.authority,
      path_with_query: t.req.path_with_query,
      headers: t.req.headers,
      body: t.req.body,
      max_body_bytes: max_resp_bytes,
      between_bytes_timeout: Some(t.timeouts.between_bytes),
      trailers: t.req.trailers,
    };
    let chained = {
      let _req_res = t.request_reservation.take();
      tokio::time::timeout(t.timeouts.overall(), with_inherited_plugin_stack(t.inherited_stack, ACTIVE_HTTP_CHAIN_DEPTH.scope(next_depth, target_handle.handle_wasi_http_request_streaming(incoming))))
        .await
    };
    let resp = match chained {
      Ok(Ok(r)) => r,
      Ok(Err(err)) if err.is_reentrant() => return Err(ErrorCode::LoopDetected),
      Ok(Err(err)) if err.is_payload_too_large() => return Err(ErrorCode::HttpRequestBodySize(Some(max_resp_bytes as u64))),
      Ok(Err(_)) => return Err(ErrorCode::InternalError(None)),
      Err(_) => return Err(ErrorCode::HttpResponseTimeout),
    };
    let resp_trailers_rx = resp.take_trailers_receiver();
    return make_resp(resp.status, collect_response_headers(resp.headers.iter().map(|(k, v)| (k.as_str(), v.as_slice())), &t.budget), resp.body, None, Some(resp_trailers_rx));
  }
  if let Some(ch) = t.streaming_body_channel {
    let mut g = lock(&ch);
    if g.finished && g.trailers.as_ref().is_some_and(|(tr, _)| !tr.is_empty()) {
      return Err(ErrorCode::HttpProtocolError);
    }
    g.disallow_trailers = true;
  }
  if t.req.trailers.as_mut().is_some_and(|rx| matches!(rx.try_recv(), Ok(Ok(Some(tr))) if !tr.is_empty())) {
    return Err(ErrorCode::HttpProtocolError);
  }
  let http_client = t.wasi_http.resolve_isolated_client()?;
  let mut cfg = build_outbound_request_config(t.req.method, &t.policy, &t.caller_context, t.timeouts.overall_ms).max_body_bytes(max_resp_bytes.max(1));
  if let Some(ms) = t.timeouts.connect_ms {
    cfg = cfg.connect_timeout(ms);
  }
  if let Some(ms) = t.timeouts.first_byte_ms {
    cfg = cfg.headers_timeout(ms);
  }
  if let Some(ms) = t.timeouts.between_bytes_ms {
    cfg = cfg.body_timeout(ms);
  }
  for (k, v) in t.req.headers {
    cfg.config.headers.push_append(k, String::from_utf8(v).map_err(|_| ErrorCode::HttpProtocolError)?);
  }
  if t.has_stream_body {
    cfg.body = RequestBody::stream(t.req.body, None);
  } else if let Some(buf) = t.buffered_body {
    cfg.body = RequestBody::bytes(buf);
  }
  let resp = {
    let _req_res = t.request_reservation.take();
    http_client.request(&t.req.url, cfg).await.map_err(|e| map_http_error(&e))?
  };
  if resp.content_length().is_some_and(|len| len > max_resp_bytes as u64) {
    resp.cancel();
    return Err(ErrorCode::HttpResponseBodySize(Some(max_resp_bytes as u64)));
  }
  let hdrs = collect_response_headers(resp.headers.iter().map(|(k, v)| (k, v.as_bytes())), &t.budget);
  let (status, cancel_body) = (resp.status, resp.body.clone());
  make_resp(status, hdrs, resp.stream(), Some(cancel_body), None)
}
impl WasmStoreState {
  fn http_outgoing_handle(
    &mut self, request: Resource<WasiHttpOutgoingRequest>, options: Option<Resource<WasiHttpRequestOptions>>,
  ) -> wasmtime::Result<Result<Resource<WasiHttpFutureIncomingResponse>, ErrorCode>> {
    let req = self.delete_http(request)?;
    let opts = options.map(|o| self.delete_http(o)).transpose()?.unwrap_or_default();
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
    let (policy, current_chain_depth, outbound_hook) = (self.wasi_http.policy(), self.wasi_http_tasks.chain_depth, self.wasi_http.outbound_hook());
    let local_target = match resolve_outbound_target(&parsed, &self.caller_context, &policy, &self.wasi_http, current_chain_depth, outbound_hook.is_none()) {
      Ok(v) => v,
      Err(c) => return Ok(Err(c)),
    };
    let method = match method_to_string(&req.method) {
      Ok(m) => m,
      Err(c) => return Ok(Err(c)),
    };
    let Ok(permit) = Arc::clone(self.wasi_http.outbound_semaphore()).try_acquire_owned() else {
      return Ok(Err(ErrorCode::ConnectionLimitReached));
    };
    let timeouts = OutboundTimeouts::from_opts(opts, self.caller_context.max_outbound_http_timeout_ms().max(1));
    let mut request_reservation = req.string_reservation;
    let raw_headers = match extract_outgoing_headers(req.headers, &mut request_reservation)? {
      Ok(h) => h,
      Err(c) => return Ok(Err(c)),
    };
    let (mut buffered_body, mut stream_body, mut req_trailers_rx, mut streaming_body_channel): (_, Option<BoxByteStream>, _, _) = (None, None, None, None);
    if let Some(body_channel) = req.body_channel {
      let attached = {
        let mut g = lock(&body_channel);
        if g.overflowed {
          return Ok(Err(ErrorCode::HttpRequestBodySize(g.max_bytes.map(|m| m as u64))));
        }
        if g.aborted {
          return Ok(Err(ErrorCode::HttpProtocolError));
        }
        let (rx, (prefix, prefix_reservation)) = (g.attach_trailers_receiver(), g.take_buffered_bytes());
        if g.finished {
          Ok((prefix, prefix_reservation, rx))
        } else {
          g.transport = BodyChannel::streaming_transport(WASI_HTTP_REQ_BODY_CHANNEL_CAPACITY);
          Err(((!prefix.is_empty()).then(|| BudgetedChunk { bytes: Bytes::from(prefix), _reservation: prefix_reservation }), rx))
        }
      };
      match attached {
        Ok((buf, buf_res, rx)) => {
          req_trailers_rx = Some(rx);
          if !buf.is_empty() {
            if outbound_hook.is_some() || local_target.is_some() {
              stream_body = Some(Box::pin(ReservedBytesStream { bytes: Some(Bytes::from(buf)), _reservation: buf_res }));
            } else {
              request_reservation.absorb(buf_res);
              buffered_body = Some(buf);
            }
          }
        }
        Err((prefix, rx)) => {
          (req_trailers_rx, streaming_body_channel) = (Some(rx), Some(Arc::clone(&body_channel)));
          stream_body = Some(Box::pin(body_channel_stream(prefix, body_channel, "request", None)));
        }
      }
    }
    let ((tx, rx), shared_permit) = (oneshot::channel(), Arc::new(Mutex::new(Some(permit))));
    let task_permit = Arc::clone(&shared_permit);
    let (slot_idx, slot_guard) = self.wasi_http_tasks.reserve_task_slot(Arc::clone(&shared_permit));
    let (max_resp_bytes, has_stream_body) = (self.caller_context.max_payload_bytes(), stream_body.is_some());
    let task = OutboundDispatchTask {
      req: WasiHttpOutboundHookRequest {
        method,
        url: url_str,
        scheme: Some(scheme_str.to_owned()),
        authority: Some(authority.to_owned()),
        path_with_query: Some(path_and_query.to_owned()),
        headers: raw_headers,
        body: stream_body.unwrap_or_else(|| Box::pin(futures_util::stream::empty())),
        trailers: req_trailers_rx,
        max_response_bytes: max_resp_bytes,
        timeout: timeouts.overall(),
        between_bytes_timeout: timeouts.between_bytes,
      },
      buffered_body,
      has_stream_body,
      streaming_body_channel,
      local_target,
      outbound_hook,
      request_reservation: Some(request_reservation),
      budget: self.wasi_http_tasks.budget().clone(),
      wasi_http: self.wasi_http.clone(),
      policy,
      caller_context: Arc::clone(&self.caller_context),
      inherited_stack: current_active_plugin_stack(),
      current_chain_depth,
      timeouts,
      task_permit: Arc::clone(&task_permit),
    };
    let join = tokio::spawn(async move {
      let _slot_guard = slot_guard;
      let res = execute_outbound_request(task).await;
      if res.is_err() {
        let _ = lock(&task_permit).take();
      }
      let _ = tx.send(res);
    });
    let abort_handle = join.abort_handle();
    self.wasi_http_tasks.bind_task_handle(slot_idx, abort_handle.clone());
    Ok(Ok(self.push_http(WasiHttpFutureIncomingResponse { state: OneShotFuture::Pending(rx), abort_handle: Some(abort_handle), permit: shared_permit })?))
  }
}
