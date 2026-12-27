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
consts! {
  const MAX_WASI_HTTP_HEADERS: usize = MAX_HTTP_HEADERS; const MAX_WASI_HTTP_HEADER_NAME_BYTES: usize = MAX_HTTP_HEADER_NAME_BYTES;
  const MAX_WASI_HTTP_HEADER_VALUE_BYTES: usize = MAX_HTTP_HEADER_VALUE_BYTES; const MAX_WASI_HTTP_TOTAL_HEADER_BYTES: usize = MAX_HTTP_TOTAL_HEADER_BYTES;
  const MAX_WASI_HTTP_METHOD_BYTES: usize = 32; const MAX_WASI_HTTP_PATH_WITH_QUERY_BYTES: usize = 8 * 1024; const MAX_WASI_HTTP_AUTHORITY_BYTES: usize = 256;
  const MAX_WASI_HTTP_SCHEME_BYTES: usize = 16; const WASI_HTTP_WRITE_CHUNK_LIMIT: usize = 64 * 1024; const WASI_HTTP_REQ_BODY_CHANNEL_CAPACITY: usize = 4;
  const WASI_HTTP_RESP_BODY_CHANNEL_CAPACITY: usize = 8; const MAX_CONSECUTIVE_EMPTY_CHUNKS: usize = 8; const DEFAULT_WASI_HTTP_TIMEOUT_MS: u64 = 10_000;
  const DEFAULT_WASI_HTTP_INBOUND_BETWEEN_BYTES_TIMEOUT: Duration = Duration::from_secs(30); const HOST_HEAP_BUDGET_ERR: &str = "WASI HTTP host heap budget exceeded";
  pub const LOCAL_HTTP_SERVICE_DOMAIN: &str = ".cordis.internal"; pub const DEFAULT_MAX_HTTP_CHAIN_DEPTH: u8 = 8; pub const MAX_HTTP_CHAIN_DEPTH_CAP: u8 = 32;
}
tokio::task_local! {
  static ACTIVE_HTTP_CHAIN_DEPTH: u8;
}
#[inline]
fn current_http_chain_depth() -> u8 {
  ACTIVE_HTTP_CHAIN_DEPTH.try_with(|d| *d).unwrap_or(0)
}
pub type WasiHttpTrailersReceiver = oneshot::Receiver<Result<Option<Vec<(String, Vec<u8>)>>, ErrorCode>>;
pub fn ready_wasi_http_trailers_receiver(trailers: Option<Vec<(String, Vec<u8>)>>) -> WasiHttpTrailersReceiver {
  let (tx, rx) = oneshot::channel();
  let _ = tx.send(Ok(trailers));
  rx
}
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
    let stream: BoxByteStream = if body.is_empty() {
      Box::pin(futures_util::stream::empty())
    } else {
      let bytes = Bytes::from(body);
      Box::pin(futures_util::stream::once(async move { Ok(bytes) }))
    };
    Self { status, headers, body: stream, trailers: None }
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
fn normalize_local_service_name(name: &str) -> Result<String, crate::error::WasmHostError> {
  let trimmed = name.trim();
  bail_if!(
    trimmed.is_empty() || trimmed.len() > 63 || trimmed.starts_with('-') || trimmed.ends_with('-') || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
    Err(crate::error::WasmHostError::InvalidManifest(format!("invalid local HTTP service name {name:?}: expected a non-empty ASCII DNS label")))
  );
  Ok(trimmed.to_ascii_lowercase())
}
fn parse_local_service_host(host: &str) -> Option<String> {
  let trimmed = host.trim_end_matches('.');
  bail_if!(trimmed.len() <= LOCAL_HTTP_SERVICE_DOMAIN.len(), None);
  let split = trimmed.len() - LOCAL_HTTP_SERVICE_DOMAIN.len();
  bail_if!(!trimmed[split..].eq_ignore_ascii_case(LOCAL_HTTP_SERVICE_DOMAIN), None);
  let label = &trimmed[..split];
  bail_if!(label.is_empty() || label.contains('.'), None);
  Some(label.to_ascii_lowercase())
}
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
def_struct! {
  #[derive(Debug, Clone)] pub struct WasiHttpIncomingRequestData {
    pub method: String, pub scheme: Option<String>, pub authority: Option<String>, pub path_with_query: Option<String>, pub headers: Vec<(String, Vec<u8>)>, pub body: Vec<u8>,
  }
}
def_struct! {
  #[derive(Debug, Clone)] pub struct WasiHttpOutgoingResponseData {
    pub status: u16, pub headers: Vec<(String, Vec<u8>)>, pub body: Vec<u8>, pub trailers: Option<Vec<(String, Vec<u8>)>>,
  }
}
def_struct! {
  pub struct WasiHttpStreamingIncomingRequest {
    pub method: String, pub scheme: Option<String>, pub authority: Option<String>, pub path_with_query: Option<String>, pub headers: Vec<(String, Vec<u8>)>, pub body: BoxByteStream,
    pub max_body_bytes: usize, pub between_bytes_timeout: Option<Duration>,
    #[doc(hidden)] pub trailers: Option<WasiHttpTrailersReceiver>,
  }
}
def_struct! { pub struct WasiHttpStreamingOutgoingResponse { pub status: u16, pub headers: Vec<(String, Vec<u8>)>, pub body: BoxByteStream, channel: Arc<Mutex<BodyChannel>>, } }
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
def_struct! {
  #[derive(Clone)] pub(super) struct WasiHttpHostState {
    http_client_fast: IsolatedHttpClientFast, http_client_init: Arc<Mutex<()>>, outbound_semaphore: Arc<std::sync::OnceLock<Arc<Semaphore>>>, max_open_streams: usize,
    pub(super) allow_loopback: bool, pub(super) block_private_ips: bool, pub(super) max_redirects: usize,
    local_services: Arc<std::sync::RwLock<FxHashMap<String, WasmPluginHandle>>>,
    outbound_hook: Arc<std::sync::RwLock<Option<WasiHttpOutboundHook>>>,
    has_outbound_hook: Arc<AtomicBool>,
    pub(super) max_chain_depth: u8,
  }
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
      local_services: Arc::new(std::sync::RwLock::new(FxHashMap::default())),
      outbound_hook: Arc::new(std::sync::RwLock::new(None)),
      has_outbound_hook: Arc::new(AtomicBool::new(false)),
      max_chain_depth: DEFAULT_MAX_HTTP_CHAIN_DEPTH,
    }
  }
  pub(super) fn register_local_service(&self, service_name: &str, handle: WasmPluginHandle) -> Result<(), crate::error::WasmHostError> {
    let key = normalize_local_service_name(service_name)?;
    write(&self.local_services).insert(key, handle);
    Ok(())
  }
  pub(super) fn unregister_local_service(&self, service_name: &str) -> bool {
    let key = service_name.trim().to_ascii_lowercase();
    write(&self.local_services).remove(&key).is_some()
  }
  fn lookup_local_service(&self, service_name: &str) -> Option<WasmPluginHandle> {
    read(&self.local_services).get(service_name).cloned()
  }
  pub(super) fn set_outbound_hook(&self, hook: Option<WasiHttpOutboundHook>) {
    self.has_outbound_hook.store(hook.is_some(), Ordering::Release);
    *write(&self.outbound_hook) = hook;
  }
  fn outbound_hook(&self) -> Option<WasiHttpOutboundHook> {
    bail_if!(!self.has_outbound_hook.load(Ordering::Acquire), None);
    read(&self.outbound_hook).clone()
  }
  pub(super) fn for_plugin(&self, max_open_streams: usize) -> Self {
    Self { outbound_semaphore: Arc::new(std::sync::OnceLock::new()), max_open_streams: max_open_streams.max(1), ..self.clone() }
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
  methods! { fn outbound_semaphore(&self) -> &Arc<Semaphore> => { let max = self.max_open_streams.max(1); self.outbound_semaphore.get_or_init(|| Arc::new(Semaphore::new(max))) }; }
  fn resolve_isolated_client(&self) -> Result<Arc<Http>, ErrorCode> {
    when!(let Some((_, c)) = self.http_client_fast.get() => return Ok(Arc::clone(c)));
    let _g = lock(&self.http_client_init);
    when!(let Some((_, c)) = self.http_client_fast.get() => return Ok(Arc::clone(c)));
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
      when!(let Some(p) = child.downcast_ref::<DynPollable>() => out.insert(std::ptr::from_ref(p) as usize));
    }
  }
}
fn parent_has_exact_child<T: Send + 'static>(table: &ResourceTable, parent_rep: u32, pollable_rep: u32) -> bool {
  let_or!(Ok(target) = table.get(&Resource::<DynPollable>::new_borrow(pollable_rep)) => return false);
  table.iter_children(&Resource::<T>::new_borrow(parent_rep)).is_ok_and(|mut children| children.any(|child| child.downcast_ref::<DynPollable>().is_some_and(|p| std::ptr::eq(p, target))))
}
def_struct! { struct TrackedChildPollable { pollable_rep: u32, parent_rep: u32, has_exact_child: fn(&ResourceTable, u32, u32) -> bool } }
impl TrackedChildPollable {
  fn delete_from(&self, table: &mut ResourceTable) {
    if (self.has_exact_child)(table, self.parent_rep, self.pollable_rep) {
      let _ = delete_typed_resource::<DynPollable>(table, self.pollable_rep);
    }
  }
}
def_struct! { struct TrackedStream { rep: u32, alive: Weak<()>, is_output: bool, } }
impl TrackedStream {
  fn delete_from(&self, table: &mut ResourceTable) -> bool {
    bail_if!(self.alive.strong_count() == 0, false);
    if self.is_output { delete_typed_resource::<DynOutputStream>(table, self.rep) } else { delete_typed_resource::<DynInputStream>(table, self.rep) }
  }
  fn collect_child_pollables(&self, table: &ResourceTable, out: &mut FxHashSet<usize>) {
    bail_if!(self.alive.strong_count() == 0);
    if self.is_output {
      collect_child_pollables::<DynOutputStream>(table, self.rep, out)
    } else {
      collect_child_pollables::<DynInputStream>(table, self.rep, out)
    };
  }
}
struct TrackedTypedResource {
  rep: u32,
  delete: fn(&mut ResourceTable, u32) -> bool,
}
struct TaskEntry {
  handle: Option<tokio::task::AbortHandle>,
  permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
}
def_struct! { struct TaskSlab { entries: FxHashMap<usize, TaskEntry>, next_id: usize, active: Arc<AtomicUsize>, } }
impl TaskSlab {
  methods! { fn new(active: Arc<AtomicUsize>) -> Self => Self { entries: FxHashMap::default(), next_id: 0, active }; }
  fn reserve(&mut self, permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>) -> usize {
    let id = self.next_id;
    self.next_id = self.next_id.wrapping_add(1);
    self.entries.insert(id, TaskEntry { handle: None, permit });
    self.active.fetch_add(1, Ordering::Release);
    id
  }
  fn set_handle(&mut self, id: usize, handle: tokio::task::AbortHandle) {
    when!(let Some(entry) = self.entries.get_mut(&id) => entry.handle = Some(handle));
  }
  fn release(&mut self, id: usize) {
    when!(self.entries.remove(&id).is_some() => { let _ = self.active.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| Some(cur.saturating_sub(1))); });
  }
  fn abort_all(&mut self) {
    for (_, entry) in self.entries.drain() {
      when!(let Some(handle) = entry.handle => handle.abort());
      let _ = lock(&entry.permit).take();
    }
    self.active.store(0, Ordering::Release);
  }
}
struct TaskSlotGuard {
  slab: Arc<Mutex<TaskSlab>>,
  slot_idx: Option<usize>,
}
impl Drop for TaskSlotGuard {
  fn drop(&mut self) {
    when!(let Some(idx) = self.slot_idx.take() => lock(&self.slab).release(idx));
  }
}
def_struct! {
  pub(super) struct WasiHttpTaskTracker {
    task_slab: Arc<Mutex<TaskSlab>>, active_tasks: Arc<AtomicUsize>, child_pollables: FxHashMap<u32, TrackedChildPollable>, parent_children: FxHashMap<u32, Vec<u32>>,
    streams: FxHashMap<u32, TrackedStream>, resources: FxHashMap<u32, TrackedTypedResource>, heap_budget: HostHeapBudget,
    buffered_response: Option<Result<CapturedOutgoingResponse, CapturedResponseError>>, peak_tracked: usize, streaming_response: bool, chain_depth: u8,
  }
}
impl WasiHttpTaskTracker {
  pub(super) fn new(heap_budget: HostHeapBudget) -> Self {
    let active_tasks = Arc::new(AtomicUsize::new(0));
    Self {
      task_slab: Arc::new(Mutex::new(TaskSlab::new(Arc::clone(&active_tasks)))),
      active_tasks,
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
  methods! {
    #[inline] fn budget(&self) -> &HostHeapBudget => &self.heap_budget;
    #[inline] pub(super) fn is_active(&self) -> bool => self.streaming_response || self.buffered_response.is_some() || !self.child_pollables.is_empty() || !self.streams.is_empty() || !self.resources.is_empty() || self.active_tasks.load(Ordering::Acquire) > 0;
    #[inline] fn is_streaming_response(&self) -> bool => self.streaming_response;
    pub(super) fn peak_tracked(&self) -> usize => self.peak_tracked;
  }
  #[inline]
  pub(super) fn take_buffered_response(&mut self) -> Option<Result<CapturedOutgoingResponse, CapturedResponseError>> {
    self.buffered_response.take()
  }
  #[inline]
  fn set_streaming_response(&mut self, enabled: bool) {
    self.streaming_response = enabled;
  }
  #[inline]
  fn record_peak(&mut self) {
    self.peak_tracked = self.peak_tracked.max(self.resources.len() + self.streams.len() + self.child_pollables.len());
  }
  fn reserve_task_slot(&self, permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>) -> (usize, TaskSlotGuard) {
    let idx = lock(&self.task_slab).reserve(permit);
    (idx, TaskSlotGuard { slab: Arc::clone(&self.task_slab), slot_idx: Some(idx) })
  }
  fn bind_task_handle(&self, idx: usize, handle: tokio::task::AbortHandle) {
    lock(&self.task_slab).set_handle(idx, handle);
  }
  fn remove_rep_from_maps(&mut self, rep: u32) {
    when!(!self.child_pollables.is_empty() => self.child_pollables.remove(&rep));
    when!(!self.streams.is_empty() => self.streams.remove(&rep));
    when!(!self.resources.is_empty() => self.resources.remove(&rep));
  }
  fn push_resource<T: Send + 'static>(&mut self, table: &mut ResourceTable, val: T) -> Result<Resource<T>, wasmtime_wasi::ResourceTableError> {
    let res = table.push(val)?;
    let rep = res.rep();
    self.remove_rep_from_maps(rep);
    self.resources.insert(rep, TrackedTypedResource { rep, delete: delete_typed_resource::<T> });
    self.record_peak();
    Ok(res)
  }
  fn track_stream(&mut self, rep: u32, token: &Arc<()>, is_output: bool) {
    self.remove_rep_from_maps(rep);
    self.streams.insert(rep, TrackedStream { rep, alive: Arc::downgrade(token), is_output });
    self.record_peak();
  }
  fn track_child_pollable<P: Send + 'static>(&mut self, pollable_rep: u32, parent_rep: u32) {
    self.remove_rep_from_maps(pollable_rep);
    self.child_pollables.insert(pollable_rep, TrackedChildPollable { pollable_rep, parent_rep, has_exact_child: parent_has_exact_child::<P> });
    self.parent_children.entry(parent_rep).or_default().push(pollable_rep);
    self.record_peak();
  }
  #[inline]
  fn untrack_resource(&mut self, rep: u32) {
    self.remove_rep_from_maps(rep);
    when!(!self.parent_children.is_empty() => self.parent_children.remove(&rep));
  }
  pub(super) fn abort_all(&mut self) {
    when!(self.active_tasks.load(Ordering::Acquire) > 0 => lock(&self.task_slab).abort_all());
  }
  /// Aborts all in-flight outbound HTTP tasks and deletes only transient per-call
  /// `wasi:http` resources from `table` in topological order (child pollables -> streams -> parents),
  /// preserving persistent WASI stdio and preopen handles.
  pub(super) fn reset(&mut self, table: &mut ResourceTable) {
    self.streaming_response = false;
    self.buffered_response = None;
    let has_tasks = self.active_tasks.load(Ordering::Acquire) > 0;
    bail_if!(!has_tasks && self.child_pollables.is_empty() && self.streams.is_empty() && self.resources.is_empty());
    when!(has_tasks => self.abort_all());
    // 1. Delete tracked child pollables before parent resources in O(C).
    for (_, children) in self.parent_children.drain() {
      for child_rep in children {
        when!(let Some(entry) = self.child_pollables.remove(&child_rep) => entry.delete_from(table));
      }
    }
    for (_, entry) in self.child_pollables.drain() {
      entry.delete_from(table);
    }
    // 2. Delete tracked streams before their parent OutgoingBody/IncomingBody resources in O(S).
    let mut deferred_streams = Vec::new();
    for (_, entry) in self.streams.drain() {
      when!(entry.delete_from(table) => deferred_streams.push(entry));
    }
    // Fallback only if a guest leaked an untracked `wasi:io/streams.subscribe()` child pollable.
    if !deferred_streams.is_empty() {
      let mut child_ptrs = FxHashSet::default();
      for entry in &deferred_streams {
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
      for entry in deferred_streams {
        let _ = entry.delete_from(table);
      }
    }
    // 3. Delete all remaining tracked typed HTTP resources in a single O(R) pass.
    for (_, entry) in self.resources.drain() {
      let _ = (entry.delete)(table, entry.rep);
    }
  }
}
impl Drop for WasiHttpTaskTracker {
  fn drop(&mut self) {
    self.abort_all();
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
  fn from_vec(mut v: Vec<Vec<u8>>) -> Self {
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
#[derive(Clone, Default)]
struct FieldsTable(FxHashMap<String, FieldBucket>);
impl FieldsTable {
  #[inline]
  fn new() -> Self {
    Self(FxHashMap::default())
  }
  #[inline]
  fn with_capacity(cap: usize) -> Self {
    Self(FxHashMap::with_capacity_and_hasher(cap, FxBuildHasher::new()))
  }
  #[inline]
  fn len(&self) -> usize {
    self.0.len()
  }
  #[inline]
  fn get(&self, lower: &str) -> Option<&FieldBucket> {
    self.0.get(lower)
  }
  #[inline]
  fn contains_key(&self, lower: &str) -> bool {
    self.0.contains_key(lower)
  }
  fn remove(&mut self, lower: &str) -> Option<FieldBucket> {
    self.0.remove(lower)
  }
  fn push_value(&mut self, key: String, val: Vec<u8>, add: usize) {
    match self.0.entry(key) {
      std::collections::hash_map::Entry::Occupied(mut occ) => {
        let b = occ.get_mut();
        b.values.push(val);
        b.bytes = b.bytes.saturating_add(add);
      }
      std::collections::hash_map::Entry::Vacant(vac) => {
        vac.insert(FieldBucket { values: FieldValues::Single(val), bytes: add });
      }
    }
  }
  fn set_bucket(&mut self, key: String, bucket: FieldBucket) {
    self.0.insert(key, bucket);
  }
  fn try_for_each_ref<'a, E>(&'a self, mut f: impl FnMut(&'a str, &'a FieldBucket) -> Result<bool, E>) -> Result<(), E> {
    for (k, b) in &self.0 {
      when!(!f(k, b)? => break);
    }
    Ok(())
  }
  fn try_for_each_owned<E>(self, mut f: impl FnMut(String, FieldBucket) -> Result<(), E>) -> Result<(), E> {
    for (k, b) in self.0 {
      f(k, b)?;
    }
    Ok(())
  }
}
def_struct! { struct FieldsInner { buckets: FieldsTable, entry_count: usize, total_bytes: usize, reservation: HostHeapReservation, } }
#[inline]
fn with_lower_header_name<R>(name: &str, f: impl FnOnce(&str) -> R) -> Option<R> {
  bail_if!(name.len() > MAX_WASI_HTTP_HEADER_NAME_BYTES, None);
  bail_if!(!name.bytes().any(|b| b.is_ascii_uppercase()), Some(f(name)));
  let mut buf = [0u8; MAX_WASI_HTTP_HEADER_NAME_BYTES];
  let slice = &mut buf[..name.len()];
  slice.copy_from_slice(name.as_bytes());
  slice.make_ascii_lowercase();
  std::str::from_utf8(slice).ok().map(f)
}
fn validate_header_name(name: &str) -> Result<(), HeaderError> {
  bail_if!(name.is_empty() || name.len() > MAX_WASI_HTTP_HEADER_NAME_BYTES || !is_valid_http_token(name), Err(HeaderError::InvalidSyntax));
  bail_if!(is_forbidden_http_header(name), Err(HeaderError::Forbidden));
  Ok(())
}
fn validate_header_value(value: &[u8]) -> wasmtime::Result<Result<(), HeaderError>> {
  bail_if!(value.len() > MAX_WASI_HTTP_HEADER_VALUE_BYTES, Err(wasmtime::Error::msg("header value size limit exceeded")));
  bail_if!(!is_valid_http_field_value_bytes(value), Ok(Err(HeaderError::InvalidSyntax)));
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
  methods! { fn new(budget: &HostHeapBudget) -> Self => Self { buckets: FieldsTable::new(), entry_count: 0, total_bytes: 0, reservation: budget.empty_reservation() }; }
  fn with_capacity(cap: usize, budget: &HostHeapBudget) -> Self {
    Self { buckets: FieldsTable::with_capacity(cap), entry_count: 0, total_bytes: 0, reservation: budget.empty_reservation() }
  }
  fn push_bucket(&mut self, key: String, val: Vec<u8>, add: usize) {
    self.buckets.push_value(key, val, add);
    self.entry_count += 1;
    self.total_bytes = self.total_bytes.saturating_add(add);
  }
  fn from_entries_unchecked_immutable(entries: Vec<(String, Vec<u8>)>, budget: &HostHeapBudget) -> Self {
    let mut inner = Self::with_capacity(entries.len().min(MAX_WASI_HTTP_HEADERS), budget);
    let (mut planned_count, mut planned_bytes) = (0usize, 0usize);
    for (k, v) in &entries {
      let next_total = planned_bytes.saturating_add(k.len().saturating_add(v.len()));
      when!(planned_count >= MAX_WASI_HTTP_HEADERS || next_total > MAX_WASI_HTTP_TOTAL_HEADER_BYTES => break);
      planned_count += 1;
      planned_bytes = next_total;
    }
    let batch_reserved = inner.reservation.try_grow(planned_bytes);
    for (mut k, v) in entries.into_iter().take(planned_count) {
      let add = k.len().saturating_add(v.len());
      when!(!batch_reserved && !inner.reservation.try_grow(add) => break);
      k.make_ascii_lowercase();
      inner.push_bucket(k, v, add);
    }
    inner
  }
  fn from_reserved_entries_immutable(entries: Vec<(String, Vec<u8>)>, reservation: HostHeapReservation) -> Self {
    let mut inner = Self { buckets: FieldsTable::with_capacity(entries.len().min(MAX_WASI_HTTP_HEADERS)), entry_count: 0, total_bytes: 0, reservation };
    for (mut k, v) in entries {
      let add = k.len().saturating_add(v.len());
      k.make_ascii_lowercase();
      inner.push_bucket(k, v, add);
    }
    inner
  }
  fn check_header_limits(count: usize, total: usize) -> wasmtime::Result<()> {
    bail_if!(count > MAX_WASI_HTTP_HEADERS, Err(wasmtime::Error::msg(format!("header count exceeds limit ({MAX_WASI_HTTP_HEADERS})"))));
    bail_if!(total > MAX_WASI_HTTP_TOTAL_HEADER_BYTES, Err(wasmtime::Error::msg(format!("header section exceeds limit ({MAX_WASI_HTTP_TOTAL_HEADER_BYTES} bytes)"))));
    Ok(())
  }
  fn append_borrowed(&mut self, name: &str, value: &[u8]) -> wasmtime::Result<Result<(), HeaderError>> {
    when!(let Err(err) = validate_header_name(name) => return Ok(Err(err)));
    when!(let Err(err) = validate_header_value(value)? => return Ok(Err(err)));
    self.append_validated_lower(name.to_ascii_lowercase(), value.to_vec())
  }
  fn append_validated_lower(&mut self, lower: String, value: Vec<u8>) -> wasmtime::Result<Result<(), HeaderError>> {
    let add = lower.len().saturating_add(value.len());
    let next_total = self.total_bytes.checked_add(add).ok_or_else(|| wasmtime::Error::msg("header section size overflow"))?;
    Self::check_header_limits(self.entry_count + 1, next_total)?;
    bail_if!(!self.reservation.try_grow(add), Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR)));
    self.push_bucket(lower, value, add);
    Ok(Ok(()))
  }
  fn set_validated_lower(&mut self, lower: String, values: Vec<Vec<u8>>, added_bytes: usize) -> wasmtime::Result<Result<(), HeaderError>> {
    let (removed_count, removed_bytes) = self.buckets.get(&lower).map_or((0, 0), |b| (b.values.len(), b.bytes));
    let (next_count, next_total) = (self.entry_count.saturating_sub(removed_count).saturating_add(values.len()), self.total_bytes.saturating_sub(removed_bytes).saturating_add(added_bytes));
    Self::check_header_limits(next_count, next_total)?;
    bail_if!(!self.reservation.try_resize(next_total), Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR)));
    if values.is_empty() {
      self.buckets.remove(&lower);
    } else {
      self.buckets.set_bucket(lower, FieldBucket { values: FieldValues::from_vec(values), bytes: added_bytes });
    }
    self.entry_count = next_count;
    self.total_bytes = next_total;
    Ok(Ok(()))
  }
  fn delete_validated_lower(&mut self, lower: &str) {
    if let Some(bucket) = self.buckets.remove(lower) {
      self.entry_count = self.entry_count.saturating_sub(bucket.values.len());
      self.total_bytes = self.total_bytes.saturating_sub(bucket.bytes);
      self.reservation.shrink(bucket.bytes);
    }
  }
  methods! {
    fn get(&self, name: &str) -> Vec<Vec<u8>> => with_lower_header_name(name, |l| self.buckets.get(l).map(|b| b.values.as_slice().to_vec())).flatten().unwrap_or_default();
    fn has(&self, name: &str) -> bool => with_lower_header_name(name, |l| self.buckets.contains_key(l)).unwrap_or(false);
  }
  fn clone_exact(&self, budget: &HostHeapBudget) -> wasmtime::Result<Self> {
    let reservation = budget.try_reserve(self.total_bytes).ok_or_else(|| wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))?;
    Ok(Self { buckets: self.buckets.clone(), entry_count: self.entry_count, total_bytes: self.total_bytes, reservation })
  }
  fn for_each_valid_entry<'a, E>(&'a self, sanitize: bool, mut visit: impl FnMut(&'a str, &'a [u8]) -> Result<bool, E>) -> Result<(), E> {
    self.buckets.try_for_each_ref(|k, bucket| {
      when!(sanitize && validate_header_name(k).is_err() => return Ok(true));
      for v in bucket.values.as_slice() {
        when!(sanitize && !is_valid_header_value_within_limit(v) => continue);
        bail_if!(!visit(k, v)?, Ok(false));
      }
      Ok(true)
    })
  }
  fn clone_sanitized(&self, budget: &HostHeapBudget) -> wasmtime::Result<Self> {
    let mut out = Self::with_capacity(self.buckets.len().min(MAX_WASI_HTTP_HEADERS), budget);
    self.for_each_valid_entry(true, |k, v| {
      bail_if!(out.entry_count >= MAX_WASI_HTTP_HEADERS, Ok(false));
      let add = k.len().saturating_add(v.len());
      when!(out.total_bytes.checked_add(add).is_none_or(|n| n > MAX_WASI_HTTP_TOTAL_HEADER_BYTES) => return Ok(true));
      bail_if!(!out.reservation.try_grow(add), Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR)));
      out.push_bucket(k.to_owned(), v.to_vec(), add);
      Ok(true)
    })?;
    Ok(out)
  }
  fn into_entries(self, already_sanitized: bool) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::with_capacity(self.entry_count);
    let _ = self.buckets.try_for_each_owned::<()>(|k, bucket| {
      when!(!already_sanitized && validate_header_name(&k).is_err() => return Ok(()));
      match bucket.values {
        FieldValues::Single(v) => when!(already_sanitized || is_valid_header_value_within_limit(&v) => out.push((k, v))),
        FieldValues::Multi(vals) => {
          let (mut key, mut it) = (Some(k), vals.into_iter().peekable());
          while let Some(v) = it.next() {
            when!(!already_sanitized && !is_valid_header_value_within_limit(&v) => continue);
            let k_owned = if it.peek().is_some() { key.clone() } else { key.take() };
            when!(let Some(k_owned) = k_owned => out.push((k_owned, v)));
          }
        }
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
}
enum FieldsStorage {
  Owned(FieldsInner),
  Shared(Arc<FieldsInner>),
}
def_struct! { pub struct WasiHttpFields { storage: FieldsStorage, mutable: bool, sanitized: bool, } }
impl WasiHttpFields {
  methods! { fn new_mutable(budget: &HostHeapBudget) -> Self => Self::from_sanitized_owned(FieldsInner::new(budget)); }
  methods! { fn from_sanitized_owned(inner: FieldsInner) -> Self => Self { storage: FieldsStorage::Owned(inner), mutable: true, sanitized: true }; }
  fn from_immutable_entries(entries: Vec<(String, Vec<u8>)>, budget: &HostHeapBudget) -> Self {
    Self { storage: FieldsStorage::Owned(FieldsInner::from_entries_unchecked_immutable(entries, budget)), mutable: false, sanitized: false }
  }
  fn from_reserved_immutable_entries(entries: Vec<(String, Vec<u8>)>, reservation: HostHeapReservation) -> Self {
    Self { storage: FieldsStorage::Owned(FieldsInner::from_reserved_entries_immutable(entries, reservation)), mutable: false, sanitized: false }
  }
  methods! {
    fn inner(&self) -> &FieldsInner => match &self.storage { FieldsStorage::Owned(i) => i, FieldsStorage::Shared(a) => a };
    fn clone_mutable(&self, budget: &HostHeapBudget) -> wasmtime::Result<Self> => Ok(Self::from_sanitized_owned(if self.sanitized { self.inner().clone_exact(budget)? } else { self.inner().clone_sanitized(budget)? }));
    fn into_owned_mutable(self, budget: &HostHeapBudget) -> wasmtime::Result<Self> => match self.storage { FieldsStorage::Owned(i) if self.sanitized => Ok(Self::from_sanitized_owned(i)), _ => self.clone_mutable(budget) };
    fn snapshot(&self) -> Vec<(String, Vec<u8>)> => self.inner().snapshot_entries(false);
  }
  fn share_immutable(&mut self, budget: &HostHeapBudget) -> Self {
    let arc = match &mut self.storage {
      FieldsStorage::Shared(arc) => Arc::clone(arc),
      FieldsStorage::Owned(inner) => {
        let taken = std::mem::replace(inner, FieldsInner::new(budget));
        let arc = Arc::new(taken);
        self.storage = FieldsStorage::Shared(Arc::clone(&arc));
        self.mutable = false;
        arc
      }
    };
    Self { storage: FieldsStorage::Shared(arc), mutable: false, sanitized: self.sanitized }
  }
  fn into_sanitized_entries(self, budget: &HostHeapBudget) -> wasmtime::Result<ReservedHeaderEntries> {
    let owned_or_arc = match self.storage {
      FieldsStorage::Owned(inner) => Ok(inner),
      FieldsStorage::Shared(arc) => Arc::try_unwrap(arc),
    };
    match owned_or_arc {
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
def_struct! {
  pub(super) struct BodyChannel {
    kind: BodyChannelKind, transport: BodyChannelTransport, reservation: HostHeapReservation, bytes_written: usize, max_bytes: Option<usize>, finished: bool, aborted: bool, overflowed: bool,
    disallow_trailers: bool, trailers: Option<(Vec<(String, Vec<u8>)>, HostHeapReservation)>, trailers_tx: Option<oneshot::Sender<Result<Option<Vec<(String, Vec<u8>)>>, ErrorCode>>>,
  }
}
impl BodyChannel {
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
  fn attach_trailers_receiver(&mut self) -> WasiHttpTrailersReceiver {
    let (tx, rx) = oneshot::channel();
    if self.finished {
      let outcome = if self.overflowed { Err(body_size_error(self.kind, self.max_bytes)) } else { Ok(self.trailers.as_ref().map(|(t, _)| t.clone())) };
      let _ = tx.send(outcome);
    } else if self.aborted {
      let _ = tx.send(Err(self.kind.aborted_err()));
    } else {
      self.trailers_tx = Some(tx);
    }
    rx
  }
  fn notify_trailers(&mut self, outcome: TrailersOutcome) {
    when!(let Some(tx) = self.trailers_tx.take() => { let _ = tx.send(outcome); });
  }
  fn fail_and_close(&mut self, abort: bool, err_code: ErrorCode, msg: String) {
    when!(abort => self.aborted = true);
    self.notify_trailers(Err(err_code));
    self.close_transport(Some(HttpError::config_error(msg)));
  }
  fn new_streaming(kind: BodyChannelKind, max_bytes: Option<usize>, capacity: usize, budget: &HostHeapBudget) -> Arc<Mutex<Self>> {
    Self::new(kind, max_bytes, BodyChannelTransport::Streaming { queue: VecDeque::with_capacity(capacity), capacity, receiver_dropped: false, reader_waker: None, writer_waker: None }, budget)
  }
  fn new_buffered(kind: BodyChannelKind, max_bytes: Option<usize>, budget: &HostHeapBudget) -> Arc<Mutex<Self>> {
    Self::new(kind, max_bytes, BodyChannelTransport::Buffered(Vec::new()), budget)
  }
  methods! { fn is_streaming(&self) -> bool => matches!(self.transport, BodyChannelTransport::Streaming { .. }); }
  fn take_buffered_bytes(&mut self) -> (Vec<u8>, HostHeapReservation) {
    let out = match &mut self.transport {
      BodyChannelTransport::Buffered(buf) => std::mem::take(buf),
      BodyChannelTransport::Streaming { .. } => Vec::new(),
    };
    let reservation = self.reservation.take();
    (out, reservation)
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
        when!(let Some(err) = err => queue.push_back(Err(err)));
        for w in [reader_waker.take(), writer_waker.take()].into_iter().flatten() {
          w.wake();
        }
      }
    }
  }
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
def_struct! { struct BoundedWasiInputStream { data: Bytes, offset: usize, _token: Arc<()>, } }
impl InputStream for BoundedWasiInputStream {
  fn read(&mut self, size: usize) -> StreamResult<Bytes> {
    bail_if!(self.offset >= self.data.len(), Err(StreamError::Closed));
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
def_struct! {
  struct StreamingBodyInner {
    kind: BodyChannelKind, stream: BoxByteStream, cancel_body: Option<ResponseBody>, max_bytes: usize, between_bytes_timeout: Duration, overflowed: Option<Arc<AtomicBool>>,
    _permit: Option<Arc<Mutex<Option<OwnedSemaphorePermit>>>>,
  }
}
impl StreamingBodyInner {
  methods! { fn cancel_and_release(&mut self) => { when!(let Some(cancel) = &self.cancel_body => cancel.cancel()); self.release_permit(); }; }
  methods! { fn release_permit(&mut self) => if let Some(permit) = &self._permit { let _ = lock(permit).take(); }; }
}
impl Drop for StreamingBodyInner {
  fn drop(&mut self) {
    self.cancel_and_release();
  }
}
def_struct! { struct StreamingWasiInputStream { inner: StreamingBodyInner, pending: Bytes, bytes_read: usize, eof: bool, error: Option<ErrorCode>, _token: Arc<()>, } }
impl StreamingWasiInputStream {
  methods! { fn fail(&mut self, code: ErrorCode) => { self.error = Some(code); self.inner.cancel_and_release(); }; }
}
impl Pollable for StreamingWasiInputStream {
  fn ready<'life0, 'async_trait>(&'life0 mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
  where
    'life0: 'async_trait,
    Self: 'async_trait,
  {
    Box::pin(async move {
      bail_if!(!self.pending.is_empty() || self.eof || self.error.is_some());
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
            when!(empty_chunks >= MAX_CONSECUTIVE_EMPTY_CHUNKS => return self.fail(ErrorCode::HttpProtocolError));
          }
          Ok(Some(Ok(chunk))) => {
            let Some(next) = self.bytes_read.checked_add(chunk.len()).filter(|&n| n <= self.inner.max_bytes) else {
              when!(let Some(flag) = &self.inner.overflowed => flag.store(true, Ordering::Release));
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
    })
  }
}
impl InputStream for StreamingWasiInputStream {
  fn read(&mut self, size: usize) -> StreamResult<Bytes> {
    when!(let Some(ref code) = self.error => return Err(stream_error_from_code(code.clone())));
    if !self.pending.is_empty() {
      let take = size.min(self.pending.len());
      return Ok(self.pending.split_to(take));
    }
    if self.eof { Err(StreamError::Closed) } else { Ok(Bytes::new()) }
  }
}
fn check_body_sink_open(finished: bool, aborted: bool, overflowed: bool, kind: BodyChannelKind, max_bytes: Option<usize>) -> StreamResult<()> {
  bail_if!(finished || aborted, Err(StreamError::Closed));
  bail_if!(overflowed, Err(stream_error_from_code(body_size_error(kind, max_bytes))));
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
def_struct! { struct BoundedWasiOutputStream { channel: Arc<Mutex<BodyChannel>>, _token: Arc<()>, } }
impl BoundedWasiOutputStream {
  methods! { fn check_open(&self) -> StreamResult<()> => { let g = lock(&self.channel); check_body_sink_open(g.finished, g.aborted, g.overflowed, g.kind, g.max_bytes) }; }
}
impl Pollable for BoundedWasiOutputStream {
  fn ready<'life0, 'async_trait>(&'life0 mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
  where
    'life0: 'async_trait,
    Self: 'async_trait,
  {
    let channel = Arc::clone(&self.channel);
    Box::pin(std::future::poll_fn(move |cx| {
      let mut g = lock(&channel);
      bail_if!(g.finished || g.aborted || g.overflowed, Poll::Ready(()));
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
  }
}
impl OutputStream for BoundedWasiOutputStream {
  fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
    bail_if!(
      bytes.len() > WASI_HTTP_WRITE_CHUNK_LIMIT,
      Err(StreamError::Trap(wasmtime::Error::msg(format!("write chunk ({} bytes) exceeds per-chunk limit ({WASI_HTTP_WRITE_CHUNK_LIMIT} bytes)", bytes.len()))))
    );
    let mut g = lock(&self.channel);
    let (kind, max_bytes) = (g.kind, g.max_bytes);
    check_body_sink_open(g.finished, g.aborted, g.overflowed, kind, max_bytes)?;
    let next = if let Some(max) = max_bytes {
      let cur = g.bytes_written;
      match check_body_sink_advance(cur, bytes.len(), max, &mut g.overflowed, kind) {
        Ok(next) => next,
        Err(err) => {
          g.close_transport(Some(HttpError::config_error(format!("HTTP {} body exceeds maximum allowed ({max} bytes)", kind.label()))));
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
          bail_if!(!g.reservation.try_grow(bytes.len()), Err(abort_budget(&mut g)));
          when!(let BodyChannelTransport::Buffered(buf) = &mut g.transport => buf.extend_from_slice(&bytes));
        }
        BodyChannelTransport::Streaming { .. } => {
          let Some(chunk_reservation) = g.reservation.budget().try_reserve(bytes.len()) else { return Err(abort_budget(&mut g)) };
          let chunk = BudgetedChunk { bytes, _reservation: chunk_reservation };
          if let BodyChannelTransport::Streaming { queue, capacity, receiver_dropped, reader_waker, .. } = &mut g.transport {
            bail_if!(*receiver_dropped, Err(StreamError::Closed));
            bail_if!(queue.len() >= *capacity, Err(StreamError::Trap(wasmtime::Error::msg("write exceeds check-write budget"))));
            queue.push_back(Ok(chunk));
            wake_reader = reader_waker.take();
          }
        }
      }
    }
    g.bytes_written = next;
    drop(g);
    when!(let Some(w) = wake_reader => w.wake());
    Ok(())
  }
  methods! { fn flush(&mut self) -> StreamResult<()> => self.check_open(); }
  fn check_write(&mut self) -> StreamResult<usize> {
    let g = lock(&self.channel);
    check_body_sink_open(g.finished, g.aborted, g.overflowed, g.kind, g.max_bytes)?;
    match &g.transport {
      BodyChannelTransport::Buffered(_) => Ok(WASI_HTTP_WRITE_CHUNK_LIMIT),
      BodyChannelTransport::Streaming { queue, capacity, receiver_dropped, .. } => {
        if *receiver_dropped {
          Err(StreamError::Closed)
        } else if queue.len() < *capacity {
          Ok(WASI_HTTP_WRITE_CHUNK_LIMIT)
        } else {
          Ok(0)
        }
      }
    }
  }
}
enum IncomingBodySource {
  Buffered(Bytes),
  Streaming(StreamingBodyInner),
}
type TrailersOutcome = Result<Option<Vec<(String, Vec<u8>)>>, ErrorCode>;
enum FutureTrailersState {
  Pending(WasiHttpTrailersReceiver),
  Ready(TrailersOutcome),
  Taken,
}
def_struct! { pub struct WasiHttpIncomingBody { source: Option<IncomingBodySource>, trailers: Option<WasiHttpTrailersReceiver> } }
def_struct! { pub struct WasiHttpFutureTrailers { state: FutureTrailersState, budget: HostHeapBudget } }
impl_ready_pollable!(BoundedWasiInputStream);
impl Pollable for WasiHttpFutureTrailers {
  fn ready<'life0, 'async_trait>(&'life0 mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
  where
    'life0: 'async_trait,
    Self: 'async_trait,
  {
    Box::pin(async move {
      if let FutureTrailersState::Pending(rx) = &mut self.state {
        let res = match rx.await {
          Ok(res) => res,
          Err(_) => Ok(None),
        };
        self.state = FutureTrailersState::Ready(res);
      }
    })
  }
}
def_struct! { pub struct WasiHttpOutgoingBody { channel: Arc<Mutex<BodyChannel>>, stream_taken: bool, finished: bool, } }
impl Drop for WasiHttpOutgoingBody {
  fn drop(&mut self) {
    bail_if!(self.finished);
    let mut g = lock(&self.channel);
    if !g.finished {
      let (kind, err_code) = (g.kind.label(), g.kind.aborted_err());
      g.fail_and_close(true, err_code, format!("outgoing {kind} body dropped before finish"));
    }
  }
}
def_struct! {
  pub struct WasiHttpIncomingRequest {
    method: Method, path_with_query: Option<String>, scheme: Option<Scheme>, authority: Option<String>, headers: WasiHttpFields, body: Option<WasiHttpIncomingBody>,
  }
}
def_struct! {
  pub struct WasiHttpOutgoingRequest {
    method: Method, path_with_query: Option<String>, scheme: Option<Scheme>, authority: Option<String>, string_reservation: HostHeapReservation, headers: WasiHttpFields,
    body_channel: Option<Arc<Mutex<BodyChannel>>>, body_taken: bool,
  }
}
methods! {
  fn method_other_len(m: &Method) -> usize => match m { Method::Other(s) => s.len(), _ => 0 };
  fn scheme_other_len(s: &Option<Scheme>) -> usize => match s { Some(Scheme::Other(s)) => s.len(), _ => 0 };
}
impl WasiHttpOutgoingRequest {
  fn tracked_string_bytes(&self) -> usize {
    method_other_len(&self.method) + self.path_with_query.as_ref().map_or(0, String::len) + scheme_other_len(&self.scheme) + self.authority.as_ref().map_or(0, String::len)
  }
  fn update_string_budget(&mut self, old_len: usize, new_len: usize) -> wasmtime::Result<()> {
    let next = self.tracked_string_bytes().saturating_sub(old_len).saturating_add(new_len);
    bail_if!(!self.string_reservation.try_resize(next), Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR)));
    Ok(())
  }
  fn apply_method(&mut self, owned: Method) -> wasmtime::Result<()> {
    self.update_string_budget(method_other_len(&self.method), method_other_len(&owned))?;
    self.method = owned;
    Ok(())
  }
  fn apply_path_with_query(&mut self, owned: Option<String>) -> wasmtime::Result<()> {
    self.update_string_budget(self.path_with_query.as_ref().map_or(0, String::len), owned.as_ref().map_or(0, String::len))?;
    self.path_with_query = owned;
    Ok(())
  }
  fn apply_scheme(&mut self, owned: Option<Scheme>) -> wasmtime::Result<()> {
    self.update_string_budget(scheme_other_len(&self.scheme), scheme_other_len(&owned))?;
    self.scheme = owned;
    Ok(())
  }
  fn apply_authority(&mut self, owned: Option<String>) -> wasmtime::Result<()> {
    self.update_string_budget(self.authority.as_ref().map_or(0, String::len), owned.as_ref().map_or(0, String::len))?;
    self.authority = owned;
    Ok(())
  }
}
def_struct! { #[derive(Default)] pub struct WasiHttpRequestOptions { connect_timeout: Option<u64>, first_byte_timeout: Option<u64>, between_bytes_timeout: Option<u64>, } }
def_struct! {
  pub(super) struct CapturedOutgoingResponse {
    status: u16, headers: Vec<(String, Vec<u8>)>, _headers_reservation: HostHeapReservation, channel: Arc<Mutex<BodyChannel>>, body_taken: bool, streaming: bool,
  }
}
pub(super) struct CapturedResponseError {
  pub(super) message: String,
  pub(super) is_incomplete: bool,
  _reservation: HostHeapReservation,
}
pub(super) struct StreamingOutparamSlot {
  slot: Arc<Mutex<Option<Result<CapturedOutgoingResponse, CapturedResponseError>>>>,
}
impl StreamingOutparamSlot {
  methods! { fn new() -> Self => Self { slot: Arc::new(Mutex::new(None)) }; }
  methods! { fn clone_handle(&self) -> Self => Self { slot: Arc::clone(&self.slot) }; }
  fn set(&self, val: Result<CapturedOutgoingResponse, CapturedResponseError>) {
    *lock(&self.slot) = Some(val);
  }
  methods! { pub(super) fn take(&self) -> Option<Result<CapturedOutgoingResponse, CapturedResponseError>> => lock(&self.slot).take(); }
}
def_struct! { pub struct WasiHttpOutgoingResponse { status_code: u16, headers: WasiHttpFields, channel: Arc<Mutex<BodyChannel>>, body_taken: bool, } }
enum ResponseOutparamTarget {
  Buffered,
  Streaming(StreamingOutparamSlot),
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
def_struct! { struct IncomingResponseData { status: u16, headers: Vec<(String, Vec<u8>)>, headers_reservation: HostHeapReservation, body: StreamingBodyInner, trailers: Option<WasiHttpTrailersReceiver>, } }
def_struct! { pub struct WasiHttpIncomingResponse { status: u16, headers: WasiHttpFields, body: Option<WasiHttpIncomingBody>, } }
def_struct! {
  pub struct WasiHttpFutureIncomingResponse {
    rx: Option<oneshot::Receiver<Result<IncomingResponseData, ErrorCode>>>, ready_result: Option<Result<IncomingResponseData, ErrorCode>>, abort_handle: Option<tokio::task::AbortHandle>,
    permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>, taken: bool,
  }
}
impl Drop for WasiHttpFutureIncomingResponse {
  fn drop(&mut self) {
    if !self.taken {
      when!(let Some(handle) = self.abort_handle.take() => handle.abort());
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
      bail_if!(self.ready_result.is_some() || self.taken);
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
      bail_if!(s.len() > MAX_WASI_HTTP_METHOD_BYTES || !is_valid_http_token(s) || s.eq_ignore_ascii_case("CONNECT") || s.eq_ignore_ascii_case("TRACE"), Err(ErrorCode::HttpRequestMethodInvalid));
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
fn map_policy_error(err: UrlPolicyError) -> ErrorCode {
  match err {
    UrlPolicyError::InvalidScheme { .. } | UrlPolicyError::UserinfoNotAllowed { .. } | UrlPolicyError::MissingHost { .. } => ErrorCode::HttpRequestUriInvalid,
    UrlPolicyError::HostDenied(_) | UrlPolicyError::BlockedAddress { .. } => ErrorCode::HttpRequestDenied,
  }
}
pub(super) type BufferedIncomingRequestHandles = (Resource<WasiHttpIncomingRequest>, Resource<WasiHttpResponseOutparam>);
pub(super) type IncomingRequestHandles = (Resource<WasiHttpIncomingRequest>, Resource<WasiHttpResponseOutparam>, StreamingOutparamSlot);
fn build_incoming_request(
  method: &str, path_with_query: Option<String>, scheme: Option<&str>, authority: Option<String>, headers: Vec<(String, Vec<u8>)>, budget: &HostHeapBudget, body: WasiHttpIncomingBody,
) -> WasiHttpIncomingRequest {
  WasiHttpIncomingRequest {
    method: method_from_str(method),
    path_with_query,
    scheme: scheme.map(scheme_from_str),
    authority,
    headers: WasiHttpFields::from_immutable_entries(headers, budget),
    body: Some(body),
  }
}
pub(super) fn push_incoming_request_and_outparam(state: &mut WasmStoreState, req: WasiHttpIncomingRequestData) -> Result<BufferedIncomingRequestHandles, wasmtime::Error> {
  state.wasi_http_tasks.set_streaming_response(false);
  state.wasi_http_tasks.buffered_response = None;
  state.wasi_http_tasks.chain_depth = current_http_chain_depth();
  let budget = state.wasi_http_tasks.budget().clone();
  let body = WasiHttpIncomingBody { source: Some(IncomingBodySource::Buffered(Bytes::from(req.body))), trailers: None };
  let incoming = build_incoming_request(&req.method, req.path_with_query, req.scheme.as_deref(), req.authority, req.headers, &budget, body);
  Ok((state.push_http(incoming)?, state.push_http(WasiHttpResponseOutparam { target: Some(ResponseOutparamTarget::Buffered) })?))
}
pub(super) fn push_streaming_incoming_request_and_outparam(
  state: &mut WasmStoreState, req: WasiHttpStreamingIncomingRequest, effective_max_body_bytes: usize, inbound_overflowed: Arc<AtomicBool>,
) -> Result<IncomingRequestHandles, wasmtime::Error> {
  state.wasi_http_tasks.set_streaming_response(true);
  state.wasi_http_tasks.buffered_response = None;
  state.wasi_http_tasks.chain_depth = current_http_chain_depth();
  let budget = state.wasi_http_tasks.budget().clone();
  let source = IncomingBodySource::Streaming(StreamingBodyInner {
    kind: BodyChannelKind::Request,
    stream: req.body,
    cancel_body: None,
    max_bytes: effective_max_body_bytes,
    between_bytes_timeout: req.between_bytes_timeout.unwrap_or(DEFAULT_WASI_HTTP_INBOUND_BETWEEN_BYTES_TIMEOUT),
    overflowed: Some(inbound_overflowed),
    _permit: None,
  });
  let body = WasiHttpIncomingBody { source: Some(source), trailers: req.trailers };
  let (incoming, slot) = (build_incoming_request(&req.method, req.path_with_query, req.scheme.as_deref(), req.authority, req.headers, &budget, body), StreamingOutparamSlot::new());
  Ok((state.push_http(incoming)?, state.push_http(WasiHttpResponseOutparam { target: Some(ResponseOutparamTarget::Streaming(slot.clone_handle())) })?, slot))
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
}
macro_rules! wasi_http_drop {
  ($ty:ty) => {
    methods! { fn drop(&mut self, rep: Resource<$ty>) -> wasmtime::Result<()> => { let _ = self.delete_http(rep)?; Ok(()) }; }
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
      let budget = self.wasi_http_tasks.budget().clone();
      let h = self.wasi_table.get_mut(&self_)?.headers.share_immutable(&budget);
      self.push_http(h)
    }
  };
  (consume $ty:ty) => {
    fn consume(&mut self, self_: Resource<$ty>) -> wasmtime::Result<Result<Resource<WasiHttpIncomingBody>, ()>> {
      let_or!(Some(body) = self.wasi_table.get_mut(&self_)?.body.take() => return Ok(Err(())));
      Ok(Ok(self.push_http(body)?))
    }
  };
}
pub(super) fn finalize_captured_response(captured: CapturedOutgoingResponse) -> Result<WasiHttpOutgoingResponseData, String> {
  let CapturedOutgoingResponse { status, headers, _headers_reservation, channel, body_taken, streaming } = captured;
  bail_if!(streaming, Err("internal error: expected buffered wasi:http response".to_owned()));
  let mut g = lock(&channel);
  bail_if!(g.overflowed, Err(format!("wasi:http response body exceeded maximum allowed ({} bytes)", g.max_bytes.unwrap_or(0))));
  bail_if!(g.aborted || (body_taken && !g.finished), Err("wasi:http response body dropped before finish (http-response-incomplete)".to_owned()));
  let (trailers, (body, _body_reservation)) = (g.trailers.take().map(|(t, _)| t), g.take_buffered_bytes());
  Ok(WasiHttpOutgoingResponseData { status, headers, body, trailers })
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
  methods! { fn drop(&mut self) => if let Some(tx) = self.0.take() { let _ = tx.send(()); }; }
}
def_struct! { struct BodyChannelStream { prefix: Option<BudgetedChunk>, channel: Arc<Mutex<BodyChannel>>, kind: &'static str, cancel_guard: Option<ClientCancelGuard>, done: bool, } }
impl futures_util::Stream for BodyChannelStream {
  type Item = Result<Bytes, HttpError>;
  fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
    bail_if!(self.done, Poll::Ready(None));
    when!(let Some(chunk) = self.prefix.take() => return Poll::Ready(Some(Ok(chunk.bytes))));
    let mut g = lock(&self.channel);
    if let BodyChannelTransport::Streaming { queue, writer_waker, .. } = &mut g.transport
      && let Some(item) = queue.pop_front()
    {
      let wake_writer = writer_waker.take();
      drop(g);
      when!(let Some(w) = wake_writer => w.wake());
      let is_err = item.is_err();
      when!(is_err => { self.done = true; when!(let Some(guard) = self.cancel_guard.as_mut() => guard.disarm()); });
      return Poll::Ready(Some(item.map(|c| c.bytes)));
    }
    let (overflowed, aborted, finished, max) = (g.overflowed, g.aborted, g.finished, g.max_bytes);
    if overflowed || aborted || finished {
      drop(g);
      self.done = true;
      when!(let Some(guard) = self.cancel_guard.as_mut() => guard.disarm());
      return if overflowed {
        let msg = match max {
          Some(m) => format!("HTTP {} body exceeds maximum allowed ({m} bytes)", self.kind),
          None => format!("HTTP {} body size limit exceeded", self.kind),
        };
        Poll::Ready(Some(Err(HttpError::config_error(msg))))
      } else if aborted || !finished {
        Poll::Ready(Some(Err(HttpError::config_error(format!("outgoing {} body dropped before finish", self.kind)))))
      } else {
        Poll::Ready(None)
      };
    }
    when!(let BodyChannelTransport::Streaming { reader_waker, .. } = &mut g.transport => *reader_waker = Some(cx.waker().clone()));
    Poll::Pending
  }
}
impl Drop for BodyChannelStream {
  fn drop(&mut self) {
    let wake_writer = {
      let mut g = lock(&self.channel);
      if let BodyChannelTransport::Streaming { receiver_dropped, writer_waker, reader_waker, .. } = &mut g.transport {
        *receiver_dropped = true;
        *reader_waker = None;
        writer_waker.take()
      } else {
        None
      }
    };
    when!(let Some(w) = wake_writer => w.wake());
  }
}
fn body_channel_stream(prefix: Option<BudgetedChunk>, channel: Arc<Mutex<BodyChannel>>, kind: &'static str, cancel_guard: Option<ClientCancelGuard>) -> BodyChannelStream {
  BodyChannelStream { prefix, channel, kind, cancel_guard, done: false }
}
pub(super) fn into_streaming_response(captured: CapturedOutgoingResponse, cancel_guard: Option<ClientCancelGuard>) -> Result<WasiHttpStreamingOutgoingResponse, String> {
  let CapturedOutgoingResponse { status, headers, _headers_reservation, channel, streaming, .. } = captured;
  bail_if!(!streaming, Err("internal error: expected streaming wasi:http response".to_owned()));
  let body: BoxByteStream = Box::pin(body_channel_stream(None, Arc::clone(&channel), "response", cancel_guard));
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
      when!(let Err(err) = charge_host_call(&mut store, concat!($iface, ".", $wit))? => return Err(wasmtime::Error::msg(err)));
      Ok((<WasmStoreState as $tr>::$meth(store.data_mut(), $($arg),*)?,))
    })?;
  };
  (@one $inst:expr, $iface:literal, void_trap, $wit:literal, $tr:ident, $meth:ident, ($($arg:ident : $ty:ty),*)) => {
    $inst.func_wrap($wit, |mut store, ($($arg,)*): ($($ty,)*)| {
      when!(let Err(err) = charge_host_call(&mut store, concat!($iface, ".", $wit))? => return Err(wasmtime::Error::msg(err)));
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
macro_rules! wasi_http_methods {
  ($inst:expr, $iface:literal, $res:literal, $tr:ident, $rty:ty; $($wit:literal => $meth:ident ($($arg:ident : $ty:ty),*)),+ $(,)?) => {
    $($inst.func_wrap(concat!("[method]", $res, ".", $wit), |mut store, (self_, $($arg,)*): (Resource<$rty>, $($ty,)*)| {
      when!(let Err(err) = charge_host_call(&mut store, concat!($iface, ".[method]", $res, ".", $wit))? => return Err(wasmtime::Error::msg(err)));
      Ok((<WasmStoreState as $tr>::$meth(store.data_mut(), self_ $(, $arg)*)?,))
    })?;)+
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
    let handle = instance.get_typed_func::<(Resource<WasiHttpIncomingRequest>, Resource<WasiHttpResponseOutparam>), ()>(&mut *store, &self.handle_index)?;
    Ok(WasiHttpProxy { handle })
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
struct BoundedErrorSink {
  buf: String,
  cap: usize,
}
impl BoundedErrorSink {
  fn new(cap: usize) -> Self {
    Self { buf: String::new(), cap }
  }
  #[inline]
  fn remaining(&self) -> usize {
    self.cap.saturating_sub(self.buf.len())
  }
  fn write_opt_wasm_str(&mut self, store: &wasmtime::StoreContextMut<'_, WasmStoreState>, val: &Option<WasmStr>) -> wasmtime::Result<()> {
    match val {
      None => {
        let _ = self.write_str("None");
      }
      Some(ws) => {
        let _ = self.write_str("Some(");
        let rem = self.remaining();
        if rem > 0 {
          let s = ws.to_str(store)?;
          let bounded = &s[..s.floor_char_boundary(rem)];
          let _ = write!(self, "{bounded:?}");
        }
        let _ = self.write_str(")");
      }
    }
    Ok(())
  }
  fn write_field_size_payload(&mut self, store: &wasmtime::StoreContextMut<'_, WasmStoreState>, p: &BorrowedFieldSizePayload) -> wasmtime::Result<()> {
    let _ = self.write_str("FieldSizePayload { field_name: ");
    self.write_opt_wasm_str(store, &p.field_name)?;
    let _ = write!(self, ", field_size: {:?} }}", p.field_size);
    Ok(())
  }
}
impl fmt::Write for BoundedErrorSink {
  fn write_str(&mut self, s: &str) -> fmt::Result {
    let rem = self.remaining();
    if rem == 0 {
      return Ok(());
    }
    let end = if s.len() <= rem { s.len() } else { s.floor_char_boundary(rem) };
    if end > 0 {
      self.buf.push_str(&s[..end]);
    }
    Ok(())
  }
}
impl BorrowedErrorCode {
  fn format_bounded(&self, store: &wasmtime::StoreContextMut<'_, WasmStoreState>) -> wasmtime::Result<String> {
    let mut sink = BoundedErrorSink::new(MAX_GUEST_ERROR_BYTES);
    let _ = sink.write_str("wasi:http response error: ");
    match self {
      Self::DnsTimeout => {
        let _ = sink.write_str("DnsTimeout");
      }
      Self::DnsError(p) => {
        let _ = sink.write_str("DnsError(DnsErrorPayload { rcode: ");
        sink.write_opt_wasm_str(store, &p.rcode)?;
        let _ = write!(sink, ", info_code: {:?} }})", p.info_code);
      }
      Self::DestinationNotFound => {
        let _ = sink.write_str("DestinationNotFound");
      }
      Self::DestinationUnavailable => {
        let _ = sink.write_str("DestinationUnavailable");
      }
      Self::DestinationIpProhibited => {
        let _ = sink.write_str("DestinationIpProhibited");
      }
      Self::DestinationIpUnroutable => {
        let _ = sink.write_str("DestinationIpUnroutable");
      }
      Self::ConnectionRefused => {
        let _ = sink.write_str("ConnectionRefused");
      }
      Self::ConnectionTerminated => {
        let _ = sink.write_str("ConnectionTerminated");
      }
      Self::ConnectionTimeout => {
        let _ = sink.write_str("ConnectionTimeout");
      }
      Self::ConnectionReadTimeout => {
        let _ = sink.write_str("ConnectionReadTimeout");
      }
      Self::ConnectionWriteTimeout => {
        let _ = sink.write_str("ConnectionWriteTimeout");
      }
      Self::ConnectionLimitReached => {
        let _ = sink.write_str("ConnectionLimitReached");
      }
      Self::TlsProtocolError => {
        let _ = sink.write_str("TlsProtocolError");
      }
      Self::TlsCertificateError => {
        let _ = sink.write_str("TlsCertificateError");
      }
      Self::TlsAlertReceived(p) => {
        let _ = write!(sink, "TlsAlertReceived(TlsAlertReceivedPayload {{ alert_id: {:?}, alert_message: ", p.alert_id);
        sink.write_opt_wasm_str(store, &p.alert_message)?;
        let _ = sink.write_str(" })");
      }
      Self::HttpRequestDenied => {
        let _ = sink.write_str("HttpRequestDenied");
      }
      Self::HttpRequestLengthRequired => {
        let _ = sink.write_str("HttpRequestLengthRequired");
      }
      Self::HttpRequestBodySize(v) => {
        let _ = write!(sink, "HttpRequestBodySize({v:?})");
      }
      Self::HttpRequestMethodInvalid => {
        let _ = sink.write_str("HttpRequestMethodInvalid");
      }
      Self::HttpRequestUriInvalid => {
        let _ = sink.write_str("HttpRequestUriInvalid");
      }
      Self::HttpRequestUriTooLong => {
        let _ = sink.write_str("HttpRequestUriTooLong");
      }
      Self::HttpRequestHeaderSectionSize(v) => {
        let _ = write!(sink, "HttpRequestHeaderSectionSize({v:?})");
      }
      Self::HttpRequestHeaderSize(opt) => match opt {
        None => {
          let _ = sink.write_str("HttpRequestHeaderSize(None)");
        }
        Some(p) => {
          let _ = sink.write_str("HttpRequestHeaderSize(Some(");
          sink.write_field_size_payload(store, p)?;
          let _ = sink.write_str("))");
        }
      },
      Self::HttpRequestTrailerSectionSize(v) => {
        let _ = write!(sink, "HttpRequestTrailerSectionSize({v:?})");
      }
      Self::HttpRequestTrailerSize(p) => {
        let _ = sink.write_str("HttpRequestTrailerSize(");
        sink.write_field_size_payload(store, p)?;
        let _ = sink.write_str(")");
      }
      Self::HttpResponseIncomplete => {
        let _ = sink.write_str("HttpResponseIncomplete");
      }
      Self::HttpResponseHeaderSectionSize(v) => {
        let _ = write!(sink, "HttpResponseHeaderSectionSize({v:?})");
      }
      Self::HttpResponseHeaderSize(p) => {
        let _ = sink.write_str("HttpResponseHeaderSize(");
        sink.write_field_size_payload(store, p)?;
        let _ = sink.write_str(")");
      }
      Self::HttpResponseBodySize(v) => {
        let _ = write!(sink, "HttpResponseBodySize({v:?})");
      }
      Self::HttpResponseTrailerSectionSize(v) => {
        let _ = write!(sink, "HttpResponseTrailerSectionSize({v:?})");
      }
      Self::HttpResponseTrailerSize(p) => {
        let _ = sink.write_str("HttpResponseTrailerSize(");
        sink.write_field_size_payload(store, p)?;
        let _ = sink.write_str(")");
      }
      Self::HttpResponseTransferCoding(v) => {
        let _ = sink.write_str("HttpResponseTransferCoding(");
        sink.write_opt_wasm_str(store, v)?;
        let _ = sink.write_str(")");
      }
      Self::HttpResponseContentCoding(v) => {
        let _ = sink.write_str("HttpResponseContentCoding(");
        sink.write_opt_wasm_str(store, v)?;
        let _ = sink.write_str(")");
      }
      Self::HttpResponseTimeout => {
        let _ = sink.write_str("HttpResponseTimeout");
      }
      Self::HttpUpgradeFailed => {
        let _ = sink.write_str("HttpUpgradeFailed");
      }
      Self::HttpProtocolError => {
        let _ = sink.write_str("HttpProtocolError");
      }
      Self::LoopDetected => {
        let _ = sink.write_str("LoopDetected");
      }
      Self::ConfigurationError => {
        let _ = sink.write_str("ConfigurationError");
      }
      Self::InternalError(v) => {
        let _ = sink.write_str("InternalError(");
        sink.write_opt_wasm_str(store, v)?;
        let _ = sink.write_str(")");
      }
    }
    Ok(sink.buf)
  }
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
      use wasi::http::types::{
        HostFutureIncomingResponse, HostFutureTrailers, HostIncomingBody, HostIncomingRequest, HostIncomingResponse, HostOutgoingBody, HostOutgoingRequest, HostOutgoingResponse, HostRequestOptions,
      };
      let mut inst = linker.instance(types_iface)?;
      wasi_http_resources!(inst;
        "fields" => WasiHttpFields, "incoming-request" => WasiHttpIncomingRequest, "outgoing-request" => WasiHttpOutgoingRequest, "request-options" => WasiHttpRequestOptions,
        "response-outparam" => WasiHttpResponseOutparam, "incoming-response" => WasiHttpIncomingResponse, "incoming-body" => WasiHttpIncomingBody, "future-trailers" => WasiHttpFutureTrailers,
        "outgoing-response" => WasiHttpOutgoingResponse, "outgoing-body" => WasiHttpOutgoingBody, "future-incoming-response" => WasiHttpFutureIncomingResponse,
      );
      wasi_http_wrap!(inst, "wasi:http/types";
        trap "[constructor]outgoing-request" => HostOutgoingRequest::new(headers: Resource<WasiHttpFields>),
        trap "[constructor]request-options" => HostRequestOptions::new(),
        trap "[static]incoming-body.finish" => HostIncomingBody::finish(this: Resource<WasiHttpIncomingBody>),
        trap "[constructor]outgoing-response" => HostOutgoingResponse::new(headers: Resource<WasiHttpFields>),
        err_code_pair "[static]outgoing-body.finish" => HostOutgoingBody::finish(this: Resource<WasiHttpOutgoingBody>, trailers: Option<Resource<WasiHttpFields>>),
      );
      #[inline]
      fn charge_http(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, name: &str) -> wasmtime::Result<()> {
        when!(let Err(e) = charge_host_call(store, name)? => return Err(wasmtime::Error::msg(e)));
        Ok(())
      }
      inst.func_wrap("[static]response-outparam.set", |mut store, (param, response): (Resource<WasiHttpResponseOutparam>, Result<Resource<WasiHttpOutgoingResponse>, BorrowedErrorCode>)| {
        charge_http(&mut store, "wasi:http/types.[static]response-outparam.set")?;
        let mut outparam = store.data_mut().delete_http(param)?;
        let_or!(Some(target) = outparam.target.take() => return Ok(()));
        let result = match response {
          Ok(resp_res) => {
            let state = store.data_mut();
            let budget = state.wasi_http_tasks.budget().clone();
            let resp = state.delete_http(resp_res)?;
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
          Err(borrowed_code) => {
            let is_incomplete = matches!(borrowed_code, BorrowedErrorCode::HttpResponseIncomplete);
            let message = borrowed_code.format_bounded(&store)?;
            let Some(reservation) = store.data().wasi_http_tasks.budget().try_reserve(message.len()) else {
              return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
            };
            Err(CapturedResponseError { message, is_incomplete, _reservation: reservation })
          }
        };
        match target {
          ResponseOutparamTarget::Buffered => store.data_mut().wasi_http_tasks.buffered_response = Some(result),
          ResponseOutparamTarget::Streaming(slot) => slot.set(result),
        }
        Ok(())
      })?;
      inst.func_wrap("http-error-code", |mut store, (err,): (Resource<wasmtime_wasi::p2::IoError>,)| {
        charge_http(&mut store, "wasi:http/types.http-error-code")?;
        Ok((store.data().wasi_table.get(&err)?.downcast_ref::<WasiHttpStreamError>().map(|e| e.0.clone()),))
      })?;
      inst.func_wrap("[constructor]fields", |mut store, (): ()| {
        charge_http(&mut store, "wasi:http/types.[constructor]fields")?;
        let budget = store.data().wasi_http_tasks.budget().clone();
        Ok((store.data_mut().push_http(WasiHttpFields::new_mutable(&budget))?,))
      })?;
      inst.func_wrap("[static]fields.from-list", |mut store, (entries,): (WasmList<(WasmStr, WasmList<u8>)>,)| {
        charge_http(&mut store, "wasi:http/types.[static]fields.from-list")?;
        FieldsInner::check_header_limits(entries.len(), 0)?;
        let budget = store.data().wasi_http_tasks.budget().clone();
        let mut inner = FieldsInner::with_capacity(entries.len(), &budget);
        for i in 0..entries.len() {
          let_or!(Some(item) = entries.get(&mut store, i) => break);
          let (k, v) = item?;
          let k_str = k.to_str(&store)?;
          when!(let Err(e) = inner.append_borrowed(&k_str, v.as_le_slice(&store))? => return Ok((Err(e),)));
        }
        Ok((Ok(store.data_mut().push_http(WasiHttpFields::from_sanitized_owned(inner))?),))
      })?;
      inst.func_wrap("[method]fields.get", |mut store, (self_, name): (Resource<WasiHttpFields>, WasmStr)| {
        charge_http(&mut store, "wasi:http/types.[method]fields.get")?;
        let n = name.to_str(&store)?;
        Ok((store.data().wasi_table.get(&self_)?.inner().get(&n),))
      })?;
      inst.func_wrap("[method]fields.has", |mut store, (self_, name): (Resource<WasiHttpFields>, WasmStr)| {
        charge_http(&mut store, "wasi:http/types.[method]fields.has")?;
        let n = name.to_str(&store)?;
        Ok((store.data().wasi_table.get(&self_)?.inner().has(&n),))
      })?;
      fn check_mutable_field_name(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, self_: &Resource<WasiHttpFields>, name: &WasmStr) -> wasmtime::Result<Result<String, HeaderError>> {
        let f = store.data().wasi_table.get(self_)?;
        bail_if!(!f.mutable || !matches!(f.storage, FieldsStorage::Owned(_)), Ok(Err(HeaderError::Immutable)));
        let k_str = name.to_str(store)?;
        when!(let Err(e) = validate_header_name(&k_str) => return Ok(Err(e)));
        Ok(Ok(k_str.to_ascii_lowercase()))
      }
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
          when!(let Err(e) = validate_header_value(v_slice)? => return Ok((Err(e),)));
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
          let (removed_count, removed_bytes) = inner.buckets.get(&k_lower).map_or((0, 0), |b| (b.values.len(), b.bytes));
          let (base_count, base_bytes) = (inner.entry_count.saturating_sub(removed_count), inner.total_bytes.saturating_sub(removed_bytes));
          FieldsInner::check_header_limits(base_count.saturating_add(value.len()), base_bytes)?;
          (base_count, base_bytes)
        };
        let (mut added_bytes, mut values_owned) = (0usize, Vec::with_capacity(value.len()));
        for i in 0..value.len() {
          let_or!(Some(item) = value.get(&mut store, i) => break);
          let v = item?;
          let v_slice = v.as_le_slice(&store);
          when!(let Err(e) = validate_header_value(v_slice)? => return Ok((Err(e),)));
          added_bytes = added_bytes.checked_add(k_lower.len().saturating_add(v_slice.len())).ok_or_else(|| wasmtime::Error::msg("header section size overflow"))?;
          FieldsInner::check_header_limits(base_count.saturating_add(values_owned.len() + 1), base_bytes.saturating_add(added_bytes))?;
          values_owned.push(v_slice.to_vec());
        }
        Ok((store.data_mut().mutate_fields(&self_, |g| g.set_validated_lower(k_lower, values_owned, added_bytes))?,))
      })?;
      inst.func_wrap("[method]fields.entries", |mut store, (self_,): (Resource<WasiHttpFields>,)| {
        charge_http(&mut store, "wasi:http/types.[method]fields.entries")?;
        Ok((store.data().wasi_table.get(&self_)?.snapshot(),))
      })?;
      inst.func_wrap("[method]fields.clone", |mut store, (self_,): (Resource<WasiHttpFields>,)| {
        charge_http(&mut store, "wasi:http/types.[method]fields.clone")?;
        let budget = store.data().wasi_http_tasks.budget().clone();
        let cloned = store.data().wasi_table.get(&self_)?.clone_mutable(&budget)?;
        Ok((store.data_mut().push_http(cloned)?,))
      })?;
      wasi_http_methods!(inst, "wasi:http/types", "incoming-request", HostIncomingRequest, WasiHttpIncomingRequest;
        "method" => method(), "path-with-query" => path_with_query(), "scheme" => scheme(), "authority" => authority(), "headers" => headers(), "consume" => consume());
      fn wrap_opt_str_setter(
        inst: &mut wasmtime::component::LinkerInstance<'_, WasmStoreState>, wit_name: &'static str, metric_name: &'static str, validate: fn(&str) -> bool,
        apply: fn(&mut WasiHttpOutgoingRequest, Option<String>) -> wasmtime::Result<()>,
      ) -> wasmtime::Result<()> {
        inst.func_wrap(wit_name, move |mut store, (self_, val): (Resource<WasiHttpOutgoingRequest>, Option<WasmStr>)| {
          charge_http(&mut store, metric_name)?;
          let owned = match val {
            Some(s) => {
              let s_str = s.to_str(&store)?;
              bail_if!(!validate(&s_str), Ok((Err(()),)));
              Some(s_str.into_owned())
            }
            None => None,
          };
          apply(store.data_mut().wasi_table.get_mut(&self_)?, owned)?;
          Ok((Ok(()),))
        })
      }
      wrap_opt_str_setter(
        &mut inst,
        "[method]outgoing-request.set-path-with-query",
        "wasi:http/types.[method]outgoing-request.set-path-with-query",
        is_valid_path_with_query,
        WasiHttpOutgoingRequest::apply_path_with_query,
      )?;
      wrap_opt_str_setter(&mut inst, "[method]outgoing-request.set-authority", "wasi:http/types.[method]outgoing-request.set-authority", is_valid_authority, WasiHttpOutgoingRequest::apply_authority)?;
      inst.func_wrap("[method]outgoing-request.set-method", |mut store, (self_, method): (Resource<WasiHttpOutgoingRequest>, BorrowedMethod)| {
        charge_http(&mut store, "wasi:http/types.[method]outgoing-request.set-method")?;
        let owned = match method {
          BorrowedMethod::Get => Method::Get,
          BorrowedMethod::Head => Method::Head,
          BorrowedMethod::Post => Method::Post,
          BorrowedMethod::Put => Method::Put,
          BorrowedMethod::Delete => Method::Delete,
          BorrowedMethod::Connect => Method::Connect,
          BorrowedMethod::Options => Method::Options,
          BorrowedMethod::Trace => Method::Trace,
          BorrowedMethod::Patch => Method::Patch,
          BorrowedMethod::Other(s) => {
            let s_str = s.to_str(&store)?;
            bail_if!(!is_valid_method_other(&s_str), Ok((Err(()),)));
            Method::Other(s_str.into_owned())
          }
        };
        store.data_mut().wasi_table.get_mut(&self_)?.apply_method(owned)?;
        Ok((Ok(()),))
      })?;
      inst.func_wrap("[method]outgoing-request.set-scheme", |mut store, (self_, scheme): (Resource<WasiHttpOutgoingRequest>, Option<BorrowedScheme>)| {
        charge_http(&mut store, "wasi:http/types.[method]outgoing-request.set-scheme")?;
        let owned = match scheme {
          None => None,
          Some(BorrowedScheme::Http) => Some(Scheme::Http),
          Some(BorrowedScheme::Https) => Some(Scheme::Https),
          Some(BorrowedScheme::Other(s)) => {
            let s_str = s.to_str(&store)?;
            bail_if!(!is_valid_scheme_str(&s_str), Ok((Err(()),)));
            Some(Scheme::Other(s_str.into_owned()))
          }
        };
        store.data_mut().wasi_table.get_mut(&self_)?.apply_scheme(owned)?;
        Ok((Ok(()),))
      })?;
      wasi_http_methods!(inst, "wasi:http/types", "outgoing-request", HostOutgoingRequest, WasiHttpOutgoingRequest;
        "body" => body(), "method" => method(), "path-with-query" => path_with_query(),
        "scheme" => scheme(), "authority" => authority(), "headers" => headers());
      wasi_http_methods!(inst, "wasi:http/types", "request-options", HostRequestOptions, WasiHttpRequestOptions;
        "connect-timeout" => connect_timeout(), "set-connect-timeout" => set_connect_timeout(d: Option<u64>), "first-byte-timeout" => first_byte_timeout(),
        "set-first-byte-timeout" => set_first_byte_timeout(d: Option<u64>), "between-bytes-timeout" => between_bytes_timeout(), "set-between-bytes-timeout" => set_between_bytes_timeout(d: Option<u64>));
      wasi_http_methods!(inst, "wasi:http/types", "incoming-response", HostIncomingResponse, WasiHttpIncomingResponse; "status" => status(), "headers" => headers(), "consume" => consume());
      wasi_http_methods!(inst, "wasi:http/types", "incoming-body", HostIncomingBody, WasiHttpIncomingBody; "stream" => stream());
      wasi_http_methods!(inst, "wasi:http/types", "future-trailers", HostFutureTrailers, WasiHttpFutureTrailers; "subscribe" => subscribe(), "get" => get());
      wasi_http_methods!(inst, "wasi:http/types", "outgoing-response", HostOutgoingResponse, WasiHttpOutgoingResponse;
        "status-code" => status_code(), "set-status-code" => set_status_code(s: u16), "headers" => headers(), "body" => body());
      wasi_http_methods!(inst, "wasi:http/types", "outgoing-body", HostOutgoingBody, WasiHttpOutgoingBody; "write" => write());
      wasi_http_methods!(inst, "wasi:http/types", "future-incoming-response", HostFutureIncomingResponse, WasiHttpFutureIncomingResponse; "subscribe" => subscribe(), "get" => get());
    }
    {
      use wasi::http::outgoing_handler::Host;
      let mut inst = linker.instance(outgoing_iface)?;
      wasi_http_wrap!(inst, "wasi:http/outgoing-handler";
        err_code_pair "handle" => Host::handle(request: Resource<WasiHttpOutgoingRequest>, options: Option<Resource<WasiHttpRequestOptions>>),
      );
    }
  }
  Ok(())
}
impl wasi::http::types::HostIncomingRequest for WasmStoreState {
  wasi_http_getters!(WasiHttpIncomingRequest; clone method -> Method, clone path_with_query -> Option<String>, clone scheme -> Option<Scheme>, clone authority -> Option<String>);
  wasi_http_headers_and_consume!(WasiHttpIncomingRequest);
  wasi_http_headers_and_consume!(consume WasiHttpIncomingRequest);
  wasi_http_drop!(WasiHttpIncomingRequest);
}
impl wasi::http::types::HostOutgoingRequest for WasmStoreState {
  fn new(&mut self, headers: Resource<WasiHttpFields>) -> wasmtime::Result<Resource<WasiHttpOutgoingRequest>> {
    bail_if!(
      !self.caller_context.has_outbound_http_capability(),
      Err(wasmtime::Error::msg(format!("HttpRequestDenied: {}", self.caller_context.deny("outbound HTTP", "outgoing-request", "allowed_outbound_hosts"))))
    );
    let budget = self.wasi_http_tasks.budget().clone();
    let fields = self.delete_http(headers)?.into_owned_mutable(&budget)?;
    self.push_http(WasiHttpOutgoingRequest {
      method: Method::Get,
      path_with_query: None,
      scheme: None,
      authority: None,
      string_reservation: budget.empty_reservation(),
      headers: fields,
      body_channel: None,
      body_taken: false,
    })
  }
  fn body(&mut self, self_: Resource<WasiHttpOutgoingRequest>) -> wasmtime::Result<Result<Resource<WasiHttpOutgoingBody>, ()>> {
    bail_if!(
      !self.caller_context.has_outbound_http_capability(),
      Err(wasmtime::Error::msg(format!("HttpRequestDenied: {}", self.caller_context.deny("outbound HTTP", "outgoing-request.body", "allowed_outbound_hosts"))))
    );
    let (max_payload, budget, req) = (self.caller_context.max_payload_bytes(), self.wasi_http_tasks.budget().clone(), self.wasi_table.get_mut(&self_)?);
    bail_if!(req.body_taken, Ok(Err(())));
    req.body_taken = true;
    let channel = Arc::clone(req.body_channel.get_or_insert_with(|| BodyChannel::new_buffered(BodyChannelKind::Request, Some(max_payload), &budget)));
    Ok(Ok(self.push_http(WasiHttpOutgoingBody { channel, stream_taken: false, finished: false })?))
  }
  wasi_http_getters!(WasiHttpOutgoingRequest; clone method -> Method, clone path_with_query -> Option<String>, clone scheme -> Option<Scheme>, clone authority -> Option<String>);
  fn set_method(&mut self, self_: Resource<WasiHttpOutgoingRequest>, method: Method) -> wasmtime::Result<Result<(), ()>> {
    if let Method::Other(ref s) = method {
      bail_if!(!is_valid_method_other(s), Ok(Err(())));
    }
    self.wasi_table.get_mut(&self_)?.apply_method(method)?;
    Ok(Ok(()))
  }
  fn set_path_with_query(&mut self, self_: Resource<WasiHttpOutgoingRequest>, path: Option<String>) -> wasmtime::Result<Result<(), ()>> {
    if let Some(ref p) = path {
      bail_if!(!is_valid_path_with_query(p), Ok(Err(())));
    }
    self.wasi_table.get_mut(&self_)?.apply_path_with_query(path)?;
    Ok(Ok(()))
  }
  fn set_scheme(&mut self, self_: Resource<WasiHttpOutgoingRequest>, scheme: Option<Scheme>) -> wasmtime::Result<Result<(), ()>> {
    if let Some(Scheme::Other(ref s)) = scheme {
      bail_if!(!is_valid_scheme_str(s), Ok(Err(())));
    }
    self.wasi_table.get_mut(&self_)?.apply_scheme(scheme)?;
    Ok(Ok(()))
  }
  fn set_authority(&mut self, self_: Resource<WasiHttpOutgoingRequest>, authority: Option<String>) -> wasmtime::Result<Result<(), ()>> {
    if let Some(ref a) = authority {
      bail_if!(!is_valid_authority(a), Ok(Err(())));
    }
    self.wasi_table.get_mut(&self_)?.apply_authority(authority)?;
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
  methods! { fn new(&mut self) -> wasmtime::Result<Resource<WasiHttpRequestOptions>> => self.push_http(WasiHttpRequestOptions::default()); }
  wasi_http_getters!(WasiHttpRequestOptions; copy connect_timeout -> Option<u64>, copy first_byte_timeout -> Option<u64>, copy between_bytes_timeout -> Option<u64>);
  wasi_http_opt_setters!(WasiHttpRequestOptions; set_connect_timeout => connect_timeout: Option<u64>, set_first_byte_timeout => first_byte_timeout: Option<u64>, set_between_bytes_timeout => between_bytes_timeout: Option<u64>);
  wasi_http_drop!(WasiHttpRequestOptions);
}
impl wasi::http::types::HostResponseOutparam for WasmStoreState {
  fn set(&mut self, param: Resource<WasiHttpResponseOutparam>, response: Result<Resource<WasiHttpOutgoingResponse>, ErrorCode>) -> wasmtime::Result<()> {
    let mut outparam = self.delete_http(param)?;
    let_or!(Some(target) = outparam.target.take() => return Ok(()));
    let budget = self.wasi_http_tasks.budget().clone();
    let result = match response {
      Ok(resp_res) => {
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
      Err(code) => {
        let is_incomplete = matches!(code, ErrorCode::HttpResponseIncomplete);
        let mut sink = BoundedErrorSink::new(MAX_GUEST_ERROR_BYTES);
        let _ = write!(sink, "wasi:http response error: {code:?}");
        let message = sink.buf;
        let Some(reservation) = budget.try_reserve(message.len()) else {
          return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
        };
        Err(CapturedResponseError { message, is_incomplete, _reservation: reservation })
      }
    };
    match target {
      ResponseOutparamTarget::Buffered => self.wasi_http_tasks.buffered_response = Some(result),
      ResponseOutparamTarget::Streaming(slot) => slot.set(result),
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
    let_or!(Some(source) = self.wasi_table.get_mut(&self_)?.source.take() => return Ok(Err(())));
    let token = Arc::new(());
    let stream: DynInputStream = match source {
      IncomingBodySource::Buffered(data) => Box::new(BoundedWasiInputStream { data, offset: 0, _token: Arc::clone(&token) }),
      IncomingBodySource::Streaming(inner) => Box::new(StreamingWasiInputStream { inner, pending: Bytes::new(), bytes_read: 0, eof: false, error: None, _token: Arc::clone(&token) }),
    };
    let res = self.wasi_table.push(stream)?;
    self.wasi_http_tasks.track_stream(res.rep(), &token, false);
    Ok(Ok(res))
  }
  fn finish(&mut self, this: Resource<WasiHttpIncomingBody>) -> wasmtime::Result<Resource<WasiHttpFutureTrailers>> {
    let trailers = self.delete_http(this)?.trailers;
    let state = match trailers {
      None => FutureTrailersState::Ready(Ok(None)),
      Some(rx) => FutureTrailersState::Pending(rx),
    };
    let budget = self.wasi_http_tasks.budget().clone();
    self.push_http(WasiHttpFutureTrailers { state, budget })
  }
  wasi_http_drop!(WasiHttpIncomingBody);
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
    when!(kept.len() >= MAX_WASI_HTTP_HEADERS || next_total > MAX_WASI_HTTP_TOTAL_HEADER_BYTES => break);
    bail_if!(!reservation.try_grow(add), Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR)));
    total_bytes = next_total;
    kept.push((k, v));
  }
  bail_if!(kept.is_empty(), Ok(None));
  Ok(Some(WasiHttpFields::from_reserved_immutable_entries(kept, reservation)))
}
impl wasi::http::types::HostFutureTrailers for WasmStoreState {
  methods! { fn subscribe(&mut self, self_: Resource<WasiHttpFutureTrailers>) -> wasmtime::Result<Resource<DynPollable>> => self.subscribe_http(self_); }
  fn get(&mut self, self_: Resource<WasiHttpFutureTrailers>) -> wasmtime::Result<Option<Result<Result<Option<Resource<WasiHttpFields>>, ErrorCode>, ()>>> {
    let (res, budget) = {
      let fut = self.wasi_table.get_mut(&self_)?;
      match &mut fut.state {
        FutureTrailersState::Taken => return Ok(Some(Err(()))),
        FutureTrailersState::Pending(rx) => match rx.try_recv() {
          Ok(res) => {
            fut.state = FutureTrailersState::Taken;
            (res, fut.budget.clone())
          }
          Err(oneshot::error::TryRecvError::Empty) => return Ok(None),
          Err(oneshot::error::TryRecvError::Closed) => {
            fut.state = FutureTrailersState::Taken;
            (Ok(None), fut.budget.clone())
          }
        },
        FutureTrailersState::Ready(_) => {
          let FutureTrailersState::Ready(res) = std::mem::replace(&mut fut.state, FutureTrailersState::Taken) else {
            return Ok(Some(Err(())));
          };
          (res, fut.budget.clone())
        }
      }
    };
    match res {
      Ok(None) => Ok(Some(Ok(Ok(None)))),
      Ok(Some(raw)) => match sanitize_inbound_trailers(raw, &budget)? {
        Some(f) => Ok(Some(Ok(Ok(Some(self.push_http(f)?))))),
        None => Ok(Some(Ok(Ok(None)))),
      },
      Err(code) => Ok(Some(Ok(Err(code)))),
    }
  }
  wasi_http_drop!(WasiHttpFutureTrailers);
}
impl wasi::http::types::HostOutgoingResponse for WasmStoreState {
  fn new(&mut self, headers: Resource<WasiHttpFields>) -> wasmtime::Result<Resource<WasiHttpOutgoingResponse>> {
    let budget = self.wasi_http_tasks.budget().clone();
    let (fields, max_bytes) = (self.delete_http(headers)?.into_owned_mutable(&budget)?, self.caller_context.max_payload_bytes());
    let channel = if self.wasi_http_tasks.is_streaming_response() {
      BodyChannel::new_streaming(BodyChannelKind::Response, Some(max_bytes), WASI_HTTP_RESP_BODY_CHANNEL_CAPACITY, &budget)
    } else {
      BodyChannel::new_buffered(BodyChannelKind::Response, Some(max_bytes), &budget)
    };
    self.push_http(WasiHttpOutgoingResponse { status_code: 200, headers: fields, channel, body_taken: false })
  }
  wasi_http_getters!(WasiHttpOutgoingResponse; copy status_code -> u16);
  fn set_status_code(&mut self, self_: Resource<WasiHttpOutgoingResponse>, status_code: u16) -> wasmtime::Result<Result<(), ()>> {
    bail_if!(!(100..=599).contains(&status_code), Ok(Err(())));
    self.wasi_table.get_mut(&self_)?.status_code = status_code;
    Ok(Ok(()))
  }
  wasi_http_headers_and_consume!(WasiHttpOutgoingResponse);
  fn body(&mut self, self_: Resource<WasiHttpOutgoingResponse>) -> wasmtime::Result<Result<Resource<WasiHttpOutgoingBody>, ()>> {
    let resp = self.wasi_table.get_mut(&self_)?;
    bail_if!(resp.body_taken, Ok(Err(())));
    resp.body_taken = true;
    let channel = Arc::clone(&resp.channel);
    Ok(Ok(self.push_http(WasiHttpOutgoingBody { channel, stream_taken: false, finished: false })?))
  }
  wasi_http_drop!(WasiHttpOutgoingResponse);
}
impl wasi::http::types::HostOutgoingBody for WasmStoreState {
  fn write(&mut self, self_: Resource<WasiHttpOutgoingBody>) -> wasmtime::Result<Result<Resource<DynOutputStream>, ()>> {
    let body = self.wasi_table.get_mut(&self_)?;
    bail_if!(body.stream_taken, Ok(Err(())));
    body.stream_taken = true;
    let (channel, token) = (Arc::clone(&body.channel), Arc::new(()));
    let stream: DynOutputStream = Box::new(BoundedWasiOutputStream { channel, _token: Arc::clone(&token) });
    let res = self.wasi_table.push_child(stream, &self_)?;
    self.wasi_http_tasks.track_stream(res.rep(), &token, true);
    Ok(Ok(res))
  }
  fn finish(&mut self, this: Resource<WasiHttpOutgoingBody>, trailers: Option<Resource<WasiHttpFields>>) -> wasmtime::Result<Result<(), ErrorCode>> {
    let mut body = self.delete_http(this)?;
    let budget = self.wasi_http_tasks.budget().clone();
    let trailer_entries = match trailers {
      Some(t) => Some(self.delete_http(t)?.into_sanitized_entries(&budget)?),
      None => None,
    };
    body.finished = true;
    if let Some((ref entries, _)) = trailer_entries
      && entries.iter().any(|(k, _)| is_forbidden_http_trailer(k))
    {
      drop(trailer_entries);
      lock(&body.channel).fail_and_close(true, ErrorCode::HttpProtocolError, "forbidden HTTP trailer".to_owned());
      return Ok(Err(ErrorCode::HttpProtocolError));
    }
    let mut g = lock(&body.channel);
    g.finished = true;
    if g.overflowed {
      drop(trailer_entries);
      let (max, label, err_code) = (g.max_bytes.unwrap_or(0), g.kind.label(), body_size_error(g.kind, g.max_bytes));
      g.fail_and_close(false, err_code.clone(), format!("HTTP {label} body exceeds maximum allowed ({max} bytes)"));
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
  wasi_http_drop!(WasiHttpOutgoingBody);
}
impl wasi::http::types::HostFutureIncomingResponse for WasmStoreState {
  methods! { fn subscribe(&mut self, self_: Resource<WasiHttpFutureIncomingResponse>) -> wasmtime::Result<Resource<DynPollable>> => self.subscribe_http(self_); }
  fn get(&mut self, self_: Resource<WasiHttpFutureIncomingResponse>) -> wasmtime::Result<Option<Result<Result<Resource<WasiHttpIncomingResponse>, ErrorCode>, ()>>> {
    let ready_opt = {
      let fut = self.wasi_table.get_mut(&self_)?;
      bail_if!(fut.taken, Ok(Some(Err(()))));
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
      let_or!(Some(res) = fut.ready_result.take() => return Ok(None));
      fut.taken = true;
      res
    };
    match ready_opt {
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
  wasi_http_drop!(WasiHttpFutureIncomingResponse);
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
fn validate_passthrough_headers(headers: &[(String, Vec<u8>)]) -> Result<(), ErrorCode> {
  bail_if!(headers.len() > MAX_WASI_HTTP_HEADERS, Err(ErrorCode::HttpProtocolError));
  let mut total = 0usize;
  for (k, v) in headers {
    bail_if!(validate_header_name(k).is_err() || !is_valid_header_value_within_limit(v), Err(ErrorCode::HttpProtocolError));
    bail_if!(std::str::from_utf8(v).ok().is_none_or(|s| !is_valid_http_field_value(s)), Err(ErrorCode::HttpProtocolError));
    total = total.checked_add(k.len().saturating_add(v.len())).ok_or(ErrorCode::HttpProtocolError)?;
    bail_if!(total > MAX_WASI_HTTP_TOTAL_HEADER_BYTES, Err(ErrorCode::HttpProtocolError));
  }
  Ok(())
}
methods! { fn ns_to_clamped_ms(ns: Option<u64>, host_cap_ms: u64) -> Option<u64> => ns.map(|n| (n / 1_000_000).max(1).min(host_cap_ms)); }
fn resolve_outbound_target(
  parsed: &Url, caller_context: &super::rpc::WasmRpcCallerContext, policy: &WasmHttpPolicy, wasi_http: &WasiHttpHostState, current_chain_depth: u8, lookup_local: bool,
) -> Result<Option<(WasmPluginHandle, u8)>, ErrorCode> {
  let local_service_name = parsed.host_str().and_then(parse_local_service_host);
  check_target_url_policy_with_local(parsed, caller_context, policy, "HTTP", local_service_name.is_some()).map_err(map_policy_error)?;
  if !lookup_local {
    return Ok(None);
  }
  let Some(ref svc_name) = local_service_name else {
    return Ok(None);
  };
  let handle = wasi_http.lookup_local_service(svc_name).ok_or(ErrorCode::DestinationNotFound)?;
  bail_if!(current_chain_depth >= wasi_http.max_chain_depth, Err(ErrorCode::LoopDetected));
  Ok(Some((handle, current_chain_depth.saturating_add(1))))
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
    let_or!(Some(authority) = req.authority.as_deref().filter(|a| !a.is_empty()) => return Ok(Err(ErrorCode::HttpRequestUriInvalid)));
    let path_and_query = req.path_with_query.as_deref().unwrap_or("/");
    bail_if!(!path_and_query.starts_with('/'), Ok(Err(ErrorCode::HttpRequestUriInvalid)));
    let url_str = format!("{scheme_str}://{authority}{path_and_query}");
    let_or!(Ok(parsed) = Url::parse(&url_str) => return Ok(Err(ErrorCode::HttpRequestUriInvalid)));
    let policy = self.wasi_http.policy();
    let current_chain_depth = self.wasi_http_tasks.chain_depth;
    let outbound_hook = self.wasi_http.outbound_hook();
    let initial_local_target = match resolve_outbound_target(&parsed, &self.caller_context, &policy, &self.wasi_http, current_chain_depth, outbound_hook.is_none()) {
      Ok(target) => target,
      Err(code) => return Ok(Err(code)),
    };
    let method = match method_to_string(&req.method) {
      Ok(m) => m,
      Err(code) => return Ok(Err(code)),
    };
    let_or!(Ok(permit) = Arc::clone(self.wasi_http.outbound_semaphore()).try_acquire_owned() => return Ok(Err(ErrorCode::ConnectionLimitReached)));
    let host_cap_ms = self.caller_context.max_outbound_http_timeout_ms().max(1);
    let default_timeout_ms = DEFAULT_WASI_HTTP_TIMEOUT_MS.clamp(1, host_cap_ms);
    let (connect_ms, first_byte_ms, between_bytes_ms) =
      (ns_to_clamped_ms(opts.connect_timeout, host_cap_ms), ns_to_clamped_ms(opts.first_byte_timeout, host_cap_ms), ns_to_clamped_ms(opts.between_bytes_timeout, host_cap_ms));
    let (overall_timeout_ms, effective_connect_ms) = match (connect_ms, first_byte_ms) {
      (Some(c), Some(fb)) => (c.saturating_add(fb), Some(c)),
      (Some(c), None) => (c.saturating_add(default_timeout_ms), Some(c)),
      (None, Some(fb)) => (default_timeout_ms.saturating_add(fb), Some(default_timeout_ms)),
      (None, None) => (default_timeout_ms, None),
    };
    let clamped_overall_ms = overall_timeout_ms.clamp(1, host_cap_ms);
    let (between_bytes_timeout, max_resp_bytes) = (Duration::from_millis(between_bytes_ms.unwrap_or(default_timeout_ms)), self.caller_context.max_payload_bytes());
    let mut request_reservation = req.string_reservation;
    let headers_sanitized = req.headers.sanitized;
    let mut raw_headers: Vec<(String, Vec<u8>)> = Vec::new();
    let validate_val = |v: Vec<u8>| -> Result<Vec<u8>, ErrorCode> {
      bail_if!(!headers_sanitized && !is_valid_header_value_within_limit(&v), Err(ErrorCode::HttpProtocolError));
      bail_if!(std::str::from_utf8(&v).ok().is_none_or(|s| !is_valid_http_field_value(s)), Err(ErrorCode::HttpProtocolError));
      Ok(v)
    };
    let mut push_hdr = |k: String, v: Vec<u8>| -> Result<(), ErrorCode> {
      let v = validate_val(v)?;
      raw_headers.push((k, v));
      Ok(())
    };
    let buckets = match req.headers.storage {
      FieldsStorage::Owned(i) => Ok(i),
      FieldsStorage::Shared(a) => Arc::try_unwrap(a),
    };
    match buckets {
      Ok(inner) => {
        request_reservation.absorb(inner.reservation);
        if let Err(e) = inner.buckets.try_for_each_owned(|k, bucket| {
          bail_if!(!headers_sanitized && validate_header_name(&k).is_err(), Err(ErrorCode::HttpProtocolError));
          match bucket.values {
            FieldValues::Single(v) => push_hdr(k, v),
            FieldValues::Multi(vals) => {
              let (mut key, mut it) = (Some(k), vals.into_iter().peekable());
              while let Some(v) = it.next() {
                if let Some(k_owned) = if it.peek().is_some() { key.clone() } else { key.take() } {
                  push_hdr(k_owned, v)?;
                }
              }
              Ok(())
            }
          }
        }) {
          return Ok(Err(e));
        }
      }
      Err(arc) => {
        bail_if!(!request_reservation.try_grow(arc.total_bytes), Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR)));
        if let Err(e) = arc.buckets.try_for_each_ref(|k, bucket| {
          bail_if!(!headers_sanitized && validate_header_name(k).is_err(), Err(ErrorCode::HttpProtocolError));
          for v in bucket.values.as_slice() {
            push_hdr(k.to_owned(), v.clone())?;
          }
          Ok(true)
        }) {
          return Ok(Err(e));
        }
      }
    }
    let mut buffered_body: Option<Vec<u8>> = None;
    let mut stream_body: Option<BoxByteStream> = None;
    let mut req_trailers_rx: Option<WasiHttpTrailersReceiver> = None;
    let mut streaming_body_channel: Option<Arc<Mutex<BodyChannel>>> = None;
    if let Some(body_channel) = req.body_channel {
      let attached = {
        let mut g = lock(&body_channel);
        bail_if!(g.overflowed, Ok(Err(ErrorCode::HttpRequestBodySize(g.max_bytes.map(|m| m as u64)))));
        bail_if!(g.aborted, Ok(Err(ErrorCode::HttpProtocolError)));
        let rx = g.attach_trailers_receiver();
        let (prefix, prefix_reservation) = g.take_buffered_bytes();
        if g.finished {
          Ok((prefix, prefix_reservation, rx))
        } else {
          g.transport = BodyChannelTransport::Streaming {
            queue: VecDeque::with_capacity(WASI_HTTP_REQ_BODY_CHANNEL_CAPACITY),
            capacity: WASI_HTTP_REQ_BODY_CHANNEL_CAPACITY,
            receiver_dropped: false,
            reader_waker: None,
            writer_waker: None,
          };
          Err(((!prefix.is_empty()).then(|| BudgetedChunk { bytes: Bytes::from(prefix), _reservation: prefix_reservation }), rx))
        }
      };
      match attached {
        Ok((buf, buf_res, rx)) => {
          req_trailers_rx = Some(rx);
          if !buf.is_empty() {
            if outbound_hook.is_some() || initial_local_target.is_some() {
              stream_body = Some(Box::pin(ReservedBytesStream { bytes: Some(Bytes::from(buf)), _reservation: buf_res }));
            } else {
              request_reservation.absorb(buf_res);
              buffered_body = Some(buf);
            }
          }
        }
        Err((prefix, rx)) => {
          req_trailers_rx = Some(rx);
          streaming_body_channel = Some(Arc::clone(&body_channel));
          stream_body = Some(Box::pin(body_channel_stream(prefix, body_channel, "request", None)));
        }
      }
    }
    let budget = self.wasi_http_tasks.budget().clone();
    let wasi_http = self.wasi_http.clone();
    let caller_context = Arc::clone(&self.caller_context);
    let inherited_stack = current_active_plugin_stack();
    let (tx, rx) = oneshot::channel();
    let shared_permit = Arc::new(Mutex::new(Some(permit)));
    let task_permit = Arc::clone(&shared_permit);
    let (slot_idx, slot_guard) = self.wasi_http_tasks.reserve_task_slot(Arc::clone(&shared_permit));
    let overall_timeout = Duration::from_millis(clamped_overall_ms);
    let scheme_owned = Some(scheme_str.to_owned());
    let authority_owned = Some(authority.to_owned());
    let path_owned = Some(path_and_query.to_owned());
    let join = tokio::spawn(async move {
      let _slot_guard = slot_guard;
      let mut method = method;
      let mut url_str = url_str;
      let mut scheme_owned = scheme_owned;
      let mut authority_owned = authority_owned;
      let mut path_owned = path_owned;
      let mut raw_headers = raw_headers;
      let mut stream_body = stream_body;
      let mut req_trailers_rx = req_trailers_rx;
      let mut local_target = initial_local_target;
      let mut request_reservation = Some(request_reservation);
      let fail = |code: ErrorCode, req_res: &mut Option<HostHeapReservation>, permit: &Arc<Mutex<Option<OwnedSemaphorePermit>>>, tx: oneshot::Sender<Result<IncomingResponseData, ErrorCode>>| {
        let _ = req_res.take();
        let _ = lock(permit).take();
        let _ = tx.send(Err(code));
      };
      let send_resp = |status: u16,
                       hdrs,
                       stream: BoxByteStream,
                       cancel_body: Option<ResponseBody>,
                       trailers: Option<WasiHttpTrailersReceiver>,
                       req_res: &mut Option<HostHeapReservation>,
                       permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
                       tx: oneshot::Sender<Result<IncomingResponseData, ErrorCode>>| {
        let (headers, headers_reservation) = match hdrs {
          Ok(pair) => pair,
          Err(code) => {
            if let Some(cancel) = cancel_body {
              cancel.cancel();
            }
            return fail(code, req_res, &permit, tx);
          }
        };
        let body = StreamingBodyInner { kind: BodyChannelKind::Response, stream, cancel_body, max_bytes: max_resp_bytes, between_bytes_timeout, overflowed: None, _permit: Some(permit) };
        let _ = tx.send(Ok(IncomingResponseData { status, headers, headers_reservation, body, trailers }));
      };
      if let Some(hook) = outbound_hook {
        let hook_req = WasiHttpOutboundHookRequest {
          method,
          url: url_str.clone(),
          scheme: scheme_owned,
          authority: authority_owned,
          path_with_query: path_owned,
          headers: raw_headers,
          body: stream_body.unwrap_or_else(|| Box::pin(futures_util::stream::empty())),
          trailers: req_trailers_rx,
          max_response_bytes: max_resp_bytes,
          timeout: overall_timeout,
          between_bytes_timeout,
        };
        match tokio::time::timeout(overall_timeout, hook(hook_req)).await {
          Err(_) => return fail(ErrorCode::HttpResponseTimeout, &mut request_reservation, &task_permit, tx),
          Ok(WasiHttpOutboundHookOutcome::Handled(Err(code))) => return fail(code, &mut request_reservation, &task_permit, tx),
          Ok(WasiHttpOutboundHookOutcome::Handled(Ok(hook_resp))) => {
            request_reservation = None;
            let hdrs = collect_response_headers(hook_resp.headers.iter().map(|(k, v)| (k.as_str(), v.as_slice())), &budget);
            return send_resp(hook_resp.status, hdrs, hook_resp.body, None, hook_resp.trailers, &mut request_reservation, task_permit, tx);
          }
          Ok(WasiHttpOutboundHookOutcome::Passthrough(returned)) => {
            method = match method_to_string(&method_from_str(&returned.method)) {
              Ok(m) => m,
              Err(code) => return fail(code, &mut request_reservation, &task_permit, tx),
            };
            if let Err(code) = validate_passthrough_headers(&returned.headers) {
              return fail(code, &mut request_reservation, &task_permit, tx);
            }
            let next_url = if !returned.url.is_empty() {
              returned.url
            } else {
              let s = returned.scheme.as_deref().unwrap_or("");
              let a = returned.authority.as_deref().unwrap_or("");
              let p = returned.path_with_query.as_deref().unwrap_or("/");
              format!("{s}://{a}{p}")
            };
            let Ok(parsed_next) = Url::parse(&next_url) else {
              return fail(ErrorCode::HttpRequestUriInvalid, &mut request_reservation, &task_permit, tx);
            };
            local_target = match resolve_outbound_target(&parsed_next, &caller_context, &policy, &wasi_http, current_chain_depth, true) {
              Ok(target) => target,
              Err(code) => return fail(code, &mut request_reservation, &task_permit, tx),
            };
            url_str = parsed_next.to_string();
            scheme_owned = Some(parsed_next.scheme().to_owned());
            authority_owned = parsed_next.host_str().map(|h| match parsed_next.port() {
              Some(p) => format!("{h}:{p}"),
              None => h.to_owned(),
            });
            path_owned = Some(match parsed_next.query() {
              Some(q) => format!("{}?{q}", parsed_next.path()),
              None => parsed_next.path().to_owned(),
            });
            raw_headers = returned.headers;
            stream_body = Some(returned.body);
            req_trailers_rx = returned.trailers;
          }
        }
      }
      if let Some((target_handle, next_depth)) = local_target {
        let req_body: BoxByteStream = stream_body.unwrap_or_else(|| Box::pin(futures_util::stream::empty()));
        let incoming = WasiHttpStreamingIncomingRequest {
          method,
          scheme: scheme_owned,
          authority: authority_owned,
          path_with_query: path_owned,
          headers: raw_headers,
          body: req_body,
          max_body_bytes: max_resp_bytes,
          between_bytes_timeout: Some(between_bytes_timeout),
          trailers: req_trailers_rx,
        };
        let chained = {
          let _request_reservation = request_reservation.take();
          tokio::time::timeout(overall_timeout, with_inherited_plugin_stack(inherited_stack, ACTIVE_HTTP_CHAIN_DEPTH.scope(next_depth, target_handle.handle_wasi_http_request_streaming(incoming))))
            .await
        };
        let resp = match chained {
          Ok(Ok(r)) => r,
          Ok(Err(err)) => {
            let code = if err.is_reentrant() {
              ErrorCode::LoopDetected
            } else if err.is_payload_too_large() {
              ErrorCode::HttpRequestBodySize(Some(max_resp_bytes as u64))
            } else {
              ErrorCode::InternalError(None)
            };
            return fail(code, &mut request_reservation, &task_permit, tx);
          }
          Err(_) => return fail(ErrorCode::HttpResponseTimeout, &mut request_reservation, &task_permit, tx),
        };
        let resp_trailers_rx = resp.take_trailers_receiver();
        let hdrs = collect_response_headers(resp.headers.iter().map(|(k, v)| (k.as_str(), v.as_slice())), &budget);
        return send_resp(resp.status, hdrs, resp.body, None, Some(resp_trailers_rx), &mut request_reservation, task_permit, tx);
      }
      if let Some(ch) = streaming_body_channel {
        let mut g = lock(&ch);
        if g.finished && g.trailers.as_ref().is_some_and(|(t, _)| !t.is_empty()) {
          drop(g);
          return fail(ErrorCode::HttpProtocolError, &mut request_reservation, &task_permit, tx);
        }
        g.disallow_trailers = true;
      }
      if let Some(mut rx) = req_trailers_rx
        && matches!(rx.try_recv(), Ok(Ok(Some(t))) if !t.is_empty())
      {
        return fail(ErrorCode::HttpProtocolError, &mut request_reservation, &task_permit, tx);
      }
      let http_client = match wasi_http.resolve_isolated_client() {
        Ok(c) => c,
        Err(code) => return fail(code, &mut request_reservation, &task_permit, tx),
      };
      let mut cfg = build_outbound_request_config(method, &policy, &caller_context, clamped_overall_ms).max_body_bytes(max_resp_bytes.max(1));
      when!(let Some(ms) = effective_connect_ms => cfg = cfg.connect_timeout(ms));
      when!(let Some(ms) = first_byte_ms => cfg = cfg.headers_timeout(ms));
      when!(let Some(ms) = between_bytes_ms => cfg = cfg.body_timeout(ms));
      for (k, v) in raw_headers {
        let Ok(s) = String::from_utf8(v) else {
          return fail(ErrorCode::HttpProtocolError, &mut request_reservation, &task_permit, tx);
        };
        cfg.config.headers.push_append(k, s);
      }
      if let Some(body_stream) = stream_body {
        cfg.body = RequestBody::stream(body_stream, None);
      } else if let Some(buf) = buffered_body {
        cfg.body = RequestBody::bytes(buf);
      }
      let resp = {
        let _request_reservation = request_reservation.take();
        match http_client.request(&url_str, cfg).await {
          Ok(r) => r,
          Err(e) => return fail(map_http_error(&e), &mut request_reservation, &task_permit, tx),
        }
      };
      if resp.content_length().is_some_and(|len| len > max_resp_bytes as u64) {
        resp.cancel();
        return fail(ErrorCode::HttpResponseBodySize(Some(max_resp_bytes as u64)), &mut request_reservation, &task_permit, tx);
      }
      let hdrs = collect_response_headers(resp.headers.iter().map(|(k, v)| (k, v.as_bytes())), &budget);
      let (status, cancel_body) = (resp.status, resp.body.clone());
      send_resp(status, hdrs, resp.stream(), Some(cancel_body), None, &mut request_reservation, task_permit, tx);
    });
    let (abort_handle, future_permit) = (join.abort_handle(), Arc::clone(&shared_permit));
    self.wasi_http_tasks.bind_task_handle(slot_idx, abort_handle.clone());
    let fut = WasiHttpFutureIncomingResponse { rx: Some(rx), ready_result: None, abort_handle: Some(abort_handle), permit: future_permit, taken: false };
    Ok(Ok(self.push_http(fut)?))
  }
}
