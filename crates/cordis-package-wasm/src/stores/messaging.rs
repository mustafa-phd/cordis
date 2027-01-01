use crate::{
  runtime::WasmPluginHandle,
  topic_trie::{DEFAULT_MAX_MESSAGING_TOPIC_BYTES, TopicTrie, validate_messaging_topic, validate_messaging_topic_pattern, validate_queue_group},
};
use cordis_core::lock::{lock, read, write};
use cordis_integrity::fxhash::{FxHashMap, FxHashSet};
use futures_util::future::{BoxFuture, try_join_all};
use std::{
  fmt,
  sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicU64, AtomicUsize, Ordering},
  },
  time::Duration,
};
use tokio::sync::mpsc;

pub const DEFAULT_MAX_MESSAGING_METADATA_ENTRIES: usize = 128;
pub const DEFAULT_MAX_MESSAGING_EXPECTED_REPLIES: u32 = 64;
pub const DEFAULT_MESSAGING_REQUEST_TIMEOUT_MS: u32 = 5_000;
pub const DEFAULT_MAX_MESSAGING_REQUEST_TIMEOUT_MS: u32 = 30_000;
const MAX_WILDCARD_ROUTE_CACHE_ENTRIES: usize = 1_024;

/// Errors returned by [`MessagingBackend`] and `wasi:messaging@0.2.0-draft` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessagingError {
  Timeout,
  Connection(String),
  PermissionDenied(String),
  InvalidData(String),
  Other(String),
}

impl fmt::Display for MessagingError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Timeout => f.write_str("messaging operation timed out"),
      Self::Connection(msg) => write!(f, "messaging connection error: {msg}"),
      Self::PermissionDenied(msg) => write!(f, "messaging permission denied: {msg}"),
      Self::InvalidData(msg) => write!(f, "invalid messaging data: {msg}"),
      Self::Other(msg) => f.write_str(msg),
    }
  }
}

impl std::error::Error for MessagingError {}

/// A message exchanged over [`MessagingBroker`] and `wasi:messaging@0.2.0-draft`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrokerMessage {
  pub topic: Option<String>,
  pub content_type: Option<String>,
  pub metadata: Vec<(String, String)>,
  pub data: Vec<u8>,
}

impl BrokerMessage {
  pub fn new(data: impl Into<Vec<u8>>) -> Self {
    Self { data: data.into(), ..Self::default() }
  }
  pub fn with_topic(mut self, topic: impl Into<String>) -> Self {
    self.topic = Some(topic.into());
    self
  }
  pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
    self.content_type = Some(content_type.into());
    self
  }
  pub fn with_metadata(mut self, metadata: Vec<(String, String)>) -> Self {
    self.metadata = metadata;
    self
  }
  pub fn add_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
    self.metadata.push((key.into(), value.into()));
    self
  }
  pub fn encoded_byte_len(&self) -> usize {
    let meta_bytes: usize = self.metadata.iter().fold(0usize, |acc, (k, v)| acc.saturating_add(k.len()).saturating_add(v.len()));
    self.data.len().saturating_add(self.topic.as_ref().map_or(0, String::len)).saturating_add(self.content_type.as_ref().map_or(0, String::len)).saturating_add(meta_bytes)
  }
}

/// Request-reply options matching `wasi:messaging/request-reply@0.2.0-draft.request-options`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BrokerRequestOptions {
  pub expected_replies: Option<u32>,
  pub timeout_ms: Option<u32>,
}

impl BrokerRequestOptions {
  pub const fn new() -> Self {
    Self { expected_replies: None, timeout_ms: None }
  }
  pub const fn with_expected_replies(mut self, expected_replies: u32) -> Self {
    self.expected_replies = Some(expected_replies);
    self
  }
  pub const fn with_timeout_ms(mut self, timeout_ms: u32) -> Self {
    self.timeout_ms = Some(timeout_ms);
    self
  }
}

/// Pluggable broker backend for [`MessagingBroker`] and `wasi:messaging@0.2.0-draft`.
pub trait MessagingBackend: Send + Sync + 'static {
  fn connect(&self, broker_name: &str) -> BoxFuture<'static, Result<String, MessagingError>>;
  fn disconnect(&self, connection_id: &str) -> BoxFuture<'static, Result<(), MessagingError>>;
  fn publish(&self, connection_id: &str, topic: String, message: BrokerMessage) -> BoxFuture<'static, Result<(), MessagingError>>;
  fn request(&self, connection_id: &str, topic: String, message: BrokerMessage, options: Option<BrokerRequestOptions>) -> BoxFuture<'static, Result<Vec<BrokerMessage>, MessagingError>>;
}

/// Cloneable handle wrapping a pluggable [`MessagingBackend`].
#[derive(Clone)]
pub struct MessagingBroker {
  backend: Arc<dyn MessagingBackend>,
}

impl MessagingBroker {
  pub fn new(backend: impl MessagingBackend) -> Self {
    Self { backend: Arc::new(backend) }
  }
  pub fn from_arc(backend: Arc<dyn MessagingBackend>) -> Self {
    Self { backend }
  }
  pub fn in_memory() -> (Self, Arc<MemoryMessagingBackend>) {
    let mem = Arc::new(MemoryMessagingBackend::new());
    (Self::from_arc(Arc::clone(&mem) as Arc<dyn MessagingBackend>), mem)
  }
  pub fn connect(&self, broker_name: &str) -> BoxFuture<'static, Result<String, MessagingError>> {
    self.backend.connect(broker_name)
  }
  pub fn disconnect(&self, connection_id: &str) -> BoxFuture<'static, Result<(), MessagingError>> {
    self.backend.disconnect(connection_id)
  }
  pub fn publish(&self, connection_id: &str, topic: String, message: BrokerMessage) -> BoxFuture<'static, Result<(), MessagingError>> {
    self.backend.publish(connection_id, topic, message)
  }
  pub fn request(&self, connection_id: &str, topic: String, message: BrokerMessage, options: Option<BrokerRequestOptions>) -> BoxFuture<'static, Result<Vec<BrokerMessage>, MessagingError>> {
    self.backend.request(connection_id, topic, message, options)
  }
}

type AsyncPubSubHandler = Arc<dyn Fn(BrokerMessage) -> BoxFuture<'static, Result<(), MessagingError>> + Send + Sync + 'static>;
type AsyncRequestHandler = Arc<dyn Fn(BrokerMessage) -> BoxFuture<'static, Result<Vec<BrokerMessage>, MessagingError>> + Send + Sync + 'static>;

#[derive(Clone)]
enum PubSubSubscriber {
  Channel(mpsc::Sender<BrokerMessage>),
  Handler(AsyncPubSubHandler),
}

#[derive(Clone, Copy)]
enum SubscriptionKind {
  PubSub,
  Request,
  Both,
}

type GroupSlot<T> = (Arc<AtomicUsize>, Vec<(u64, T)>);

#[derive(Clone)]
struct TopicBucket<T> {
  ungrouped: Vec<(u64, T)>,
  groups: FxHashMap<String, GroupSlot<T>>,
}

impl<T> Default for TopicBucket<T> {
  fn default() -> Self {
    Self { ungrouped: Vec::new(), groups: FxHashMap::default() }
  }
}

impl<T> TopicBucket<T> {
  fn is_empty(&self) -> bool {
    self.ungrouped.is_empty() && self.groups.is_empty()
  }

  fn len(&self) -> usize {
    self.ungrouped.len() + self.groups.values().map(|(_, list)| list.len()).sum::<usize>()
  }

  fn insert(&mut self, id: u64, group: Option<(&str, Arc<AtomicUsize>)>, item: T) {
    match group {
      None => self.ungrouped.push((id, item)),
      Some((g, cursor)) => {
        if let Some((_, list)) = self.groups.get_mut(g) {
          list.push((id, item));
        } else {
          self.groups.insert(g.to_owned(), (cursor, vec![(id, item)]));
        }
      }
    }
  }

  fn remove(&mut self, id: u64, group: Option<&str>) -> bool {
    match group {
      None => {
        if let Ok(idx) = self.ungrouped.binary_search_by_key(&id, |(sid, _)| *sid) {
          self.ungrouped.remove(idx);
          true
        } else {
          false
        }
      }
      Some(g) => {
        let mut removed = false;
        if let Some((_, list)) = self.groups.get_mut(g) {
          if let Ok(idx) = list.binary_search_by_key(&id, |(sid, _)| *sid) {
            list.remove(idx);
            removed = true;
          }
          if list.is_empty() {
            self.groups.remove(g);
          }
        }
        removed
      }
    }
  }
}

fn acquire_group_cursor(cursors: &mut FxHashMap<String, (Arc<AtomicUsize>, usize)>, group: &str) -> Arc<AtomicUsize> {
  if let Some((cursor, count)) = cursors.get_mut(group) {
    *count += 1;
    return Arc::clone(cursor);
  }
  let cursor = Arc::new(AtomicUsize::new(0));
  cursors.insert(group.to_owned(), (Arc::clone(&cursor), 1));
  cursor
}

fn release_group_cursor(cursors: &mut FxHashMap<String, (Arc<AtomicUsize>, usize)>, group: &str) {
  if let Some((_, count)) = cursors.get_mut(group) {
    *count = count.saturating_sub(1);
    if *count == 0 {
      cursors.remove(group);
    }
  }
}

struct CachedRoute<T> {
  ungrouped: Vec<T>,
  groups: Vec<(Arc<AtomicUsize>, Vec<T>)>,
}

type WildcardCache<T> = Arc<RwLock<FxHashMap<String, Arc<CachedRoute<T>>>>>;

struct RoutingSnapshot {
  pubsub: Arc<TopicTrie<TopicBucket<PubSubSubscriber>>>,
  request_handlers: Arc<TopicTrie<TopicBucket<AsyncRequestHandler>>>,
  pubsub_wildcard_cache: WildcardCache<PubSubSubscriber>,
  request_wildcard_cache: WildcardCache<AsyncRequestHandler>,
}

impl RoutingSnapshot {
  fn empty() -> Self {
    Self {
      pubsub: Arc::new(TopicTrie::default()),
      request_handlers: Arc::new(TopicTrie::default()),
      pubsub_wildcard_cache: Arc::new(RwLock::new(FxHashMap::default())),
      request_wildcard_cache: Arc::new(RwLock::new(FxHashMap::default())),
    }
  }
}

struct RoutingRegistry {
  next_sub_id: u64,
  pubsub: TopicTrie<TopicBucket<PubSubSubscriber>>,
  request_handlers: TopicTrie<TopicBucket<AsyncRequestHandler>>,
  pubsub_group_cursors: FxHashMap<String, (Arc<AtomicUsize>, usize)>,
  request_group_cursors: FxHashMap<String, (Arc<AtomicUsize>, usize)>,
}

impl RoutingRegistry {
  fn new() -> Self {
    Self { next_sub_id: 1, pubsub: TopicTrie::default(), request_handlers: TopicTrie::default(), pubsub_group_cursors: FxHashMap::default(), request_group_cursors: FxHashMap::default() }
  }

  fn alloc_id(&mut self) -> u64 {
    let id = self.next_sub_id;
    self.next_sub_id = self.next_sub_id.wrapping_add(1);
    id
  }

  fn publish_snapshot(&self, snapshot: &RwLock<Arc<RoutingSnapshot>>, update_pubsub: bool, update_request: bool) {
    let mut slot = write(snapshot);
    let prev = &**slot;
    let (pubsub, pubsub_wildcard_cache) =
      if update_pubsub { (Arc::new(self.pubsub.clone()), Arc::new(RwLock::new(FxHashMap::default()))) } else { (Arc::clone(&prev.pubsub), Arc::clone(&prev.pubsub_wildcard_cache)) };
    let (request_handlers, request_wildcard_cache) = if update_request {
      (Arc::new(self.request_handlers.clone()), Arc::new(RwLock::new(FxHashMap::default())))
    } else {
      (Arc::clone(&prev.request_handlers), Arc::clone(&prev.request_wildcard_cache))
    };
    *slot = Arc::new(RoutingSnapshot { pubsub, request_handlers, pubsub_wildcard_cache, request_wildcard_cache });
  }

  fn remove_subscription(&mut self, snapshot: &RwLock<Arc<RoutingSnapshot>>, topic: &str, queue_group: Option<&str>, id: u64, kind: SubscriptionKind) {
    let mut removed_pubsub = false;
    if matches!(kind, SubscriptionKind::PubSub | SubscriptionKind::Both) {
      self.pubsub.mutate_and_prune(topic, |bucket| {
        removed_pubsub = bucket.remove(id, queue_group);
        bucket.is_empty()
      });
      if removed_pubsub && let Some(g) = queue_group {
        release_group_cursor(&mut self.pubsub_group_cursors, g);
      }
    }
    let mut removed_req = false;
    if matches!(kind, SubscriptionKind::Request | SubscriptionKind::Both) {
      self.request_handlers.mutate_and_prune(topic, |bucket| {
        removed_req = bucket.remove(id, queue_group);
        bucket.is_empty()
      });
      if removed_req && let Some(g) = queue_group {
        release_group_cursor(&mut self.request_group_cursors, g);
      }
    }
    if removed_pubsub || removed_req {
      self.publish_snapshot(snapshot, removed_pubsub, removed_req);
    }
  }
}

/// RAII subscription guard for [`MemoryMessagingBackend`]. Dropping unregisters the subscriber.
pub struct MessagingSubscription {
  registry: Arc<Mutex<RoutingRegistry>>,
  snapshot: Arc<RwLock<Arc<RoutingSnapshot>>>,
  topic: String,
  queue_group: Option<String>,
  id: u64,
  kind: SubscriptionKind,
  active: bool,
}

impl MessagingSubscription {
  pub fn topic(&self) -> &str {
    &self.topic
  }
  pub fn queue_group(&self) -> Option<&str> {
    self.queue_group.as_deref()
  }
  pub fn unsubscribe(mut self) {
    if self.active {
      self.active = false;
      lock(&self.registry).remove_subscription(&self.snapshot, &self.topic, self.queue_group.as_deref(), self.id, self.kind);
    }
  }
}

impl Drop for MessagingSubscription {
  fn drop(&mut self) {
    if self.active {
      self.active = false;
      lock(&self.registry).remove_subscription(&self.snapshot, &self.topic, self.queue_group.as_deref(), self.id, self.kind);
    }
  }
}

/// In-memory [`MessagingBackend`] with O(1) exact topic routing, wildcard trie matching, and round-robin queue groups.
pub struct MemoryMessagingBackend {
  next_conn_id: AtomicU64,
  connections: RwLock<FxHashSet<String>>,
  registry: Arc<Mutex<RoutingRegistry>>,
  snapshot: Arc<RwLock<Arc<RoutingSnapshot>>>,
}

impl Default for MemoryMessagingBackend {
  fn default() -> Self {
    Self::new()
  }
}

impl MemoryMessagingBackend {
  pub fn new() -> Self {
    Self {
      next_conn_id: AtomicU64::new(1),
      connections: RwLock::new(FxHashSet::default()),
      registry: Arc::new(Mutex::new(RoutingRegistry::new())),
      snapshot: Arc::new(RwLock::new(Arc::new(RoutingSnapshot::empty()))),
    }
  }

  fn inactive_sub(&self, topic: String, kind: SubscriptionKind) -> MessagingSubscription {
    MessagingSubscription { registry: Arc::clone(&self.registry), snapshot: Arc::clone(&self.snapshot), topic, queue_group: None, id: 0, kind, active: false }
  }

  fn validate_group_sub(topic: &str, queue_group: &str) -> Result<(), MessagingError> {
    validate_messaging_topic_pattern(topic).map_err(MessagingError::InvalidData)?;
    validate_queue_group(queue_group).map_err(MessagingError::InvalidData)
  }

  fn insert_pubsub(&self, topic: String, queue_group: Option<String>, subscriber: PubSubSubscriber) -> MessagingSubscription {
    let mut guard = lock(&self.registry);
    let id = guard.alloc_id();
    let group_entry = queue_group.as_deref().map(|g| {
      let cursor = acquire_group_cursor(&mut guard.pubsub_group_cursors, g);
      (g, cursor)
    });
    guard.pubsub.get_or_insert_with(&topic, TopicBucket::default).insert(id, group_entry, subscriber);
    guard.publish_snapshot(&self.snapshot, true, false);
    MessagingSubscription { registry: Arc::clone(&self.registry), snapshot: Arc::clone(&self.snapshot), topic, queue_group, id, kind: SubscriptionKind::PubSub, active: true }
  }

  fn insert_request_handler(&self, topic: String, queue_group: Option<String>, handler: AsyncRequestHandler) -> MessagingSubscription {
    let mut guard = lock(&self.registry);
    let id = guard.alloc_id();
    let group_entry = queue_group.as_deref().map(|g| {
      let cursor = acquire_group_cursor(&mut guard.request_group_cursors, g);
      (g, cursor)
    });
    guard.request_handlers.get_or_insert_with(&topic, TopicBucket::default).insert(id, group_entry, handler);
    guard.publish_snapshot(&self.snapshot, false, true);
    MessagingSubscription { registry: Arc::clone(&self.registry), snapshot: Arc::clone(&self.snapshot), topic, queue_group, id, kind: SubscriptionKind::Request, active: true }
  }

  fn insert_plugin(&self, topic: String, queue_group: Option<String>, handle: WasmPluginHandle) -> MessagingSubscription {
    let pub_handle = handle.clone();
    let req_handle = handle;
    let mut guard = lock(&self.registry);
    let id = guard.alloc_id();
    let pub_group = queue_group.as_deref().map(|g| {
      let cursor = acquire_group_cursor(&mut guard.pubsub_group_cursors, g);
      (g, cursor)
    });
    let req_group = queue_group.as_deref().map(|g| {
      let cursor = acquire_group_cursor(&mut guard.request_group_cursors, g);
      (g, cursor)
    });
    guard.pubsub.get_or_insert_with(&topic, TopicBucket::default).insert(
      id,
      pub_group,
      PubSubSubscriber::Handler(Arc::new(move |msg| {
        let h = pub_handle.clone();
        Box::pin(async move { h.handle_wasi_messaging_message(msg).await.map(|_| ()).map_err(|e| MessagingError::Other(e.to_string())) })
      })),
    );
    guard.request_handlers.get_or_insert_with(&topic, TopicBucket::default).insert(
      id,
      req_group,
      Arc::new(move |msg| {
        let h = req_handle.clone();
        Box::pin(async move { h.handle_wasi_messaging_message(msg).await.map_err(|e| MessagingError::Other(e.to_string())) })
      }),
    );
    guard.publish_snapshot(&self.snapshot, true, true);
    MessagingSubscription { registry: Arc::clone(&self.registry), snapshot: Arc::clone(&self.snapshot), topic, queue_group, id, kind: SubscriptionKind::Both, active: true }
  }

  /// Subscribes a bounded Tokio channel to `topic` (exact or NATS wildcard pattern) for published messages.
  pub fn subscribe_channel(&self, topic: impl Into<String>, capacity: usize) -> (MessagingSubscription, mpsc::Receiver<BrokerMessage>) {
    let topic = topic.into();
    let (tx, rx) = mpsc::channel(capacity.max(1));
    if validate_messaging_topic_pattern(&topic).is_err() {
      return (self.inactive_sub(topic, SubscriptionKind::PubSub), rx);
    }
    (self.insert_pubsub(topic, None, PubSubSubscriber::Channel(tx)), rx)
  }

  /// Subscribes a bounded Tokio channel to `topic` in `queue_group` for round-robin published messages.
  pub fn subscribe_channel_in_group(
    &self, topic: impl Into<String>, queue_group: impl Into<String>, capacity: usize,
  ) -> Result<(MessagingSubscription, mpsc::Receiver<BrokerMessage>), MessagingError> {
    let (topic, queue_group) = (topic.into(), queue_group.into());
    Self::validate_group_sub(&topic, &queue_group)?;
    let (tx, rx) = mpsc::channel(capacity.max(1));
    Ok((self.insert_pubsub(topic, Some(queue_group), PubSubSubscriber::Channel(tx)), rx))
  }

  /// Subscribes an async pub/sub handler to `topic` (exact or NATS wildcard pattern).
  pub fn subscribe_handler<F>(&self, topic: impl Into<String>, handler: F) -> MessagingSubscription
  where
    F: Fn(BrokerMessage) -> BoxFuture<'static, Result<(), MessagingError>> + Send + Sync + 'static,
  {
    let topic = topic.into();
    if validate_messaging_topic_pattern(&topic).is_err() {
      return self.inactive_sub(topic, SubscriptionKind::PubSub);
    }
    self.insert_pubsub(topic, None, PubSubSubscriber::Handler(Arc::new(handler)))
  }

  /// Subscribes an async pub/sub handler to `topic` in `queue_group` for round-robin delivery.
  pub fn subscribe_handler_in_group<F>(&self, topic: impl Into<String>, queue_group: impl Into<String>, handler: F) -> Result<MessagingSubscription, MessagingError>
  where
    F: Fn(BrokerMessage) -> BoxFuture<'static, Result<(), MessagingError>> + Send + Sync + 'static,
  {
    let (topic, queue_group) = (topic.into(), queue_group.into());
    Self::validate_group_sub(&topic, &queue_group)?;
    Ok(self.insert_pubsub(topic, Some(queue_group), PubSubSubscriber::Handler(Arc::new(handler))))
  }

  /// Registers an async request-reply handler for `topic` (exact or NATS wildcard pattern).
  pub fn register_request_handler<F>(&self, topic: impl Into<String>, handler: F) -> MessagingSubscription
  where
    F: Fn(BrokerMessage) -> BoxFuture<'static, Result<Vec<BrokerMessage>, MessagingError>> + Send + Sync + 'static,
  {
    let topic = topic.into();
    if validate_messaging_topic_pattern(&topic).is_err() {
      return self.inactive_sub(topic, SubscriptionKind::Request);
    }
    self.insert_request_handler(topic, None, Arc::new(handler))
  }

  /// Registers an async request-reply handler for `topic` in `queue_group` for round-robin load sharing.
  pub fn register_request_handler_in_group<F>(&self, topic: impl Into<String>, queue_group: impl Into<String>, handler: F) -> Result<MessagingSubscription, MessagingError>
  where
    F: Fn(BrokerMessage) -> BoxFuture<'static, Result<Vec<BrokerMessage>, MessagingError>> + Send + Sync + 'static,
  {
    let (topic, queue_group) = (topic.into(), queue_group.into());
    Self::validate_group_sub(&topic, &queue_group)?;
    Ok(self.insert_request_handler(topic, Some(queue_group), Arc::new(handler)))
  }

  /// Subscribes a `WasiMessagingHandler` plugin component to `topic` for both pub/sub and request-reply delivery.
  pub fn subscribe_plugin(&self, topic: impl Into<String>, handle: WasmPluginHandle) -> MessagingSubscription {
    let topic = topic.into();
    if validate_messaging_topic_pattern(&topic).is_err() {
      return self.inactive_sub(topic, SubscriptionKind::Both);
    }
    self.insert_plugin(topic, None, handle)
  }

  /// Subscribes a `WasiMessagingHandler` plugin component to `topic` in `queue_group` for round-robin pub/sub and request-reply delivery.
  pub fn subscribe_plugin_in_group(&self, topic: impl Into<String>, queue_group: impl Into<String>, handle: WasmPluginHandle) -> Result<MessagingSubscription, MessagingError> {
    let (topic, queue_group) = (topic.into(), queue_group.into());
    Self::validate_group_sub(&topic, &queue_group)?;
    Ok(self.insert_plugin(topic, Some(queue_group), handle))
  }

  /// Returns the number of active pub/sub subscribers registered on exact or wildcard `topic`.
  pub fn subscriber_count(&self, topic: &str) -> usize {
    read(&self.snapshot).pubsub.get_pattern(topic).map_or(0, TopicBucket::len)
  }

  /// Returns the number of active request-reply handlers registered on exact or wildcard `topic`.
  pub fn request_handler_count(&self, topic: &str) -> usize {
    read(&self.snapshot).request_handlers.get_pattern(topic).map_or(0, TopicBucket::len)
  }
}

fn push_pubsub(sub: &PubSubSubscriber, channels: &mut Vec<mpsc::Sender<BrokerMessage>>, handlers: &mut Vec<AsyncPubSubHandler>) {
  match sub {
    PubSubSubscriber::Channel(tx) => channels.push(tx.clone()),
    PubSubSubscriber::Handler(h) => handlers.push(Arc::clone(h)),
  }
}

fn resolve_cached_wildcard_route<T: Clone>(trie: &TopicTrie<TopicBucket<T>>, cache: &RwLock<FxHashMap<String, Arc<CachedRoute<T>>>>, topic: &str) -> Arc<CachedRoute<T>> {
  if let Some(hit) = read(cache).get(topic) {
    return Arc::clone(hit);
  }
  let mut ungrouped = Vec::new();
  let mut group_candidates: FxHashMap<&str, GroupSlot<T>> = FxHashMap::default();
  trie.for_each_match(topic, |bucket| {
    for (_, item) in &bucket.ungrouped {
      ungrouped.push(item.clone());
    }
    for (group, (cursor, members)) in &bucket.groups {
      let entry = group_candidates.entry(group.as_str()).or_insert_with(|| (Arc::clone(cursor), Vec::new()));
      for (sid, item) in members {
        entry.1.push((*sid, item.clone()));
      }
    }
  });
  let mut groups = Vec::with_capacity(group_candidates.len());
  for (_, (cursor, mut members)) in group_candidates {
    if members.is_empty() {
      continue;
    }
    if members.len() > 1 {
      members.sort_unstable_by_key(|(sid, _)| *sid);
    }
    groups.push((cursor, members.into_iter().map(|(_, item)| item).collect()));
  }
  let route = Arc::new(CachedRoute { ungrouped, groups });
  let mut guard = write(cache);
  if let Some(existing) = guard.get(topic) {
    return Arc::clone(existing);
  }
  if guard.len() < MAX_WILDCARD_ROUTE_CACHE_ENTRIES {
    guard.insert(topic.to_owned(), Arc::clone(&route));
  }
  route
}

fn resolve_pubsub_targets(snap: &RoutingSnapshot, topic: &str) -> (Vec<mpsc::Sender<BrokerMessage>>, Vec<AsyncPubSubHandler>) {
  let mut channels = Vec::new();
  let mut handlers = Vec::new();
  if snap.pubsub.wildcard_count() == 0 {
    let Some(bucket) = snap.pubsub.get_exact(topic) else {
      return (channels, handlers);
    };
    for (_, sub) in &bucket.ungrouped {
      push_pubsub(sub, &mut channels, &mut handlers);
    }
    for (cursor, members) in bucket.groups.values() {
      if !members.is_empty() {
        let idx = cursor.fetch_add(1, Ordering::Relaxed) % members.len();
        push_pubsub(&members[idx].1, &mut channels, &mut handlers);
      }
    }
    return (channels, handlers);
  }
  let route = resolve_cached_wildcard_route(&snap.pubsub, &snap.pubsub_wildcard_cache, topic);
  for sub in &route.ungrouped {
    push_pubsub(sub, &mut channels, &mut handlers);
  }
  for (cursor, members) in &route.groups {
    let idx = cursor.fetch_add(1, Ordering::Relaxed) % members.len();
    push_pubsub(&members[idx], &mut channels, &mut handlers);
  }
  (channels, handlers)
}

fn resolve_request_targets(snap: &RoutingSnapshot, topic: &str) -> Vec<AsyncRequestHandler> {
  let mut handlers = Vec::new();
  if snap.request_handlers.wildcard_count() == 0 {
    let Some(bucket) = snap.request_handlers.get_exact(topic) else {
      return handlers;
    };
    handlers.reserve(bucket.ungrouped.len() + bucket.groups.len());
    for (_, h) in &bucket.ungrouped {
      handlers.push(Arc::clone(h));
    }
    for (cursor, members) in bucket.groups.values() {
      if !members.is_empty() {
        let idx = cursor.fetch_add(1, Ordering::Relaxed) % members.len();
        handlers.push(Arc::clone(&members[idx].1));
      }
    }
    return handlers;
  }
  let route = resolve_cached_wildcard_route(&snap.request_handlers, &snap.request_wildcard_cache, topic);
  handlers.reserve(route.ungrouped.len() + route.groups.len());
  for h in &route.ungrouped {
    handlers.push(Arc::clone(h));
  }
  for (cursor, members) in &route.groups {
    let idx = cursor.fetch_add(1, Ordering::Relaxed) % members.len();
    handlers.push(Arc::clone(&members[idx]));
  }
  handlers
}

impl MessagingBackend for MemoryMessagingBackend {
  fn connect(&self, broker_name: &str) -> BoxFuture<'static, Result<String, MessagingError>> {
    if broker_name.len() > DEFAULT_MAX_MESSAGING_TOPIC_BYTES || broker_name.as_bytes().contains(&0) {
      return Box::pin(std::future::ready(Err(MessagingError::InvalidData("invalid broker name".to_owned()))));
    }
    let id = format!("mem-{}", self.next_conn_id.fetch_add(1, Ordering::Relaxed));
    write(&self.connections).insert(id.clone());
    Box::pin(std::future::ready(Ok(id)))
  }

  fn disconnect(&self, connection_id: &str) -> BoxFuture<'static, Result<(), MessagingError>> {
    let removed = write(&self.connections).remove(connection_id);
    if removed { Box::pin(std::future::ready(Ok(()))) } else { Box::pin(std::future::ready(Err(MessagingError::Connection("messaging client is already disconnected".to_owned())))) }
  }

  fn publish(&self, connection_id: &str, topic: String, mut message: BrokerMessage) -> BoxFuture<'static, Result<(), MessagingError>> {
    if let Err(err) = validate_messaging_topic(&topic) {
      return Box::pin(std::future::ready(Err(MessagingError::InvalidData(err))));
    }
    if !read(&self.connections).contains(connection_id) {
      return Box::pin(std::future::ready(Err(MessagingError::Connection("messaging client is disconnected".to_owned()))));
    }
    let snap = Arc::clone(&read(&self.snapshot));
    let (channels, handlers) = resolve_pubsub_targets(&snap, &topic);
    if channels.is_empty() && handlers.is_empty() {
      return Box::pin(std::future::ready(Ok(())));
    }
    message.topic = Some(topic);
    if handlers.is_empty() {
      let mut iter = channels.into_iter();
      if let Some(last) = iter.next_back() {
        for tx in iter {
          let _ = tx.try_send(message.clone());
        }
        let _ = last.try_send(message);
      }
      return Box::pin(std::future::ready(Ok(())));
    }
    for tx in channels {
      let _ = tx.try_send(message.clone());
    }
    Box::pin(async move {
      let mut iter = handlers.into_iter();
      if let Some(last) = iter.next_back() {
        if iter.len() == 0 {
          return last(message).await;
        }
        let mut futs = Vec::with_capacity(iter.len() + 1);
        for handler in iter {
          futs.push(handler(message.clone()));
        }
        futs.push(last(message));
        try_join_all(futs).await?;
      }
      Ok(())
    })
  }

  fn request(&self, connection_id: &str, topic: String, mut message: BrokerMessage, options: Option<BrokerRequestOptions>) -> BoxFuture<'static, Result<Vec<BrokerMessage>, MessagingError>> {
    if let Err(err) = validate_messaging_topic(&topic) {
      return Box::pin(std::future::ready(Err(MessagingError::InvalidData(err))));
    }
    if !read(&self.connections).contains(connection_id) {
      return Box::pin(std::future::ready(Err(MessagingError::Connection("messaging client is disconnected".to_owned()))));
    }
    let expected = options.and_then(|o| o.expected_replies).unwrap_or(1).min(DEFAULT_MAX_MESSAGING_EXPECTED_REPLIES) as usize;
    if expected == 0 {
      return Box::pin(std::future::ready(Ok(Vec::new())));
    }
    let snap = Arc::clone(&read(&self.snapshot));
    let handlers = resolve_request_targets(&snap, &topic);
    if handlers.is_empty() {
      return Box::pin(std::future::ready(Err(MessagingError::Other(format!("no responders for topic \"{topic}\"")))));
    }
    message.topic = Some(topic);
    let timeout_ms = options.and_then(|o| o.timeout_ms).unwrap_or(DEFAULT_MESSAGING_REQUEST_TIMEOUT_MS).min(DEFAULT_MAX_MESSAGING_REQUEST_TIMEOUT_MS);
    let timeout = Duration::from_millis(u64::from(timeout_ms));
    Box::pin(async move {
      let fut = async move {
        let mut replies = Vec::with_capacity(expected.min(handlers.len()));
        let mut msg = Some(message);
        let mut iter = handlers.into_iter().peekable();
        while let Some(handler) = iter.next() {
          if replies.len() >= expected {
            break;
          }
          let req_msg = if iter.peek().is_none() { msg.take().unwrap_or_default() } else { msg.as_ref().cloned().unwrap_or_default() };
          let batch = handler(req_msg).await?;
          for reply in batch {
            if replies.len() >= expected {
              break;
            }
            replies.push(reply);
          }
        }
        Ok::<Vec<BrokerMessage>, MessagingError>(replies)
      };
      tokio::time::timeout(timeout, fut).await.map_err(|_| MessagingError::Timeout)?
    })
  }
}
