use crate::{
  runtime::WasmPluginHandle,
  topic_trie::{DEFAULT_MAX_MESSAGING_TOPIC_BYTES, TopicTrie, validate_messaging_topic, validate_messaging_topic_pattern, validate_queue_group},
};
use cordis_core::{
  LruCache,
  lock::{lock, read, write},
};
use cordis_integrity::fxhash::{FxHashMap, FxHashSet, FxHasher};
use futures_util::{
  future::{BoxFuture, try_join_all},
  stream::{FuturesUnordered, StreamExt},
};
use std::{
  hash::Hasher,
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
const WILDCARD_CACHE_SHARDS: usize = 16;
const WILDCARD_CACHE_SHARD_CAP: usize = MAX_WILDCARD_ROUTE_CACHE_ENTRIES / WILDCARD_CACHE_SHARDS;

pub use crate::wire::cloud::{BrokerRequestOptions, MessagingError};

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

const SMALL_GROUP_REF_CAP: usize = 8;

enum SmallRefBuf<'a, T, const N: usize> {
  Inline { items: [Option<&'a T>; N], len: usize },
  Spilled(Vec<&'a T>),
}

impl<'a, T, const N: usize> SmallRefBuf<'a, T, N> {
  #[inline]
  fn new() -> Self {
    Self::Inline { items: [None; N], len: 0 }
  }

  #[inline]
  fn push(&mut self, item: &'a T) {
    match self {
      Self::Inline { items, len } => {
        if *len < N {
          items[*len] = Some(item);
          *len += 1;
        } else {
          let mut vec = Vec::with_capacity(N * 2);
          vec.extend(items.iter().flatten().copied());
          vec.push(item);
          *self = Self::Spilled(vec);
        }
      }
      Self::Spilled(vec) => vec.push(item),
    }
  }

  #[inline]
  fn len(&self) -> usize {
    match self {
      Self::Inline { len, .. } => *len,
      Self::Spilled(vec) => vec.len(),
    }
  }

  #[inline]
  fn is_empty(&self) -> bool {
    self.len() == 0
  }

  #[inline]
  fn first(&self) -> Option<&'a T> {
    match self {
      Self::Inline { items, len } => (*len > 0).then(|| items[0]).flatten(),
      Self::Spilled(vec) => vec.first().copied(),
    }
  }

  #[inline]
  fn iter(&self) -> impl Iterator<Item = &'a T> {
    let (inline, spilled) = match self {
      Self::Inline { items, len } => (Some(&items[..*len]), None),
      Self::Spilled(vec) => (None, Some(vec.as_slice())),
    };
    inline.into_iter().flat_map(|slice| slice.iter().flatten().copied()).chain(spilled.into_iter().flat_map(|slice| slice.iter().copied()))
  }
}

fn insert_group_member<T>(groups: &mut FxHashMap<String, GroupSlot<T>>, id: u64, group: &str, cursor: Arc<AtomicUsize>, item: T) {
  if let Some((_, list)) = groups.get_mut(group) {
    list.push((id, item));
  } else {
    groups.insert(group.to_owned(), (cursor, vec![(id, item)]));
  }
}

fn remove_group_member<T>(groups: &mut FxHashMap<String, GroupSlot<T>>, id: u64, group: &str) -> bool {
  let mut removed = false;
  if let Some((_, list)) = groups.get_mut(group) {
    if let Ok(idx) = list.binary_search_by_key(&id, |(sid, _)| *sid) {
      list.remove(idx);
      removed = true;
    }
    if list.is_empty() {
      groups.remove(group);
    }
  }
  removed
}

#[derive(Clone, Default)]
struct PubSubBucket {
  channel_ids: Vec<u64>,
  channels: Vec<mpsc::Sender<BrokerMessage>>,
  handler_ids: Vec<u64>,
  handlers: Vec<AsyncPubSubHandler>,
  groups: FxHashMap<String, GroupSlot<PubSubSubscriber>>,
}

impl PubSubBucket {
  fn is_empty(&self) -> bool {
    self.channels.is_empty() && self.handlers.is_empty() && self.groups.is_empty()
  }

  fn len(&self) -> usize {
    self.channels.len() + self.handlers.len() + self.groups.values().map(|(_, list)| list.len()).sum::<usize>()
  }

  fn insert(&mut self, id: u64, group: Option<(&str, Arc<AtomicUsize>)>, item: PubSubSubscriber) {
    match group {
      None => match item {
        PubSubSubscriber::Channel(tx) => {
          self.channel_ids.push(id);
          self.channels.push(tx);
        }
        PubSubSubscriber::Handler(h) => {
          self.handler_ids.push(id);
          self.handlers.push(h);
        }
      },
      Some((g, cursor)) => insert_group_member(&mut self.groups, id, g, cursor, item),
    }
  }

  fn remove(&mut self, id: u64, group: Option<&str>) -> bool {
    match group {
      None => {
        if let Ok(idx) = self.channel_ids.binary_search(&id) {
          self.channel_ids.remove(idx);
          self.channels.remove(idx);
          true
        } else if let Ok(idx) = self.handler_ids.binary_search(&id) {
          self.handler_ids.remove(idx);
          self.handlers.remove(idx);
          true
        } else {
          false
        }
      }
      Some(g) => remove_group_member(&mut self.groups, id, g),
    }
  }
}

#[derive(Clone, Default)]
struct RequestBucket {
  ungrouped_ids: Vec<u64>,
  ungrouped: Vec<AsyncRequestHandler>,
  groups: FxHashMap<String, GroupSlot<AsyncRequestHandler>>,
}

impl RequestBucket {
  fn is_empty(&self) -> bool {
    self.ungrouped.is_empty() && self.groups.is_empty()
  }

  fn len(&self) -> usize {
    self.ungrouped.len() + self.groups.values().map(|(_, list)| list.len()).sum::<usize>()
  }

  fn insert(&mut self, id: u64, group: Option<(&str, Arc<AtomicUsize>)>, item: AsyncRequestHandler) {
    match group {
      None => {
        self.ungrouped_ids.push(id);
        self.ungrouped.push(item);
      }
      Some((g, cursor)) => insert_group_member(&mut self.groups, id, g, cursor, item),
    }
  }

  fn remove(&mut self, id: u64, group: Option<&str>) -> bool {
    match group {
      None => {
        if let Ok(idx) = self.ungrouped_ids.binary_search(&id) {
          self.ungrouped_ids.remove(idx);
          self.ungrouped.remove(idx);
          true
        } else {
          false
        }
      }
      Some(g) => remove_group_member(&mut self.groups, id, g),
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

type CachedGroupRoutes<T> = Box<[(Arc<AtomicUsize>, Box<[T]>)]>;

struct CachedPubSubRoute {
  channels: Box<[mpsc::Sender<BrokerMessage>]>,
  handlers: Box<[AsyncPubSubHandler]>,
  groups: CachedGroupRoutes<PubSubSubscriber>,
}

struct CachedRequestRoute {
  ungrouped: Box<[AsyncRequestHandler]>,
  groups: CachedGroupRoutes<AsyncRequestHandler>,
}

struct ShardedWildcardCache<T> {
  shards: [Mutex<LruCache<Box<str>, Arc<T>>>; WILDCARD_CACHE_SHARDS],
}

impl<T> ShardedWildcardCache<T> {
  fn new() -> Self {
    Self { shards: std::array::from_fn(|_| Mutex::new(LruCache::with_capacity(WILDCARD_CACHE_SHARD_CAP))) }
  }

  #[inline]
  fn shard(&self, topic: &str) -> &Mutex<LruCache<Box<str>, Arc<T>>> {
    let mut h = FxHasher::new();
    h.write(topic.as_bytes());
    &self.shards[(h.finish_avalanching() as usize) & (WILDCARD_CACHE_SHARDS - 1)]
  }

  fn get_or_build(&self, topic: &str, build: impl FnOnce() -> T) -> Arc<T> {
    let shard = self.shard(topic);
    if let Some(hit) = lock(shard).get(topic) {
      return Arc::clone(hit);
    }
    let route = Arc::new(build());
    let mut guard = lock(shard);
    if let Some(existing) = guard.get(topic) {
      return Arc::clone(existing);
    }
    guard.insert(Box::from(topic), Arc::clone(&route));
    route
  }
}

struct RoutingSnapshot {
  pubsub: Arc<TopicTrie<PubSubBucket>>,
  request_handlers: Arc<TopicTrie<RequestBucket>>,
  pubsub_wildcard_cache: Arc<ShardedWildcardCache<CachedPubSubRoute>>,
  request_wildcard_cache: Arc<ShardedWildcardCache<CachedRequestRoute>>,
}

impl RoutingSnapshot {
  fn empty() -> Self {
    Self {
      pubsub: Arc::new(TopicTrie::default()),
      request_handlers: Arc::new(TopicTrie::default()),
      pubsub_wildcard_cache: Arc::new(ShardedWildcardCache::new()),
      request_wildcard_cache: Arc::new(ShardedWildcardCache::new()),
    }
  }
}

struct RoutingRegistry {
  next_sub_id: u64,
  pubsub: TopicTrie<PubSubBucket>,
  request_handlers: TopicTrie<RequestBucket>,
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
      if update_pubsub { (Arc::new(self.pubsub.clone()), Arc::new(ShardedWildcardCache::new())) } else { (Arc::clone(&prev.pubsub), Arc::clone(&prev.pubsub_wildcard_cache)) };
    let (request_handlers, request_wildcard_cache) =
      if update_request { (Arc::new(self.request_handlers.clone()), Arc::new(ShardedWildcardCache::new())) } else { (Arc::clone(&prev.request_handlers), Arc::clone(&prev.request_wildcard_cache)) };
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
  pub fn unsubscribe(self) {
    drop(self);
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

  fn new_active_sub(&self, topic: String, queue_group: Option<String>, id: u64, kind: SubscriptionKind) -> MessagingSubscription {
    MessagingSubscription { registry: Arc::clone(&self.registry), snapshot: Arc::clone(&self.snapshot), topic, queue_group, id, kind, active: true }
  }

  fn insert_pubsub_into_trie(trie: &mut TopicTrie<PubSubBucket>, cursors: &mut FxHashMap<String, (Arc<AtomicUsize>, usize)>, topic: &str, queue_group: Option<&str>, id: u64, item: PubSubSubscriber) {
    let group_entry = queue_group.map(|g| (g, acquire_group_cursor(cursors, g)));
    trie.get_or_insert_with(topic, PubSubBucket::default).insert(id, group_entry, item);
  }

  fn insert_request_into_trie(
    trie: &mut TopicTrie<RequestBucket>, cursors: &mut FxHashMap<String, (Arc<AtomicUsize>, usize)>, topic: &str, queue_group: Option<&str>, id: u64, item: AsyncRequestHandler,
  ) {
    let group_entry = queue_group.map(|g| (g, acquire_group_cursor(cursors, g)));
    trie.get_or_insert_with(topic, RequestBucket::default).insert(id, group_entry, item);
  }

  fn insert_pubsub(&self, topic: String, queue_group: Option<String>, subscriber: PubSubSubscriber) -> MessagingSubscription {
    let mut guard = lock(&self.registry);
    let id = guard.alloc_id();
    let RoutingRegistry { pubsub, pubsub_group_cursors, .. } = &mut *guard;
    Self::insert_pubsub_into_trie(pubsub, pubsub_group_cursors, &topic, queue_group.as_deref(), id, subscriber);
    guard.publish_snapshot(&self.snapshot, true, false);
    self.new_active_sub(topic, queue_group, id, SubscriptionKind::PubSub)
  }

  fn insert_request_handler(&self, topic: String, queue_group: Option<String>, handler: AsyncRequestHandler) -> MessagingSubscription {
    let mut guard = lock(&self.registry);
    let id = guard.alloc_id();
    let RoutingRegistry { request_handlers, request_group_cursors, .. } = &mut *guard;
    Self::insert_request_into_trie(request_handlers, request_group_cursors, &topic, queue_group.as_deref(), id, handler);
    guard.publish_snapshot(&self.snapshot, false, true);
    self.new_active_sub(topic, queue_group, id, SubscriptionKind::Request)
  }

  fn insert_plugin(&self, topic: String, queue_group: Option<String>, handle: WasmPluginHandle) -> MessagingSubscription {
    let (pub_handle, req_handle) = (handle.clone(), handle);
    let mut guard = lock(&self.registry);
    let id = guard.alloc_id();
    let RoutingRegistry { pubsub, pubsub_group_cursors, request_handlers, request_group_cursors, .. } = &mut *guard;
    Self::insert_pubsub_into_trie(
      pubsub,
      pubsub_group_cursors,
      &topic,
      queue_group.as_deref(),
      id,
      PubSubSubscriber::Handler(Arc::new(move |msg| {
        let h = pub_handle.clone();
        Box::pin(async move { h.handle_wasi_messaging_message(msg).await.map(|_| ()).map_err(|e| MessagingError::Other(e.to_string())) })
      })),
    );
    Self::insert_request_into_trie(
      request_handlers,
      request_group_cursors,
      &topic,
      queue_group.as_deref(),
      id,
      Arc::new(move |msg| {
        let h = req_handle.clone();
        Box::pin(async move { h.handle_wasi_messaging_message(msg).await.map_err(|e| MessagingError::Other(e.to_string())) })
      }),
    );
    guard.publish_snapshot(&self.snapshot, true, true);
    self.new_active_sub(topic, queue_group, id, SubscriptionKind::Both)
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
    read(&self.snapshot).pubsub.get_pattern(topic).map_or(0, PubSubBucket::len)
  }

  /// Returns the number of active request-reply handlers registered on exact or wildcard `topic`.
  pub fn request_handler_count(&self, topic: &str) -> usize {
    read(&self.snapshot).request_handlers.get_pattern(topic).map_or(0, RequestBucket::len)
  }
}

fn push_group_candidates<'a, T: Clone>(group_candidates: &mut FxHashMap<&'a str, GroupSlot<T>>, groups: &'a FxHashMap<String, GroupSlot<T>>) {
  for (group, (cursor, members)) in groups {
    let entry = group_candidates.entry(group.as_str()).or_insert_with(|| (Arc::clone(cursor), Vec::new()));
    for (sid, item) in members {
      entry.1.push((*sid, item.clone()));
    }
  }
}

#[inline]
fn take_or_clone_last<T: Clone + Default>(slot: &mut Option<T>, is_last: bool) -> T {
  if is_last { slot.take().unwrap_or_default() } else { slot.as_ref().cloned().unwrap_or_default() }
}

fn collect_sorted_groups<T>(group_candidates: FxHashMap<&str, GroupSlot<T>>) -> CachedGroupRoutes<T> {
  let mut groups = Vec::with_capacity(group_candidates.len());
  for (_, (cursor, mut members)) in group_candidates {
    if members.is_empty() {
      continue;
    }
    if members.len() > 1 {
      members.sort_unstable_by_key(|(sid, _)| *sid);
    }
    groups.push((cursor, members.into_iter().map(|(_, item)| item).collect::<Vec<_>>().into_boxed_slice()));
  }
  groups.into_boxed_slice()
}

fn build_cached_pubsub_route(trie: &TopicTrie<PubSubBucket>, topic: &str) -> CachedPubSubRoute {
  let mut channels = Vec::new();
  let mut handlers = Vec::new();
  let mut group_candidates: FxHashMap<&str, GroupSlot<PubSubSubscriber>> = FxHashMap::default();
  trie.for_each_match(topic, |bucket| {
    channels.extend(bucket.channels.iter().cloned());
    handlers.extend(bucket.handlers.iter().cloned());
    push_group_candidates(&mut group_candidates, &bucket.groups);
  });
  CachedPubSubRoute { channels: channels.into_boxed_slice(), handlers: handlers.into_boxed_slice(), groups: collect_sorted_groups(group_candidates) }
}

fn build_cached_request_route(trie: &TopicTrie<RequestBucket>, topic: &str) -> CachedRequestRoute {
  let mut ungrouped = Vec::new();
  let mut group_candidates: FxHashMap<&str, GroupSlot<AsyncRequestHandler>> = FxHashMap::default();
  trie.for_each_match(topic, |bucket| {
    ungrouped.extend(bucket.ungrouped.iter().cloned());
    push_group_candidates(&mut group_candidates, &bucket.groups);
  });
  CachedRequestRoute { ungrouped: ungrouped.into_boxed_slice(), groups: collect_sorted_groups(group_candidates) }
}

fn dispatch_pubsub_slices(
  channels: &[mpsc::Sender<BrokerMessage>], handlers: &[AsyncPubSubHandler], extra_channels: &SmallRefBuf<'_, mpsc::Sender<BrokerMessage>, SMALL_GROUP_REF_CAP>,
  extra_handlers: &SmallRefBuf<'_, AsyncPubSubHandler, SMALL_GROUP_REF_CAP>, message: BrokerMessage,
) -> BoxFuture<'static, Result<(), MessagingError>> {
  let total_channels = channels.len() + extra_channels.len();
  let total_handlers = handlers.len() + extra_handlers.len();
  if total_channels == 0 && total_handlers == 0 {
    return Box::pin(std::future::ready(Ok(())));
  }
  if total_handlers == 0 {
    let mut sent = 0usize;
    let mut msg = Some(message);
    for tx in channels.iter().chain(extra_channels.iter()) {
      sent += 1;
      let _ = tx.try_send(take_or_clone_last(&mut msg, sent == total_channels));
    }
    return Box::pin(std::future::ready(Ok(())));
  }
  for tx in channels.iter().chain(extra_channels.iter()) {
    let _ = tx.try_send(message.clone());
  }
  if total_handlers == 1 {
    if let Some(handler) = handlers.first().or_else(|| extra_handlers.first()) {
      return handler(message);
    }
    return Box::pin(std::future::ready(Ok(())));
  }
  let mut futs = Vec::with_capacity(total_handlers);
  let mut idx = 0usize;
  let mut msg = Some(message);
  for h in handlers.iter().chain(extra_handlers.iter()) {
    idx += 1;
    futs.push(h(take_or_clone_last(&mut msg, idx == total_handlers)));
  }
  Box::pin(async move {
    try_join_all(futs).await?;
    Ok(())
  })
}

fn dispatch_request_slices(
  ungrouped: &[AsyncRequestHandler], extra: &SmallRefBuf<'_, AsyncRequestHandler, SMALL_GROUP_REF_CAP>, message: BrokerMessage, expected: usize, timeout: Duration,
) -> BoxFuture<'static, Result<Vec<BrokerMessage>, MessagingError>> {
  let total = ungrouped.len() + extra.len();
  if total == 1 {
    if let Some(handler) = ungrouped.first().or_else(|| extra.first()) {
      let call = handler(message);
      return Box::pin(async move {
        let mut replies = tokio::time::timeout(timeout, call).await.map_err(|_| MessagingError::Timeout)??;
        replies.truncate(expected);
        Ok(replies)
      });
    }
    return Box::pin(std::future::ready(Ok(Vec::new())));
  }
  let mut futs = FuturesUnordered::new();
  let mut idx = 0usize;
  let mut msg = Some(message);
  for handler in ungrouped.iter().chain(extra.iter()) {
    idx += 1;
    futs.push(handler(take_or_clone_last(&mut msg, idx == total)));
  }
  Box::pin(async move {
    let gather = async move {
      let mut replies = Vec::with_capacity(expected.min(total));
      while let Some(res) = futs.next().await {
        for reply in res? {
          replies.push(reply);
          if replies.len() >= expected {
            return Ok::<Vec<BrokerMessage>, MessagingError>(replies);
          }
        }
      }
      Ok(replies)
    };
    tokio::time::timeout(timeout, gather).await.map_err(|_| MessagingError::Timeout)?
  })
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
    if snap.pubsub.wildcard_count() == 0 {
      let Some(bucket) = snap.pubsub.get_exact(&topic) else {
        return Box::pin(std::future::ready(Ok(())));
      };
      if bucket.is_empty() {
        return Box::pin(std::future::ready(Ok(())));
      }
      if bucket.groups.is_empty() {
        message.topic = Some(topic);
        return dispatch_pubsub_slices(&bucket.channels, &bucket.handlers, &SmallRefBuf::new(), &SmallRefBuf::new(), message);
      }
      let mut group_channels = SmallRefBuf::new();
      let mut group_handlers = SmallRefBuf::new();
      for (cursor, members) in bucket.groups.values() {
        if !members.is_empty() {
          let idx = cursor.fetch_add(1, Ordering::Relaxed) % members.len();
          match &members[idx].1 {
            PubSubSubscriber::Channel(tx) => group_channels.push(tx),
            PubSubSubscriber::Handler(h) => group_handlers.push(h),
          }
        }
      }
      if bucket.channels.is_empty() && bucket.handlers.is_empty() && group_channels.is_empty() && group_handlers.is_empty() {
        return Box::pin(std::future::ready(Ok(())));
      }
      message.topic = Some(topic);
      return dispatch_pubsub_slices(&bucket.channels, &bucket.handlers, &group_channels, &group_handlers, message);
    }
    let route = snap.pubsub_wildcard_cache.get_or_build(&topic, || build_cached_pubsub_route(&snap.pubsub, &topic));
    if route.channels.is_empty() && route.handlers.is_empty() && route.groups.is_empty() {
      return Box::pin(std::future::ready(Ok(())));
    }
    message.topic = Some(topic);
    if route.groups.is_empty() {
      return dispatch_pubsub_slices(&route.channels, &route.handlers, &SmallRefBuf::new(), &SmallRefBuf::new(), message);
    }
    let mut group_channels = SmallRefBuf::new();
    let mut group_handlers = SmallRefBuf::new();
    for (cursor, members) in &route.groups {
      let idx = cursor.fetch_add(1, Ordering::Relaxed) % members.len();
      match &members[idx] {
        PubSubSubscriber::Channel(tx) => group_channels.push(tx),
        PubSubSubscriber::Handler(h) => group_handlers.push(h),
      }
    }
    dispatch_pubsub_slices(&route.channels, &route.handlers, &group_channels, &group_handlers, message)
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
    let timeout_ms = options.and_then(|o| o.timeout_ms).unwrap_or(DEFAULT_MESSAGING_REQUEST_TIMEOUT_MS).min(DEFAULT_MAX_MESSAGING_REQUEST_TIMEOUT_MS);
    let timeout = Duration::from_millis(u64::from(timeout_ms));
    let snap = Arc::clone(&read(&self.snapshot));
    if snap.request_handlers.wildcard_count() == 0 {
      let Some(bucket) = snap.request_handlers.get_exact(&topic) else {
        return Box::pin(std::future::ready(Err(MessagingError::Other(format!("no responders for topic \"{topic}\"")))));
      };
      if bucket.is_empty() {
        return Box::pin(std::future::ready(Err(MessagingError::Other(format!("no responders for topic \"{topic}\"")))));
      }
      if bucket.groups.is_empty() {
        message.topic = Some(topic);
        return dispatch_request_slices(&bucket.ungrouped, &SmallRefBuf::new(), message, expected, timeout);
      }
      let mut group_handlers = SmallRefBuf::new();
      for (cursor, members) in bucket.groups.values() {
        if !members.is_empty() {
          let idx = cursor.fetch_add(1, Ordering::Relaxed) % members.len();
          group_handlers.push(&members[idx].1);
        }
      }
      if bucket.ungrouped.is_empty() && group_handlers.is_empty() {
        return Box::pin(std::future::ready(Err(MessagingError::Other(format!("no responders for topic \"{topic}\"")))));
      }
      message.topic = Some(topic);
      return dispatch_request_slices(&bucket.ungrouped, &group_handlers, message, expected, timeout);
    }
    let route = snap.request_wildcard_cache.get_or_build(&topic, || build_cached_request_route(&snap.request_handlers, &topic));
    if route.ungrouped.is_empty() && route.groups.is_empty() {
      return Box::pin(std::future::ready(Err(MessagingError::Other(format!("no responders for topic \"{topic}\"")))));
    }
    message.topic = Some(topic);
    if route.groups.is_empty() {
      return dispatch_request_slices(&route.ungrouped, &SmallRefBuf::new(), message, expected, timeout);
    }
    let mut group_handlers = SmallRefBuf::new();
    for (cursor, members) in &route.groups {
      let idx = cursor.fetch_add(1, Ordering::Relaxed) % members.len();
      group_handlers.push(&members[idx]);
    }
    dispatch_request_slices(&route.ungrouped, &group_handlers, message, expected, timeout)
  }
}
