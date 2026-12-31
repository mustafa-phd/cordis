use crate::runtime::WasmPluginHandle;
use cordis_core::lock::lock;
use cordis_integrity::fxhash::{FxHashMap, FxHashSet};
use futures_util::future::BoxFuture;
use std::{
  fmt,
  sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
  },
  time::Duration,
};
use tokio::sync::mpsc;

pub const DEFAULT_MAX_MESSAGING_TOPIC_BYTES: usize = 256;
pub const DEFAULT_MAX_MESSAGING_METADATA_ENTRIES: usize = 128;
pub const DEFAULT_MAX_MESSAGING_EXPECTED_REPLIES: u32 = 64;
pub const DEFAULT_MESSAGING_REQUEST_TIMEOUT_MS: u32 = 5_000;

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

/// Validates a `wasi:messaging` topic string before dispatching to a backend.
pub fn validate_messaging_topic(topic: &str) -> Result<(), String> {
  if topic.is_empty() || topic.trim().is_empty() {
    return Err("invalid messaging topic: cannot be empty".to_owned());
  }
  if topic.len() > DEFAULT_MAX_MESSAGING_TOPIC_BYTES {
    return Err(format!("invalid messaging topic: length {} exceeds maximum ({DEFAULT_MAX_MESSAGING_TOPIC_BYTES} bytes)", topic.len()));
  }
  if topic.as_bytes().contains(&0) {
    return Err("invalid messaging topic: contains NUL byte".to_owned());
  }
  Ok(())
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

enum PubSubSubscriber {
  Channel(mpsc::Sender<BrokerMessage>),
  Handler(AsyncPubSubHandler),
}

struct MemoryState {
  connections: FxHashSet<String>,
  pubsub: FxHashMap<String, Vec<(u64, PubSubSubscriber)>>,
  request_handlers: FxHashMap<String, Vec<(u64, AsyncRequestHandler)>>,
}

impl MemoryState {
  fn new() -> Self {
    Self { connections: FxHashSet::default(), pubsub: FxHashMap::default(), request_handlers: FxHashMap::default() }
  }
  fn remove_subscription(&mut self, topic: &str, id: u64) {
    if let Some(list) = self.pubsub.get_mut(topic) {
      list.retain(|(sid, _)| *sid != id);
      if list.is_empty() {
        self.pubsub.remove(topic);
      }
    }
    if let Some(list) = self.request_handlers.get_mut(topic) {
      list.retain(|(sid, _)| *sid != id);
      if list.is_empty() {
        self.request_handlers.remove(topic);
      }
    }
  }
}

/// RAII subscription guard for [`MemoryMessagingBackend`]. Dropping unregisters the subscriber.
pub struct MessagingSubscription {
  state: Arc<Mutex<MemoryState>>,
  topic: String,
  id: u64,
  active: bool,
}

impl MessagingSubscription {
  pub fn topic(&self) -> &str {
    &self.topic
  }
  pub fn unsubscribe(mut self) {
    if self.active {
      self.active = false;
      lock(&self.state).remove_subscription(&self.topic, self.id);
    }
  }
}

impl Drop for MessagingSubscription {
  fn drop(&mut self) {
    if self.active {
      self.active = false;
      lock(&self.state).remove_subscription(&self.topic, self.id);
    }
  }
}

/// In-memory [`MessagingBackend`] with O(1) exact topic routing via `FxHashMap`.
pub struct MemoryMessagingBackend {
  next_conn_id: AtomicU64,
  next_sub_id: AtomicU64,
  state: Arc<Mutex<MemoryState>>,
}

impl Default for MemoryMessagingBackend {
  fn default() -> Self {
    Self::new()
  }
}

impl MemoryMessagingBackend {
  pub fn new() -> Self {
    Self { next_conn_id: AtomicU64::new(1), next_sub_id: AtomicU64::new(1), state: Arc::new(Mutex::new(MemoryState::new())) }
  }

  fn alloc_sub(&self, topic: String) -> MessagingSubscription {
    let id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
    MessagingSubscription { state: Arc::clone(&self.state), topic, id, active: true }
  }

  /// Subscribes a bounded Tokio channel to `topic` for published messages.
  pub fn subscribe_channel(&self, topic: impl Into<String>, capacity: usize) -> (MessagingSubscription, mpsc::Receiver<BrokerMessage>) {
    let topic = topic.into();
    let (tx, rx) = mpsc::channel(capacity.max(1));
    let sub = self.alloc_sub(topic.clone());
    lock(&self.state).pubsub.entry(topic).or_default().push((sub.id, PubSubSubscriber::Channel(tx)));
    (sub, rx)
  }

  /// Subscribes an async pub/sub handler to `topic`.
  pub fn subscribe_handler<F>(&self, topic: impl Into<String>, handler: F) -> MessagingSubscription
  where
    F: Fn(BrokerMessage) -> BoxFuture<'static, Result<(), MessagingError>> + Send + Sync + 'static,
  {
    let topic = topic.into();
    let sub = self.alloc_sub(topic.clone());
    lock(&self.state).pubsub.entry(topic).or_default().push((sub.id, PubSubSubscriber::Handler(Arc::new(handler))));
    sub
  }

  /// Registers an async request-reply handler for `topic`.
  pub fn register_request_handler<F>(&self, topic: impl Into<String>, handler: F) -> MessagingSubscription
  where
    F: Fn(BrokerMessage) -> BoxFuture<'static, Result<Vec<BrokerMessage>, MessagingError>> + Send + Sync + 'static,
  {
    let topic = topic.into();
    let sub = self.alloc_sub(topic.clone());
    lock(&self.state).request_handlers.entry(topic).or_default().push((sub.id, Arc::new(handler)));
    sub
  }

  /// Subscribes a `WasiMessagingHandler` plugin component to `topic` for both pub/sub and request-reply delivery.
  pub fn subscribe_plugin(&self, topic: impl Into<String>, handle: WasmPluginHandle) -> MessagingSubscription {
    let topic = topic.into();
    let sub = self.alloc_sub(topic.clone());
    let pub_handle = handle.clone();
    let req_handle = handle;
    let mut guard = lock(&self.state);
    guard.pubsub.entry(topic.clone()).or_default().push((
      sub.id,
      PubSubSubscriber::Handler(Arc::new(move |msg| {
        let h = pub_handle.clone();
        Box::pin(async move { h.handle_wasi_messaging_message(msg).await.map(|_| ()).map_err(|e| MessagingError::Other(e.to_string())) })
      })),
    ));
    guard.request_handlers.entry(topic).or_default().push((
      sub.id,
      Arc::new(move |msg| {
        let h = req_handle.clone();
        Box::pin(async move { h.handle_wasi_messaging_message(msg).await.map_err(|e| MessagingError::Other(e.to_string())) })
      }),
    ));
    sub
  }

  /// Returns the number of active pub/sub subscribers on `topic`.
  pub fn subscriber_count(&self, topic: &str) -> usize {
    lock(&self.state).pubsub.get(topic).map_or(0, Vec::len)
  }

  /// Returns the number of active request-reply handlers on `topic`.
  pub fn request_handler_count(&self, topic: &str) -> usize {
    lock(&self.state).request_handlers.get(topic).map_or(0, Vec::len)
  }
}

impl MessagingBackend for MemoryMessagingBackend {
  fn connect(&self, broker_name: &str) -> BoxFuture<'static, Result<String, MessagingError>> {
    if broker_name.len() > DEFAULT_MAX_MESSAGING_TOPIC_BYTES || broker_name.as_bytes().contains(&0) {
      return Box::pin(std::future::ready(Err(MessagingError::InvalidData("invalid broker name".to_owned()))));
    }
    let id = format!("mem-{}", self.next_conn_id.fetch_add(1, Ordering::Relaxed));
    lock(&self.state).connections.insert(id.clone());
    Box::pin(std::future::ready(Ok(id)))
  }

  fn disconnect(&self, connection_id: &str) -> BoxFuture<'static, Result<(), MessagingError>> {
    let removed = lock(&self.state).connections.remove(connection_id);
    if removed { Box::pin(std::future::ready(Ok(()))) } else { Box::pin(std::future::ready(Err(MessagingError::Connection("messaging client is already disconnected".to_owned())))) }
  }

  fn publish(&self, connection_id: &str, topic: String, mut message: BrokerMessage) -> BoxFuture<'static, Result<(), MessagingError>> {
    if let Err(err) = validate_messaging_topic(&topic) {
      return Box::pin(std::future::ready(Err(MessagingError::InvalidData(err))));
    }
    message.topic = Some(topic.clone());
    let (channels, handlers) = {
      let guard = lock(&self.state);
      if !guard.connections.contains(connection_id) {
        return Box::pin(std::future::ready(Err(MessagingError::Connection("messaging client is disconnected".to_owned()))));
      }
      let Some(subs) = guard.pubsub.get(&topic) else {
        return Box::pin(std::future::ready(Ok(())));
      };
      let mut channels = Vec::new();
      let mut handlers = Vec::new();
      for (_, sub) in subs {
        match sub {
          PubSubSubscriber::Channel(tx) => channels.push(tx.clone()),
          PubSubSubscriber::Handler(h) => handlers.push(Arc::clone(h)),
        }
      }
      (channels, handlers)
    };
    Box::pin(async move {
      for tx in channels {
        let _ = tx.send(message.clone()).await;
      }
      for handler in handlers {
        handler(message.clone()).await?;
      }
      Ok(())
    })
  }

  fn request(&self, connection_id: &str, topic: String, mut message: BrokerMessage, options: Option<BrokerRequestOptions>) -> BoxFuture<'static, Result<Vec<BrokerMessage>, MessagingError>> {
    if let Err(err) = validate_messaging_topic(&topic) {
      return Box::pin(std::future::ready(Err(MessagingError::InvalidData(err))));
    }
    message.topic = Some(topic.clone());
    let handlers = {
      let guard = lock(&self.state);
      if !guard.connections.contains(connection_id) {
        return Box::pin(std::future::ready(Err(MessagingError::Connection("messaging client is disconnected".to_owned()))));
      }
      guard.request_handlers.get(&topic).map(|list| list.iter().map(|(_, h)| Arc::clone(h)).collect::<Vec<_>>()).unwrap_or_default()
    };
    let expected = options.and_then(|o| o.expected_replies).unwrap_or(1).min(DEFAULT_MAX_MESSAGING_EXPECTED_REPLIES) as usize;
    if expected == 0 {
      return Box::pin(std::future::ready(Ok(Vec::new())));
    }
    if handlers.is_empty() {
      return Box::pin(std::future::ready(Err(MessagingError::Other(format!("no responders for topic \"{topic}\"")))));
    }
    let timeout_ms = options.and_then(|o| o.timeout_ms).unwrap_or(DEFAULT_MESSAGING_REQUEST_TIMEOUT_MS);
    let timeout = Duration::from_millis(u64::from(timeout_ms));
    Box::pin(async move {
      let fut = async move {
        let mut replies = Vec::with_capacity(expected.min(handlers.len()));
        for handler in handlers {
          if replies.len() >= expected {
            break;
          }
          let batch = handler(message.clone()).await?;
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
