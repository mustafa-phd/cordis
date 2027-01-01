use super::{
  capability::{CapStringSet, CapabilitySource, OutboundHostMatcher, WasmCapabilitySet, format_capability_denial_with_source},
  handle::{WasmPluginHandleSlot, WasmPluginObserver},
  wire::{SharedWasmEvent, Wire},
};
use crate::{abi::is_reserved_service_name, limits::WasmResourceLimits};
use cordis_core::{
  lock::lock,
  {Context, Disposable},
};
use futures_util::future::BoxFuture;
use std::{
  collections::{HashMap, HashSet},
  sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering},
  sync::{Arc, LazyLock, Mutex},
};
use tokio::sync::mpsc;
use url::Url;
struct FiberSubEntry {
  wire: Arc<Wire>,
  seen_slots: HashSet<u64>,
}
struct FiberServiceEntry {
  wire: Arc<Wire>,
  ctx_disposable: Disposable,
}
#[derive(Default)]
struct RegistryInner {
  closed: bool,
  subs_by_topic: HashMap<String, FiberSubEntry>,
  provided_services: HashMap<String, FiberServiceEntry>,
  service_listener: Option<Disposable>,
}
pub(super) struct PluginResourceRegistry {
  fiber_id: u64,
  max_subscriptions: usize,
  max_provided_services: usize,
  next_slot_id: AtomicU64,
  service_epoch: Arc<AtomicU64>,
  service_listener_init: AtomicBool,
  provide_lock: Mutex<()>,
  inner: Mutex<RegistryInner>,
}
pub(super) const UNCACHED_SERVICE_EPOCH: u64 = u64::MAX;
impl PluginResourceRegistry {
  pub(super) fn new(ctx: &Context, max_subscriptions: usize, max_provided_services: usize) -> Arc<Self> {
    Arc::new(Self {
      fiber_id: ctx.fiber().id(),
      max_subscriptions,
      max_provided_services,
      next_slot_id: AtomicU64::new(1),
      service_epoch: Arc::new(AtomicU64::new(0)),
      service_listener_init: AtomicBool::new(false),
      provide_lock: Mutex::new(()),
      inner: Mutex::new(RegistryInner::default()),
    })
  }
  #[inline]
  pub(super) fn ensure_service_listener(&self, ctx: &Context) {
    if self.service_listener_init.load(Ordering::Acquire) {
      return;
    }
    self.register_service_listener_slow(ctx);
  }
  pub(super) fn fiber_id(&self) -> u64 {
    self.fiber_id
  }
  pub(super) fn service_epoch(&self) -> u64 {
    self.service_epoch.load(Ordering::Acquire)
  }
  pub(super) fn alloc_slot_id(&self) -> u64 {
    self.next_slot_id.fetch_add(1, Ordering::Relaxed)
  }
  fn check_capacity(closed: bool, len: usize, max: usize, kind: &str) -> Result<(), String> {
    if closed {
      Err("plugin resource registry is closed".into())
    } else if len >= max {
      Err(format!("{kind} limit exceeded: max {max} {kind}s allowed"))
    } else {
      Ok(())
    }
  }
  pub(super) fn close(&self) {
    self.service_epoch.store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
    lock(&self.inner).closed = true;
  }
  #[cold]
  fn register_service_listener_slow(&self, ctx: &Context) {
    let mut g = lock(&self.inner);
    if g.closed || self.service_listener_init.load(Ordering::Relaxed) {
      return;
    }
    let ep = Arc::clone(&self.service_epoch);
    let listener = ctx
      .on_service(move |_| {
        let _ = ep.try_update(Ordering::Release, Ordering::Acquire, |c| (c != UNCACHED_SERVICE_EPOCH).then(|| if c >= UNCACHED_SERVICE_EPOCH - 1 { UNCACHED_SERVICE_EPOCH } else { c + 1 }));
        Ok(())
      })
      .ok();
    if listener.is_none() {
      self.service_epoch.store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
    } else {
      g.service_listener = listener;
    }
    self.service_listener_init.store(true, Ordering::Release);
  }
  pub(super) fn subscribe(&self, slot_id: u64, root: &Context, topic: String, event_tx: mpsc::Sender<SharedWasmEvent>, observer: Option<WasmPluginObserver>) -> Result<(), String> {
    {
      let mut g = lock(&self.inner);
      if !g.closed
        && let Some(entry) = g.subs_by_topic.get_mut(&topic)
      {
        entry.seen_slots.insert(slot_id);
        return Ok(());
      }
      Self::check_capacity(g.closed, g.subs_by_topic.len(), self.max_subscriptions, "subscription")?;
    }
    let wire = Wire::for_context(root)?;
    wire.subscribe(root, self.fiber_id, &topic, event_tx, observer)?;
    let mut g = lock(&self.inner);
    if !g.closed
      && let Some(entry) = g.subs_by_topic.get_mut(&topic)
    {
      entry.seen_slots.insert(slot_id);
      drop(g);
      wire.unsubscribe(self.fiber_id, &topic);
      return Ok(());
    }
    if let Err(err) = Self::check_capacity(g.closed, g.subs_by_topic.len(), self.max_subscriptions, "subscription") {
      drop(g);
      wire.unsubscribe(self.fiber_id, &topic);
      return Err(err);
    }
    g.subs_by_topic.insert(topic, FiberSubEntry { wire, seen_slots: HashSet::from([slot_id]) });
    Ok(())
  }
  pub(super) fn provide(&self, ctx: &Context, service: String, rpc: Arc<WasmRpcService>) -> Result<(), String> {
    {
      let g = lock(&self.inner);
      if g.closed {
        return Err("plugin resource registry is closed".into());
      }
      if g.provided_services.contains_key(&service) {
        return Ok(());
      }
    }
    let _provide_guard = lock(&self.provide_lock);
    {
      let g = lock(&self.inner);
      if !g.closed && g.provided_services.contains_key(&service) {
        return Ok(());
      }
      Self::check_capacity(g.closed, g.provided_services.len(), self.max_provided_services, "provided service")?;
    }
    let (wire, ctx_disposable) = (Wire::for_context(ctx)?, ctx.provide_named(&service, Arc::clone(&rpc)).map_err(|e| format!("service \"{service}\" is already registered: {e}"))?);
    if let Err(err) = wire.try_serve(self.fiber_id, service.clone(), rpc) {
      let _ = ctx_disposable.dispose_sync();
      return Err(err);
    }
    let mut g = lock(&self.inner);
    if !g.closed && g.provided_services.contains_key(&service) {
      drop(g);
      let _ = ctx_disposable.dispose_sync();
      return Ok(());
    }
    if let Err(err) = Self::check_capacity(g.closed, g.provided_services.len(), self.max_provided_services, "provided service") {
      drop(g);
      wire.unserve_owned(self.fiber_id, &service);
      let _ = ctx_disposable.dispose_sync();
      return Err(err);
    }
    g.provided_services.insert(service, FiberServiceEntry { wire, ctx_disposable });
    Ok(())
  }
  pub(super) fn drain_all(&self) {
    self.service_epoch.store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
    let (subs, svcs, listener) = {
      let mut g = lock(&self.inner);
      g.closed = true;
      (g.subs_by_topic.drain().collect::<Vec<_>>(), g.provided_services.drain().collect::<Vec<_>>(), g.service_listener.take())
    };
    if let Some(l) = listener {
      drop(l.dispose_sync());
    }
    for (topic, sub) in subs {
      sub.wire.unsubscribe(self.fiber_id, &topic);
    }
    for (name, svc) in svcs {
      svc.wire.unserve_owned(self.fiber_id, &name);
      let _ = svc.ctx_disposable.dispose_sync();
    }
  }
}
impl Drop for PluginResourceRegistry {
  fn drop(&mut self) {
    self.drain_all()
  }
}
#[derive(Clone)]
pub struct WasmRpcCallerContext {
  pub(super) owner_id: Option<u64>,
  pub(super) plugin_name: Option<Arc<str>>,
  pub(super) ctx: Option<Context>,
  pub(super) plugin_handle: Option<WasmPluginHandleSlot>,
  pub(super) capability_source: CapabilitySource,
  pub(super) fs_root: Option<Arc<str>>,
  pub(super) capabilities: Option<Arc<WasmCapabilitySet>>,
  pub(super) limits: Arc<WasmResourceLimits>,
  pub(super) trusted: bool,
  pub(super) call_flags: Arc<AtomicU16>,
}
impl WasmRpcCallerContext {
  opt_builders! {
    with_plugin_name(n: impl Into<Arc<str>>) => plugin_name = Some(n.into());
    with_capability_source(s: CapabilitySource) => capability_source = s;
    with_fs_root(r: Option<String>) => fs_root = r.map(Arc::from);
    with_context(v: Context) => ctx = Some(v);
    with_plugin_handle(v: WasmPluginHandleSlot) => plugin_handle = Some(v);
    with_trusted(t: bool) => trusted = t;
  }
  pub fn host() -> Self {
    Self {
      owner_id: None,
      plugin_name: None,
      ctx: None,
      plugin_handle: None,
      capability_source: CapabilitySource::Loader,
      fs_root: None,
      capabilities: None,
      limits: Arc::new(WasmResourceLimits::default()),
      trusted: true,
      call_flags: Arc::new(AtomicU16::new(0)),
    }
  }
  pub fn for_plugin(owner_id: u64, allowed_events: Arc<HashSet<String>>, limits: &WasmResourceLimits) -> Self {
    Self {
      owner_id: Some(owner_id),
      plugin_name: None,
      ctx: None,
      plugin_handle: None,
      capability_source: CapabilitySource::Loader,
      fs_root: None,
      capabilities: Some(Arc::new(WasmCapabilitySet { allowed_events: CapStringSet::from_arc(allowed_events), ..WasmCapabilitySet::deny_all() })),
      limits: Arc::new(limits.clone()),
      trusted: false,
      call_flags: Arc::new(AtomicU16::new(0)),
    }
  }
  #[inline]
  pub(super) fn set_active_event_hops(&self, h: u8) {
    let cur = self.call_flags.load(Ordering::Relaxed);
    let next = (cur & !0x00ff) | u16::from(h);
    if next != cur {
      self.call_flags.store(next, Ordering::Release);
    }
  }
  #[inline]
  pub(super) fn set_reapply(&self, reapply: bool) {
    let cur = self.call_flags.load(Ordering::Relaxed);
    let next = if reapply { cur | 0x0100 } else { cur & !0x0100 };
    if next != cur {
      self.call_flags.store(next, Ordering::Release);
    }
  }
  pub fn owner_id(&self) -> Option<u64> {
    self.owner_id
  }
  pub fn capability_source(&self) -> CapabilitySource {
    self.capability_source
  }
  pub fn fs_root(&self) -> Option<&str> {
    self.fs_root.as_deref()
  }
  pub fn plugin_name(&self) -> Option<&str> {
    self.plugin_name.as_deref()
  }
  pub fn is_host(&self) -> bool {
    self.owner_id.is_none()
  }
  pub fn is_trusted(&self) -> bool {
    self.trusted
  }
  pub fn ctx(&self) -> Option<&Context> {
    self.ctx.as_ref()
  }
  pub fn plugin_handle(&self) -> Option<&WasmPluginHandleSlot> {
    self.plugin_handle.as_ref()
  }
  #[inline]
  pub fn active_event_hops(&self) -> u8 {
    (self.call_flags.load(Ordering::Acquire) & 0x00ff) as u8
  }
  #[inline]
  pub fn is_reapply(&self) -> bool {
    (self.call_flags.load(Ordering::Acquire) & 0x0100) != 0
  }
  pub fn allowed_variables(&self) -> Option<&HashSet<String>> {
    self.capabilities.as_deref().map(WasmCapabilitySet::allowed_variables)
  }
  pub fn allowed_secrets(&self) -> Option<&HashSet<String>> {
    self.capabilities.as_deref().map(WasmCapabilitySet::allowed_secrets)
  }
  pub fn allowed_secret_reveals(&self) -> Option<&HashSet<String>> {
    self.capabilities.as_deref().map(WasmCapabilitySet::allowed_secret_reveals)
  }
  pub(super) fn deny(&self, k: &str, t: &str, f: &str) -> String {
    format_capability_denial_with_source(self.plugin_name(), k, t, f, self.capability_source)
  }
  #[inline]
  pub fn is_env_key_allowed(&self, k: &str) -> bool {
    self.capabilities.as_deref().is_none_or(|c| c.allowed_env.contains(k))
  }
  #[inline]
  pub fn check_messaging_connect(&self, broker_name: &str) -> Result<(), String> {
    if self.capabilities.as_deref().is_some_and(|c| c.allowed_messaging_topics().is_empty()) {
      return Err(self.deny("messaging broker", broker_name, "allowed_messaging_topics"));
    }
    Ok(())
  }
  pub fn check_messaging_topic(&self, topic: &str) -> Result<(), String> {
    if self.capabilities.as_deref().is_some_and(|c| !c.allowed_messaging_topics().is_allowed(topic)) {
      return Err(self.deny("messaging topic", topic, "allowed_messaging_topics"));
    }
    Ok(())
  }
  #[inline]
  pub fn is_variable_allowed(&self, k: &str) -> bool {
    self.capabilities.as_deref().is_none_or(|c| c.allowed_variables.contains(k))
  }
  #[inline]
  pub fn is_secret_allowed(&self, k: &str) -> bool {
    self.capabilities.as_deref().is_none_or(|c| c.allowed_secrets.contains(k))
  }
  #[inline]
  pub fn is_secret_reveal_allowed(&self, k: &str) -> bool {
    self.capabilities.as_deref().is_none_or(|c| c.allowed_secret_reveals.contains(k))
  }
  #[inline]
  pub fn has_outbound_http_capability(&self) -> bool {
    self.capabilities.as_deref().is_none_or(|c| !c.allowed_outbound_hosts().is_empty())
  }
  pub fn next_event_hops(&self, ev: &str) -> Result<u8, String> {
    self.active_event_hops().checked_add(1).filter(|&h| h <= self.max_event_hops()).ok_or_else(|| format!("event hop limit exceeded: max {} hops allowed for \"{ev}\"", self.max_event_hops()))
  }
  #[inline]
  pub(super) fn check_set(&self, kind: &str, target: &str, field: &str, get: impl FnOnce(&WasmCapabilitySet) -> &CapStringSet) -> Result<(), String> {
    if self.capabilities.as_deref().is_some_and(|c| !get(c).contains(target)) {
      return Err(self.deny(kind, target, field));
    }
    Ok(())
  }
  pub fn check_outbound_host(&self, url: &Url) -> Result<(), String> {
    if self.capabilities.as_deref().is_some_and(|c| !c.allowed_outbound_hosts().is_allowed(url)) {
      let target = match (url.host_str(), url.port_or_known_default()) {
        (Some(h), Some(p)) => format!("{}://{h}:{p}", url.scheme()),
        (Some(h), None) => format!("{}://{h}", url.scheme()),
        _ => url.as_str().to_owned(),
      };
      return Err(self.deny("outbound host", &target, "allowed_outbound_hosts"));
    }
    Ok(())
  }
  pub(super) fn check_provide_capability(&self, service: &str) -> Result<(), String> {
    self.check_set("provided service", service, "allowed_provides", |c| &c.allowed_provides)?;
    if is_reserved_service_name(service) {
      return Err(format!("cannot provide reserved host service \"{service}\""));
    }
    Ok(())
  }
  pub fn with_allowed_outbound_hosts(mut self, v: Arc<OutboundHostMatcher>) -> Self {
    Arc::make_mut(self.capabilities.get_or_insert_with(|| Arc::new(WasmCapabilitySet::deny_all()))).allowed_outbound_hosts = v;
    self
  }
  pub fn with_allowed_messaging_topics(mut self, v: Arc<super::capability::MessagingTopicMatcher>) -> Self {
    Arc::make_mut(self.capabilities.get_or_insert_with(|| Arc::new(WasmCapabilitySet::deny_all()))).allowed_messaging_topics = v;
    self
  }
}
macro_rules! caller_cap_checks {
  ($($fn:ident => ($kind:literal, $hint:literal, $field:ident));+ $(;)?) => {
    impl WasmRpcCallerContext {
      $(pub fn $fn(&self, target: &str) -> Result<(), String> {
        self.check_set($kind, target, $hint, |c| &c.$field)
      })+
    }
  };
}
caller_cap_checks! {
  check_event_capability => ("event", "allowed_events", allowed_events);
  check_inject_capability => ("injected service", "inject", allowed_inject);
  check_env_key => ("env key", "allowed_env", allowed_env);
  check_kv_store => ("kv store", "allowed_kv_stores", allowed_kv_stores);
  check_blob_container => ("blob container", "allowed_blob_containers", allowed_blob_containers);
  check_sql_database => ("sql database", "allowed_sql_databases", allowed_sql_databases);
  check_variable => ("variable", "allowed_variables", allowed_variables);
  check_secret => ("secret", "allowed_secrets", allowed_secrets);
  check_secret_reveal => ("secret reveal", "allowed_secret_reveals", allowed_secret_reveals);
}
macro_rules! caller_cap_setters {
  ($($fn:ident => $field:ident);+ $(;)?) => {
    impl WasmRpcCallerContext {
      $(pub fn $fn(mut self, v: Arc<HashSet<String>>) -> Self {
        Arc::make_mut(self.capabilities.get_or_insert_with(|| Arc::new(WasmCapabilitySet::deny_all()))).$field = CapStringSet::from_arc(v);
        self
      })+
    }
  };
}
caller_cap_setters! { with_allowed_inject => allowed_inject; with_allowed_env => allowed_env; with_allowed_kv_stores => allowed_kv_stores; with_allowed_variables => allowed_variables; with_allowed_blob_containers => allowed_blob_containers; with_allowed_sql_databases => allowed_sql_databases; with_allowed_secrets => allowed_secrets; with_allowed_secret_reveals => allowed_secret_reveals; }
macro_rules! caller_limit_getters {
  ($($field:ident: $ty:ty),+ $(,)?) => {
    impl WasmRpcCallerContext { $(pub fn $field(&self) -> $ty { self.limits.$field })+ }
  };
}
caller_limit_getters!(
  max_payload_bytes: usize, max_event_hops: u8, max_routes_per_plugin: usize, max_head_hooks_per_plugin: usize, max_slot_providers_per_plugin: usize, max_template_helpers_per_plugin: usize,
  max_active_timers: usize, min_timer_interval_ms: u64, max_outbound_http_timeout_ms: u64, max_messaging_request_timeout_ms: u32, max_open_http_streams: usize, max_inbound_stream_bytes: usize
);
pub(crate) enum WasmRpcOutput {
  Ready(Result<Vec<u8>, String>),
  Future(BoxFuture<'static, Result<Vec<u8>, String>>),
}
#[derive(Clone)]
enum WasmRpcHandler {
  Dynamic(WasmRpcDispatchHandler),
  #[cfg(feature = "bridges")]
  DynamicBorrowed(WasmRpcBorrowedDispatchHandler),
  SyncBorrowed(WasmRpcBorrowedSyncHandler),
}
type WasmRpcDispatchHandler = Arc<dyn Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> WasmRpcOutput + Send + Sync + 'static>;
#[cfg(feature = "bridges")]
type WasmRpcBorrowedDispatchHandler = Arc<dyn Fn(&WasmRpcCallerContext, &str, &[u8]) -> WasmRpcOutput + Send + Sync + 'static>;
type WasmRpcBorrowedSyncHandler = Arc<dyn Fn(&WasmRpcCallerContext, &str, &[u8]) -> Result<Vec<u8>, String> + Send + Sync + 'static>;
#[derive(Clone)]
pub struct WasmRpcService {
  pub(super) name: String,
  handler: WasmRpcHandler,
}
impl WasmRpcService {
  pub fn new<F: Fn(&str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static>(n: impl Into<String>, h: F) -> Self {
    Self { name: n.into(), handler: WasmRpcHandler::Dynamic(Arc::new(move |_, m, p| WasmRpcOutput::Future(h(m, p)))) }
  }
  pub fn new_with_context<F: Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static>(n: impl Into<String>, h: F) -> Self {
    Self { name: n.into(), handler: WasmRpcHandler::Dynamic(Arc::new(move |c, m, p| WasmRpcOutput::Future(h(c, m, p)))) }
  }
  #[cfg(feature = "bridges")]
  pub(crate) fn new_dynamic_with_context<F: Fn(&WasmRpcCallerContext, &str, &[u8]) -> WasmRpcOutput + Send + Sync + 'static>(n: impl Into<String>, h: F) -> Self {
    Self { name: n.into(), handler: WasmRpcHandler::DynamicBorrowed(Arc::new(h)) }
  }
  pub fn new_sync<F: Fn(&str, Vec<u8>) -> Result<Vec<u8>, String> + Send + Sync + 'static>(n: impl Into<String>, h: F) -> Self {
    Self { name: n.into(), handler: WasmRpcHandler::Dynamic(Arc::new(move |_, m, p| WasmRpcOutput::Ready(h(m, p)))) }
  }
  pub fn new_sync_with_context<F: Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> Result<Vec<u8>, String> + Send + Sync + 'static>(n: impl Into<String>, h: F) -> Self {
    Self { name: n.into(), handler: WasmRpcHandler::Dynamic(Arc::new(move |c, m, p| WasmRpcOutput::Ready(h(c, m, p)))) }
  }
  pub fn new_sync_borrowed_with_context<F: Fn(&WasmRpcCallerContext, &str, &[u8]) -> Result<Vec<u8>, String> + Send + Sync + 'static>(n: impl Into<String>, h: F) -> Self {
    Self { name: n.into(), handler: WasmRpcHandler::SyncBorrowed(Arc::new(h)) }
  }
  pub fn name(&self) -> &str {
    &self.name
  }
  pub(super) fn dispatch_borrowed_with_context(&self, caller: &WasmRpcCallerContext, method: &str, payload: &[u8]) -> Option<WasmRpcOutput> {
    match &self.handler {
      WasmRpcHandler::SyncBorrowed(h) => Some(WasmRpcOutput::Ready(h(caller, method, payload))),
      #[cfg(feature = "bridges")]
      WasmRpcHandler::DynamicBorrowed(h) => Some(h(caller, method, payload)),
      WasmRpcHandler::Dynamic(_) => None,
    }
  }
  pub(super) fn dispatch_with_context(&self, caller: &WasmRpcCallerContext, method: &str, payload: Vec<u8>) -> WasmRpcOutput {
    match &self.handler {
      WasmRpcHandler::Dynamic(h) => h(caller, method, payload),
      #[cfg(feature = "bridges")]
      WasmRpcHandler::DynamicBorrowed(h) => h(caller, method, &payload),
      WasmRpcHandler::SyncBorrowed(h) => WasmRpcOutput::Ready(h(caller, method, &payload)),
    }
  }
  pub async fn call(&self, method: &str, payload: Vec<u8>) -> Result<Vec<u8>, String> {
    static HOST: LazyLock<WasmRpcCallerContext> = LazyLock::new(WasmRpcCallerContext::host);
    self.call_with_context(&HOST, method, payload).await
  }
  pub async fn call_with_context(&self, caller: &WasmRpcCallerContext, method: &str, payload: Vec<u8>) -> Result<Vec<u8>, String> {
    match self.dispatch_with_context(caller, method, payload) {
      WasmRpcOutput::Ready(r) => r,
      WasmRpcOutput::Future(f) => f.await,
    }
  }
}
