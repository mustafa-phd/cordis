//! Guest byte-bus runtime, local callback dispatch, and declarative RPC router.
#[path = "host.rs"]
mod host;
use crate::codec::{DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError};
use crate::{HostLogLevel, String, ToString, Vec, vec};
use alloc::{boxed::Box, rc::Rc};
use cordis_integrity::{HeapTable, codec::PostcardDecodeError, fxhash::fx_hash_str, fxhash::fx_hash_str_pair};
use core::cell::{Cell, RefCell};
use serde::{Serialize, de::DeserializeOwned};
type EventHandler = dyn FnMut(&[u8]) -> Result<(), String> + Send;
type RpcHandler = dyn FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send;
type CallbackHandler = dyn FnMut(&[u8]) -> Result<Vec<u8>, String> + Send;
type DisposeCallback = Box<dyn FnOnce() + Send>;
struct PairKey(Box<str>, usize);
impl PairKey {
  #[inline(always)]
  fn matches(&self, (a, b): (&str, &str)) -> bool {
    let (kb, al, bl) = (self.0.as_bytes(), a.len(), b.len());
    self.1 == al && kb.len() == al + bl && &kb[al..] == b.as_bytes() && &kb[..al] == a.as_bytes()
  }
  fn from_pair((a, b): (&str, &str)) -> Self {
    Self([a, b].concat().into_boxed_str(), a.len())
  }
}
struct StrTable<V>(HeapTable<Box<str>, V>);
impl<V> Default for StrTable<V> {
  fn default() -> Self {
    Self(HeapTable::with_seed(0))
  }
}
impl<V> StrTable<V> {
  #[inline(always)]
  fn get(&self, key: &str) -> Option<&V> {
    self.0.get_by_hash(fx_hash_str(key), |k| &**k == key)
  }
  #[inline(always)]
  fn get_mut(&mut self, key: &str) -> Option<&mut V> {
    self.0.get_mut_by_hash(fx_hash_str(key), |k| &**k == key)
  }
  fn upsert(&mut self, key: &str, val: V) {
    self.0.upsert_by_hash(fx_hash_str(key), |k| &**k == key, || Box::from(key), val, true);
  }
}
#[cold]
fn guest_err_str(e: &GuestError) -> String {
  e.to_string()
}
#[inline]
pub(crate) fn decode_raw<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, PostcardDecodeError> {
  cordis_integrity::codec::decode_postcard_with_limits(bytes, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, DEFAULT_MAX_WIRE_DEPTH)
}
#[inline]
pub(crate) fn decode_str<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
  decode_raw(bytes).map_err(|e| guest_err_str(&GuestError::from(e)))
}
#[inline]
fn encode_str<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, String> {
  cordis_integrity::codec::encode_postcard_bounded(value, DEFAULT_MAX_WIRE_PAYLOAD_BYTES).map_err(|e| guest_err_str(&GuestError::from(e)))
}
#[inline]
pub(crate) fn with_encoded<T: Serialize + ?Sized, R>(value: &T, f: impl FnOnce(&[u8]) -> R) -> Result<R, GuestError> {
  crate::codec::with_encoded_bounded(value, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, f)
}
struct RuntimeState {
  event_handlers: StrTable<Vec<Rc<RefCell<EventHandler>>>>,
  callback_handlers: HeapTable<PairKey, Rc<RefCell<CallbackHandler>>>,
  service_handlers: StrTable<Rc<RefCell<RpcHandler>>>,
  disposers: Vec<DisposeCallback>,
}
impl Default for RuntimeState {
  fn default() -> Self {
    Self { event_handlers: StrTable::default(), callback_handlers: HeapTable::with_seed(0), service_handlers: StrTable::default(), disposers: Vec::new() }
  }
}
std::thread_local! {
  static RUNTIME: RefCell<RuntimeState> = RefCell::new(RuntimeState::default());
  static HAS_EVENTS: Cell<bool> = const { Cell::new(false) };
}
#[inline]
fn with_state<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R {
  RUNTIME.with(|cell| f(&mut cell.borrow_mut()))
}
pub fn log(level: HostLogLevel, message: &str) {
  host::log(level, message);
}
pub fn log_fmt(level: HostLogLevel, args: core::fmt::Arguments<'_>) {
  match args.as_str() {
    Some(msg) => log(level, msg),
    None => log(level, &alloc::fmt::format(args)),
  }
}
#[macro_export]
macro_rules! trace {
  ($($arg:tt)+) => { $crate::runtime::log_fmt($crate::HostLogLevel::Trace, ::core::format_args!($($arg)+)) };
}
#[macro_export]
macro_rules! debug {
  ($($arg:tt)+) => { $crate::runtime::log_fmt($crate::HostLogLevel::Debug, ::core::format_args!($($arg)+)) };
}
#[macro_export]
macro_rules! info {
  ($($arg:tt)+) => { $crate::runtime::log_fmt($crate::HostLogLevel::Info, ::core::format_args!($($arg)+)) };
}
#[macro_export]
macro_rules! warn {
  ($($arg:tt)+) => { $crate::runtime::log_fmt($crate::HostLogLevel::Warn, ::core::format_args!($($arg)+)) };
}
#[macro_export]
macro_rules! error {
  ($($arg:tt)+) => { $crate::runtime::log_fmt($crate::HostLogLevel::Error, ::core::format_args!($($arg)+)) };
}
pub fn on<T: DeserializeOwned + 'static, F: FnMut(T) -> Result<(), String> + Send + 'static>(topic: &str, mut handler: F) -> Result<(), GuestError> {
  on_raw(topic, move |payload| handler(decode_str(payload)?))
}
pub fn emit<T: Serialize + ?Sized>(topic: &str, value: &T) -> Result<u32, GuestError> {
  with_encoded(value, |bytes| host::emit(topic, bytes).map_err(GuestError::Host))?
}
pub fn emit_raw(topic: &str, payload: &[u8]) -> Result<u32, GuestError> {
  host::emit(topic, payload).map_err(GuestError::Host)
}
pub fn provide<F: FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send + 'static>(service: &str, handler: F) -> Result<(), GuestError> {
  host::provide(service).map_err(GuestError::Host)?;
  with_state(|s| s.service_handlers.upsert(service, Rc::new(RefCell::new(handler))));
  Ok(())
}
pub fn register_callback<Req: DeserializeOwned + 'static, Res: Serialize + 'static, F: FnMut(Req) -> Result<Res, String> + Send + 'static>(service: &str, method: &str, handler: F) {
  register_callback_raw(service, method, typed_callback(handler));
}
pub fn register_callback_raw<F: FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static>(service: &str, method: &str, handler: F) {
  let key = (service, method);
  with_state(|s| s.callback_handlers.upsert_by_hash(fx_hash_str_pair(service, method), |k| k.matches(key), || PairKey::from_pair(key), Rc::new(RefCell::new(handler)), true));
}
pub fn unregister_callback(service: &str, method: &str) -> bool {
  with_state(|s| s.callback_handlers.remove_by_hash(fx_hash_str_pair(service, method), |k| k.matches((service, method))).is_some())
}
pub fn call<Req: Serialize + ?Sized, Res: DeserializeOwned>(service: &str, method: &str, req: &Req) -> Result<Res, GuestError> {
  decode_raw(&with_encoded(req, |payload| host::call(service, method, payload).map_err(GuestError::Host))??).map_err(GuestError::from)
}
#[inline]
pub fn call_raw(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
  host::call(service, method, payload)
}
pub fn on_dispose<F: FnOnce() + Send + 'static>(cb: F) {
  with_state(|s| s.disposers.push(Box::new(cb)));
}
macro_rules! host_log_fns {
  ($($name:ident => $level:ident;)*) => { $(pub fn $name(message: &str) { log(HostLogLevel::$level, message); })* };
}
host_log_fns! { trace => Trace; debug => Debug; info => Info; warn => Warn; error => Error; }
pub fn on_raw<F: FnMut(&[u8]) -> Result<(), String> + Send + 'static>(topic: &str, handler: F) -> Result<(), GuestError> {
  host::subscribe(topic).map_err(GuestError::Host)?;
  with_state(|state| {
    let cb: Rc<RefCell<EventHandler>> = Rc::new(RefCell::new(handler));
    if let Some(list) = state.event_handlers.get_mut(topic) { list.push(cb) } else { state.event_handlers.upsert(topic, vec![cb]) }
  });
  HAS_EVENTS.with(|f| f.set(true));
  Ok(())
}
#[inline]
fn typed_callback<Req: DeserializeOwned + 'static, Res: Serialize + 'static, F: FnMut(Req) -> Result<Res, String> + Send + 'static>(
  mut handler: F,
) -> impl FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static {
  move |payload| encode_str(&handler(decode_str(payload)?)?)
}
#[cold]
fn quoted_err(prefix: &str, name: &str) -> String {
  alloc::format!("{prefix}{name}\"")
}
#[cold]
fn svc_err(prefix: &str, service: &str, method: &str) -> String {
  alloc::format!("{prefix}{service}\" method \"{method}\"")
}
fn dispatch_event_inner(topic: &str, payload: &[u8]) -> Result<(), String> {
  let batch = RUNTIME.with(|c| match c.borrow().event_handlers.get(topic).map(Vec::as_slice) {
    None | Some([]) => None,
    Some([single]) => Some(Ok(Rc::clone(single))),
    Some(many) => Some(Err(many.to_vec())),
  });
  let invoke = |h: &Rc<RefCell<EventHandler>>| h.try_borrow_mut().map_err(|_| quoted_err("reentrant event dispatch for topic \"", topic))?(payload);
  match batch {
    None => Ok(()),
    Some(Ok(h)) => invoke(&h),
    Some(Err(handlers)) => handlers.iter().try_for_each(invoke),
  }
}
#[inline]
pub fn dispatch_event(topic: &str, payload: &[u8]) -> Result<(), String> {
  if !HAS_EVENTS.with(Cell::get) { Ok(()) } else { dispatch_event_inner(topic, payload) }
}
enum DispatchTarget {
  Callback(Rc<RefCell<CallbackHandler>>),
  Service(Rc<RefCell<RpcHandler>>),
}
#[inline]
pub fn dispatch_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
  let target = RUNTIME.with(|c| {
    let s = c.borrow();
    if let Some(cb) = s.callback_handlers.get_by_hash(fx_hash_str_pair(service, method), |k| k.matches((service, method))) {
      return Some(DispatchTarget::Callback(Rc::clone(cb)));
    }
    (!s.service_handlers.0.is_empty()).then(|| s.service_handlers.get(service).map(|h| DispatchTarget::Service(Rc::clone(h)))).flatten()
  });
  match target {
    Some(DispatchTarget::Callback(cb)) => cb.try_borrow_mut().map_err(|_| svc_err("reentrant call to service \"", service, method))?(payload),
    Some(DispatchTarget::Service(h)) => h.try_borrow_mut().map_err(|_| svc_err("reentrant call to service \"", service, method))?(method, payload),
    None => Err(svc_err("no handler registered for service \"", service, method)),
  }
}
pub fn run_disposers() {
  HAS_EVENTS.with(|f| f.set(false));
  let RuntimeState { disposers, .. } = with_state(core::mem::take);
  disposers.into_iter().rev().for_each(|cb| cb());
}
#[derive(Default)]
pub struct ServiceRouter {
  handlers: StrTable<Box<CallbackHandler>>,
}
impl ServiceRouter {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn method<Req: DeserializeOwned + 'static, Res: Serialize + 'static, F: FnMut(Req) -> Result<Res, String> + Send + 'static>(self, name: impl Into<String>, handler: F) -> Self {
    self.method_raw(name, typed_callback(handler))
  }
  pub fn method_raw<F: FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static>(mut self, name: impl Into<String>, handler: F) -> Self {
    self.handlers.upsert(&name.into(), Box::new(handler));
    self
  }
  #[inline]
  pub fn dispatch(&mut self, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    self.handlers.get_mut(method).map_or_else(|| Err(quoted_err("unknown method \"", method)), |h| h(payload))
  }
  pub fn register(mut self, service: &str) -> Result<(), GuestError> {
    provide(service, move |method, payload| self.dispatch(method, payload))
  }
}
