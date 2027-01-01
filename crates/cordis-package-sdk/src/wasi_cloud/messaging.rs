//! WASI messaging (`wasi:messaging/{types,producer,request-reply,incoming-handler}@0.2.0-draft`) wrapper.
#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
use super::wit::wasi::messaging::{producer as wit_prod, request_reply as wit_rr, types as wit_ty};
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
use alloc::rc::Rc;
use alloc::{string::String, string::ToString, vec::Vec};
pub use cordis_package_wasm::wire::cloud::{BrokerRequestOptions as RequestOptions, MessagingError};
use cordis_package_wasm::wire::codec::{decode, encode};
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
use core::cell::RefCell;
use core::fmt;
use serde::{Serialize, de::DeserializeOwned};

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
fn map_err(err: wit_ty::Error) -> MessagingError {
  match err {
    wit_ty::Error::Timeout => MessagingError::Timeout,
    wit_ty::Error::Connection(m) => MessagingError::Connection(m),
    wit_ty::Error::PermissionDenied(m) => MessagingError::PermissionDenied(m),
    wit_ty::Error::InvalidData(m) => MessagingError::InvalidData(m),
    wit_ty::Error::Other(m) => MessagingError::Other(m),
  }
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
fn to_wit_err(err: MessagingError) -> wit_ty::Error {
  match err {
    MessagingError::Timeout => wit_ty::Error::Timeout,
    MessagingError::Connection(m) => wit_ty::Error::Connection(m),
    MessagingError::PermissionDenied(m) => wit_ty::Error::PermissionDenied(m),
    MessagingError::InvalidData(m) | MessagingError::Json(m) | MessagingError::Utf8(m) => wit_ty::Error::InvalidData(m),
    MessagingError::Codec(e) => wit_ty::Error::InvalidData(e.to_string()),
    MessagingError::Other(m) => wit_ty::Error::Other(m),
  }
}

#[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
fn unsup() -> MessagingError {
  MessagingError::Other(String::from("wasi:messaging requires wasm32 with the `wasi-cloud` feature"))
}

pub struct Message {
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  handle: wit_ty::Message,
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  topic: Option<String>,
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  content_type: Option<String>,
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  metadata: Vec<(String, String)>,
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  data: Vec<u8>,
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  replies: Option<Rc<RefCell<Vec<Message>>>>,
}

impl fmt::Debug for Message {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Message").field("topic", &self.topic()).field("content_type", &self.content_type()).finish()
  }
}

impl_wasi_methods! { Message;
  new(data: &[u8]) -> Self { Self { handle: wit_ty::Message::new(data) }; native: Self { topic: None, content_type: None, metadata: Vec::new(), data: data.to_vec(), replies: None } }
  topic(&self) -> Option<String> { self.handle.topic(); native: self.topic.clone() }
  content_type(&self) -> Option<String> { self.handle.content_type(); native: self.content_type.clone() }
  set_content_type(&mut self, content_type: &str) { self.handle.set_content_type(content_type); native: self.content_type = Some(String::from(content_type)) }
  metadata(&self) -> Option<Vec<(String, String)>> { self.handle.metadata(); native: (!self.metadata.is_empty()).then(|| self.metadata.clone()) }
  set_metadata(&mut self, meta: &[(String, String)]) {
    {
      let pairs: Vec<(&str, &str)> = meta.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
      self.handle.set_metadata(&pairs)
    }; native: self.metadata = meta.to_vec()
  }
  add_metadata(&mut self, key: &str, value: &str) { self.handle.add_metadata(key, value); native: self.metadata.push((String::from(key), String::from(value))) }
  remove_metadata(&mut self, key: &str) { self.handle.remove_metadata(key); native: self.metadata.retain(|(k, _)| k != key) }
  data(&self) -> Vec<u8> { self.handle.data(); native: self.data.clone() }
  set_data(&mut self, data: &[u8]) { self.handle.set_data(data); native: self.data = data.to_vec() }
  reply(self, message: Message) -> Result<(), MessagingError> {
    wit_rr::reply(self.handle, message.handle).map_err(map_err);
    native: match self.replies {
      Some(replies) => {
        replies.borrow_mut().push(message);
        Ok(())
      }
      None => Err(unsup()),
    }
  }
}

#[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
impl Message {
  pub fn with_topic(mut self, topic: impl Into<String>) -> Self {
    self.topic = Some(topic.into());
    self
  }
}

impl Message {
  pub fn with_content_type(mut self, content_type: &str) -> Self {
    self.set_content_type(content_type);
    self
  }
  pub fn from_text(text: &str) -> Self {
    let mut msg = Self::new(text.as_bytes());
    msg.set_content_type("text/plain; charset=utf-8");
    msg
  }
  pub fn from_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Self, MessagingError> {
    let mut msg = Self::new(&encode(value).map_err(MessagingError::Codec)?);
    msg.set_content_type("application/x-postcard");
    Ok(msg)
  }
  #[cfg(feature = "json")]
  pub fn from_json<T: Serialize + ?Sized>(value: &T) -> Result<Self, MessagingError> {
    let mut msg = Self::new(&serde_json::to_vec(value).map_err(|e| MessagingError::Json(e.to_string()))?);
    msg.set_content_type("application/json");
    Ok(msg)
  }
  pub fn text(&self) -> Result<String, MessagingError> {
    String::from_utf8(self.data()).map_err(|e| MessagingError::Utf8(e.to_string()))
  }
  pub fn postcard<T: DeserializeOwned>(&self) -> Result<T, MessagingError> {
    decode(&self.data()).map_err(MessagingError::Codec)
  }
  #[cfg(feature = "json")]
  pub fn json<T: DeserializeOwned>(&self) -> Result<T, MessagingError> {
    serde_json::from_slice(&self.data()).map_err(|e| MessagingError::Json(e.to_string()))
  }
  pub fn reply_bytes(self, data: &[u8]) -> Result<(), MessagingError> {
    self.reply(Self::new(data))
  }
  pub fn reply_text(self, text: &str) -> Result<(), MessagingError> {
    self.reply(Self::from_text(text))
  }
  pub fn reply_postcard<T: Serialize + ?Sized>(self, value: &T) -> Result<(), MessagingError> {
    self.reply(Self::from_postcard(value)?)
  }
  #[cfg(feature = "json")]
  pub fn reply_json<T: Serialize + ?Sized>(self, value: &T) -> Result<(), MessagingError> {
    self.reply(Self::from_json(value)?)
  }
}

pub struct Client {
  name: String,
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  handle: wit_ty::Client,
}

impl_named_debug! { Client => "Client", name; }

impl_wasi_methods! { Client;
  connect(name: impl Into<String>) -> Result<Self, MessagingError> { { let name = name.into(); wit_ty::Client::connect(&name).map(|handle| Self { name, handle }).map_err(map_err) } }
  disconnect(self) -> Result<(), MessagingError> { self.handle.disconnect().map_err(map_err) }
  send(&self, topic: &str, message: Message) -> Result<(), MessagingError> { wit_prod::send(&self.handle, topic, message.handle).map_err(map_err) }
  request(&self, topic: &str, message: Message, options: Option<RequestOptions>) -> Result<Vec<Message>, MessagingError> {
    wit_rr::request(&self.handle, topic, message.handle, options.map(|o| wit_rr::RequestOptions { expected_replies: o.expected_replies, timeout_ms: o.timeout_ms }))
      .map(|replies| replies.into_iter().map(|handle| Message { handle }).collect())
      .map_err(map_err)
  }
}

impl Client {
  pub fn connect_default() -> Result<Self, MessagingError> {
    Self::connect("default")
  }
  pub fn name(&self) -> &str {
    &self.name
  }
  pub fn send_bytes(&self, topic: &str, data: &[u8]) -> Result<(), MessagingError> {
    self.send(topic, Message::new(data))
  }
  pub fn send_str(&self, topic: &str, text: &str) -> Result<(), MessagingError> {
    self.send(topic, Message::from_text(text))
  }
  pub fn send_postcard<T: Serialize + ?Sized>(&self, topic: &str, value: &T) -> Result<(), MessagingError> {
    self.send(topic, Message::from_postcard(value)?)
  }
  #[cfg(feature = "json")]
  pub fn send_json<T: Serialize + ?Sized>(&self, topic: &str, value: &T) -> Result<(), MessagingError> {
    self.send(topic, Message::from_json(value)?)
  }
  pub fn request_bytes(&self, topic: &str, data: &[u8], options: Option<RequestOptions>) -> Result<Vec<Message>, MessagingError> {
    self.request(topic, Message::new(data), options)
  }
  fn request_first_reply(&self, topic: &str, message: Message, options: Option<RequestOptions>) -> Result<Message, MessagingError> {
    let replies = self.request(topic, message, options)?;
    replies.into_iter().next().ok_or_else(|| MessagingError::Other(String::from("messaging request returned no reply")))
  }
  pub fn request_postcard<Req: Serialize + ?Sized, Res: DeserializeOwned>(&self, topic: &str, req: &Req, options: Option<RequestOptions>) -> Result<Res, MessagingError> {
    self.request_first_reply(topic, Message::from_postcard(req)?, options)?.postcard()
  }
  #[cfg(feature = "json")]
  pub fn request_json<Req: Serialize + ?Sized, Res: DeserializeOwned>(&self, topic: &str, req: &Req, options: Option<RequestOptions>) -> Result<Res, MessagingError> {
    self.request_first_reply(topic, Message::from_json(req)?, options)?.json()
  }
}

/// Guest handler trait for `wasi:messaging/incoming-handler@0.2.0-draft`.
pub trait MessagingHandler {
  fn handle(message: Message) -> Result<(), MessagingError>;
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
#[doc(hidden)]
pub fn __handle_wasi_messaging_incoming<H: MessagingHandler>(message: wit_ty::Message) -> Result<(), wit_ty::Error> {
  H::handle(Message { handle: message }).map_err(to_wit_err)
}

#[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
pub fn dispatch_handler<H: MessagingHandler>(mut message: Message) -> (Result<(), MessagingError>, Vec<Message>) {
  let replies = Rc::new(RefCell::new(Vec::new()));
  message.replies = Some(Rc::clone(&replies));
  let result = H::handle(message);
  let captured = core::mem::take(&mut *replies.borrow_mut());
  (result, captured)
}

#[cfg(feature = "wasi-cloud")]
#[doc(hidden)]
#[macro_export]
macro_rules! __export_wasi_messaging_guest {
  ($handler:ty, $_macro:literal) => {
    #[cfg(target_arch = "wasm32")]
    mod __cordis_wasi_messaging_export {
      use super::*;
      struct __CordisWasiMessagingGuest;
      impl $crate::wasi_cloud::wit::messaging_handler::exports::wasi::messaging::incoming_handler::Guest for __CordisWasiMessagingGuest {
        fn handle(message: $crate::wasi_cloud::wit::wasi::messaging::types::Message) -> ::core::result::Result<(), $crate::wasi_cloud::wit::wasi::messaging::types::Error> {
          $crate::wasi_cloud::messaging::__handle_wasi_messaging_incoming::<$handler>(message)
        }
      }
      $crate::wasi_cloud::wit::messaging_handler::export_wasi_messaging_handler!(__CordisWasiMessagingGuest with_types_in $crate::wasi_cloud::wit::messaging_handler);
    }
  };
}

#[cfg(not(feature = "wasi-cloud"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __export_wasi_messaging_guest {
  ($handler:ty, $macro:literal) => {
    #[cfg(target_arch = "wasm32")]
    compile_error!(concat!("`", $macro, "` requires enabling the `wasi-cloud` feature on `cordis-package-sdk`"));
  };
}

#[macro_export]
macro_rules! export_messaging_handler {
  ($h:ty) => {
    $crate::__export_wasi_messaging_guest!($h, "export_messaging_handler!");
  };
}

#[macro_export]
macro_rules! messaging_handler {
  ($handler:expr $(,)?) => {
    $crate::messaging_handler!(__CordisFnMessagingHandler, $handler);
  };
  ($name:ident, $handler:expr $(,)?) => {
    struct $name;
    impl $crate::wasi_cloud::messaging::MessagingHandler for $name {
      fn handle(message: $crate::wasi_cloud::messaging::Message) -> ::core::result::Result<(), $crate::wasi_cloud::messaging::MessagingError> {
        ($handler)(message)
      }
    }
    $crate::__export_wasi_messaging_guest!($name, "messaging_handler!");
  };
}
