//! `#![no_std]` + `alloc` binary `postcard` framing, depth-bounded codec helpers,
//! and core config value wire encoding shared by `cordis-package-wasm` and `cordis-package-sdk`.
use alloc::vec::Vec;
/// Structured log severity level for `cordis:plugin/host@1.0.0`.
pub use services::logger::LogLevel as HostLogLevel;
pub mod cloud;
pub mod codec;
pub mod config;
macro_rules! wire_dto {
  ($(copy $name:ident { $($field:ident: $ty:ty),+ $(,)? };)+) => {
    $(#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] pub struct $name { $(pub $field: $ty,)+ })+
  };
  ($(copy $name:ident < $lt:lifetime > { $($field:ident: $ty:ty),+ $(,)? };)+) => {
    $(#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] pub struct $name<$lt> { $(pub $field: $ty,)+ })+
  };
  ($(ser $name:ident < $lt:lifetime > { $($field:ident: $ty:ty),+ $(,)? };)+) => {
    $(#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)] pub struct $name<$lt> { $(pub $field: $ty,)+ })+
  };
  ($($(#[$meta:meta])* ser_only $name:ident < $lt:lifetime $(, $tp:ident : $tb:path)? > { $($field:ident: $ty:ty),+ $(,)? };)+) => {
    $(#[derive(Debug, Clone, Copy, Serialize)] $(#[$meta])* pub struct $name<$lt $(, $tp: $tb)?> { $(pub $field: $ty,)+ })+
  };
  ($(hash $name:ident { $($field:ident: $ty:ty),+ $(,)? };)+) => {
    $(#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)] pub struct $name { $(pub $field: $ty,)+ })+
  };
  ($($name:ident { $($field:ident: $ty:ty),+ $(,)? };)+) => {
    $(#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct $name { $(pub $field: $ty,)+ })+
  };
}
fn map_encode_err(err: codec::GuestError) -> postcard::Error {
  match err {
    codec::GuestError::Postcard(e) => e,
    codec::GuestError::PayloadTooLarge { .. } => postcard::Error::SerializeBufferFull,
    _ => postcard::Error::SerdeSerCustom,
  }
}
fn map_decode_err(err: codec::GuestError) -> postcard::Error {
  match err {
    codec::GuestError::Postcard(e) => e,
    _ => postcard::Error::DeserializeBadEncoding,
  }
}
fn encode_validated<T: serde::Serialize + ?Sized>(value: &T, valid: Result<(), &'static str>) -> Result<Vec<u8>, codec::GuestError> {
  valid.map_err(|_| codec::GuestError::Postcard(postcard::Error::SerdeSerCustom))?;
  codec::encode(value)
}
fn decode_validated<T: serde::de::DeserializeOwned>(bytes: &[u8], validate: impl FnOnce(&T) -> Result<(), &'static str>) -> Result<T, codec::GuestError> {
  let value: T = codec::decode(bytes)?;
  validate(&value).map_err(|_| codec::GuestError::Postcard(postcard::Error::DeserializeBadEncoding))?;
  Ok(value)
}
pub mod fs;
pub mod services;
