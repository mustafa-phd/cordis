//! `#![no_std]` + `alloc` WebAssembly Component Model guest SDK for Cordis (`cordis:plugin@1.0.0`).
//!
//! Write a sandboxed Cordis WASM plugin using [`CordisPlugin`] + [`export_plugin!`] or [`plugin!`],
//! exchanging typed binary `postcard` messages over the minimal `cordis:plugin@1.0.0` byte-bus
//! (`log`, `subscribe`, `emit`, `provide`, `call`).

#![no_std]
#![deny(unsafe_code)]

extern crate alloc;

pub use cordis_package_wasm::wire::{codec, fs, services};
#[cfg(feature = "runtime")]
mod host;
#[cfg(feature = "runtime")]
pub mod rpc;
#[cfg(feature = "runtime")]
pub mod runtime;
#[cfg(all(feature = "runtime", target_arch = "wasm32"))]
#[doc(hidden)]
pub mod wit;

pub use alloc::collections::BTreeMap;
pub use alloc::format;
pub use alloc::string::{String, ToString};
pub use alloc::vec;
pub use alloc::vec::Vec;
pub use codec::{DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError, MAX_WIRE_PAYLOAD_BYTES, decode, decode_bounded, encode, encode_bounded};
#[cfg(feature = "runtime")]
pub use host::HostLogLevel;
#[cfg(feature = "runtime")]
pub use rpc::http::{HttpRequestStream, HttpResponseStream};
#[cfg(feature = "runtime")]
pub use rpc::kv::KvStore;
#[cfg(feature = "runtime")]
pub use runtime::{HttpRouter, ServiceRouter, call, call_raw, emit, emit_raw, log, on, on_dispose, on_raw, provide, register_callback, register_callback_raw, unregister_callback};
pub use serde::{Deserialize, Serialize};
pub use services::server::{HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE};
pub use services::{
  SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES, env, http, kv, logger, server, ssr, timer, variables,
};

/// Supported scalar/structural field types in a self-declared guest [`ConfigSchema`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigFieldType {
  String,
  Int,
  Float,
  Number,
  Bool,
  Array,
  Object,
  Any,
}

/// Per-field type and requirement specification inside [`ConfigSchema`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigFieldSchema {
  #[serde(rename = "type")]
  pub field_type: ConfigFieldType,
  #[serde(default)]
  pub required: bool,
}

impl ConfigFieldSchema {
  pub const fn optional(field_type: ConfigFieldType) -> Self {
    Self { field_type, required: false }
  }
  pub const fn required(field_type: ConfigFieldType) -> Self {
    Self { field_type, required: true }
  }
}

/// Declarative typed configuration schema.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSchema {
  #[serde(default)]
  pub fields: BTreeMap<String, ConfigFieldSchema>,
  #[serde(default)]
  pub strict: bool,
}

impl ConfigSchema {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_field(mut self, name: impl Into<String>, field_type: ConfigFieldType, required: bool) -> Self {
    self.fields.insert(name.into(), ConfigFieldSchema { field_type, required });
    self
  }
  pub fn with_strict(mut self, strict: bool) -> Self {
    self.strict = strict;
    self
  }
}

/// Trait implemented by `cordis:plugin@1.0.0` guest plugins.
#[cfg(feature = "runtime")]
pub trait CordisPlugin {
  /// Typed configuration decoded from `postcard` bytes passed to `guest.apply`.
  type Config: serde::de::DeserializeOwned;

  /// Initializes the plugin with its decoded configuration.
  fn apply(config: Self::Config) -> Result<(), String>;

  /// Handles an event delivered on a subscribed topic.
  fn on_event(topic: &str, payload: &[u8]) -> Result<(), String> {
    runtime::dispatch_event(topic, payload)
  }

  /// Handles an RPC call to a service provided by this plugin.
  fn on_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    runtime::dispatch_call(service, method, payload)
  }

  /// Cleans up plugin resources before instance drop.
  fn dispose() {
    runtime::run_disposers();
  }
}

/// Decodes `apply` bytes into `P::Config` (treating empty bytes as `postcard` empty payload) and calls `P::apply`.
#[cfg(feature = "runtime")]
#[doc(hidden)]
pub fn __apply_trait_plugin<P: CordisPlugin>(config_bytes: &[u8]) -> Result<(), String> {
  let cfg: P::Config = decode(config_bytes).map_err(|e| format!("config decode failed: {e}"))?;
  P::apply(cfg)
}

/// Convenient prelude re-exporting commonly used SDK items.
#[cfg(feature = "runtime")]
pub mod prelude {
  pub use crate::{
    ConfigFieldSchema, ConfigFieldType, ConfigSchema, CordisPlugin, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, Deserialize, GuestError, HostLogLevel, HttpRequestEnvelope, HttpRequestStream,
    HttpResponseEnvelope, HttpResponseStream, HttpRouter, KvStore, MAX_WIRE_PAYLOAD_BYTES, SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR,
    SERVICE_TIMER, SERVICE_VARIABLES, Serialize, ServiceRouter, String, ToString, Vec, call, call_raw, decode, decode_bounded, emit, emit_raw, encode, encode_bounded, env, export_plugin, format, fs,
    http, kv, log, logger, on, on_dispose, on_raw, plugin, provide, register_callback, register_callback_raw, rpc, server, ssr, timer, unregister_callback, variables, vec,
  };
}

/// Exports a [`CordisPlugin`] trait implementation for `cordis:plugin@1.0.0`.
#[cfg(feature = "runtime")]
#[macro_export]
macro_rules! export_plugin {
  ($plugin:ty) => {
    #[cfg(target_arch = "wasm32")]
    mod __cordis_plugin_export {
      use super::*;

      struct __CordisGuest;

      impl $crate::wit::exports::cordis::plugin::guest::Guest for __CordisGuest {
        fn apply(config: $crate::Vec<u8>) -> Result<(), $crate::String> {
          $crate::__apply_trait_plugin::<$plugin>(&config)
        }

        fn on_event(topic: $crate::String, payload: $crate::Vec<u8>) -> Result<(), $crate::String> {
          <$plugin as $crate::CordisPlugin>::on_event(&topic, &payload)
        }

        fn on_call(service: $crate::String, method: $crate::String, payload: $crate::Vec<u8>) -> Result<$crate::Vec<u8>, $crate::String> {
          <$plugin as $crate::CordisPlugin>::on_call(&service, &method, &payload)
        }

        fn dispose() {
          <$plugin as $crate::CordisPlugin>::dispose();
        }
      }

      $crate::wit::export_wit_plugin!(__CordisGuest with_types_in $crate::wit);
    }
  };
}

/// Exports a function-based Cordis WASM plugin for `cordis:plugin@1.0.0`.
#[cfg(feature = "runtime")]
#[macro_export]
macro_rules! plugin {
  ($config:ty, $apply:expr) => {
    struct __CordisFnPlugin;

    impl $crate::CordisPlugin for __CordisFnPlugin {
      type Config = $config;

      fn apply(config: Self::Config) -> Result<(), $crate::String> {
        let f: fn($config) -> Result<(), $crate::String> = $apply;
        f(config)
      }
    }

    $crate::export_plugin!(__CordisFnPlugin);
  };
}
