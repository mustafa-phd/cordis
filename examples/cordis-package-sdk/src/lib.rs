//! `#![no_std]` + `alloc` WebAssembly Component Model guest SDK for Cordis (`cordis:plugin@0.2.0`).
//!
//! Write a typed Cordis WASM plugin using [`plugin_v2!`] or [`CordisPluginV2`] +
//! [`export_plugin_v2!`], with typed `cordis:plugin@0.2.0` WIT host interfaces (`v2::http`,
//! `v2::timer`, `v2::logger`, `v2::env`, `v2::server`, `v2::ssr`, `v2::fs`, `v2::kv`,
//! `v2::variables`, `v2::events`), bounded `postcard` binary framing (zero JSON, minimal
//! dependencies), O(1) event subscription and HTTP route dispatch, and native host test stubs
//! (`testing::TestHarness`) for running unit tests with `cargo test`.
//!
//! # Quick Example
//!
//! ```
//! use cordis_package_sdk::prelude::*;
//! use cordis_package_sdk::testing::TestHarness;
//!
//! struct DemoPlugin;
//!
//! impl CordisPluginV2 for DemoPlugin {
//!     type Config = ();
//!
//!     fn init(_config: ()) -> Result<Vec<u8>, String> {
//!         v2::kv::set("default", "greeting", b"hello from cordis-package-sdk")?;
//!         v2::get("/hello", |_req| {
//!             let body = v2::kv::get("default", "greeting")?.unwrap_or_default();
//!             Ok(v2::types::HttpResponseEnvelope::text(
//!                 String::from_utf8_lossy(&body).into_owned(),
//!             ))
//!         })
//!         .map_err(String::from)?;
//!         Ok(Vec::new())
//!     }
//! }
//!
//! let harness = TestHarness::new();
//! harness.init_v2::<DemoPlugin>(Vec::new()).unwrap();
//! let resp = harness
//!     .on_http_request_v2::<DemoPlugin>(
//!         &v2::route_event_name("GET", "/hello"),
//!         v2::types::HttpRequestEnvelope {
//!             method: String::from("GET"),
//!             url: String::from("/hello"),
//!             path: String::from("/hello"),
//!             query: Vec::new(),
//!             headers: Vec::new(),
//!             params: Vec::new(),
//!             body: Vec::new(),
//!         },
//!     )
//!     .unwrap();
//! assert_eq!(resp.status, 200);
//! assert_eq!(resp.body, b"hello from cordis-package-sdk");
//! harness.dispose_v2::<DemoPlugin>().unwrap();
//! ```
#![no_std]
#![deny(unsafe_code)]

extern crate alloc;

pub mod codec;
pub mod fs;
#[cfg(feature = "runtime")]
mod host;
#[cfg(feature = "runtime")]
pub mod runtime;
pub mod services;
pub mod v2;
#[cfg(all(feature = "runtime", target_arch = "wasm32"))]
#[doc(hidden)]
pub mod wit_v2;

/// Native host testing harness available on non-`wasm32` targets for `cargo test`.
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub mod testing {
  pub use crate::host::TestHarness;
}

pub use alloc::collections::BTreeMap;
pub use alloc::format;
pub use alloc::string::{String, ToString};
pub use alloc::vec;
pub use alloc::vec::Vec;
pub use codec::{DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError, MAX_WIRE_PAYLOAD_BYTES, decode, decode_bounded, encode, encode_bounded};
#[cfg(feature = "runtime")]
pub use runtime::{emit, on, on_dispose, on_reply, unsubscribe};
pub use serde::{Deserialize, Serialize};
pub use services::server::{HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE};
pub use services::{
  SERVICE_ENV, SERVICE_FS_EXT, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES, env, http, kv, logger, server, ssr, timer, variables,
};
pub use v2::CordisPluginV2;

/// Supported scalar/structural field types in a self-declared guest [`ConfigSchema`].
///
/// Wire-compatible via `postcard` with `cordis_package_wasm::WasmConfigFieldType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigFieldType {
  /// UTF-8 string value.
  String,
  /// Signed/unsigned integer value.
  Int,
  /// Floating-point number value.
  Float,
  /// Any numeric value (integer or float).
  Number,
  /// Boolean value.
  Bool,
  /// Sequence/array value.
  Array,
  /// Key-value map/object value.
  Object,
  /// Any value type.
  Any,
}

/// Per-field type and requirement specification inside [`ConfigSchema`].
///
/// Wire-compatible via `postcard` with `cordis_package_wasm::WasmConfigFieldSchema`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigFieldSchema {
  /// Expected configuration value type.
  #[serde(rename = "type")]
  pub field_type: ConfigFieldType,
  /// Whether this field must be present and non-null.
  #[serde(default)]
  pub required: bool,
}

impl ConfigFieldSchema {
  /// Creates an optional field schema of the given type.
  pub const fn optional(field_type: ConfigFieldType) -> Self {
    Self { field_type, required: false }
  }

  /// Creates a required field schema of the given type.
  pub const fn required(field_type: ConfigFieldType) -> Self {
    Self { field_type, required: true }
  }
}

/// Declarative typed configuration schema returned by [`CordisPluginV2::schema`].
///
/// Backed by `BTreeMap` for deterministic `#![no_std]` serialization and wire-compatible via
/// `postcard` with `cordis_package_wasm::WasmConfigSchema`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSchema {
  /// Expected configuration fields keyed by name.
  #[serde(default)]
  pub fields: BTreeMap<String, ConfigFieldSchema>,
  /// When `true`, reject unknown configuration keys not declared in `fields`.
  #[serde(default)]
  pub strict: bool,
}

impl ConfigSchema {
  /// Creates an empty, non-strict [`ConfigSchema`].
  pub fn new() -> Self {
    Self::default()
  }

  /// Inserts a field schema definition.
  pub fn with_field(mut self, name: impl Into<String>, field_type: ConfigFieldType, required: bool) -> Self {
    self.fields.insert(name.into(), ConfigFieldSchema { field_type, required });
    self
  }

  /// Enables or disables strict mode (rejecting undeclared config fields).
  pub fn with_strict(mut self, strict: bool) -> Self {
    self.strict = strict;
    self
  }
}

/// Convenient prelude re-exporting the most commonly used plugin SDK items.
#[cfg(feature = "runtime")]
pub mod prelude {
  pub use crate::{
    ConfigFieldSchema, ConfigFieldType, ConfigSchema, CordisPluginV2, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, Deserialize, GuestError, HttpRequestEnvelope, HttpResponseEnvelope, MAX_WIRE_PAYLOAD_BYTES,
    SERVICE_ENV, SERVICE_FS_EXT, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES, Serialize, String, ToString, Vec, decode, decode_bounded,
    emit, encode, encode_bounded, env, export_plugin_v2, format, fs, http, kv, logger, on, on_dispose, on_reply, plugin_v2, server, ssr, timer, unsubscribe, v2, variables, vec,
  };
}

#[cfg(feature = "runtime")]
#[doc(hidden)]
#[macro_export]
macro_rules! __define_plugin_v2_exports {
  (
    guest: $guest:ident,
    schema: $schema:expr,
    init: |$init_cfg:ident| $init:expr,
    on_event: |$ev_name:ident, $ev_payload:ident| $on_event:expr,
    on_http_request: |$http_ev:ident, $http_req:ident| $on_http_request:expr,
    on_fs_watch: |$fs_ev:ident, $fs_event:ident| $on_fs_watch:expr,
    on_ssr_head: |$head_ev:ident, $head_page:ident| $on_ssr_head:expr,
    on_ssr_slot: |$slot_ev:ident, $slot_name:ident, $slot_props:ident| $on_ssr_slot:expr,
    dispose: $dispose:expr,
  ) => {
    #[cfg(target_arch = "wasm32")]
    mod __cordis_plugin_v2_export {
      use super::*;

      struct $guest;

      impl $crate::wit_v2::exports::cordis::plugin::lifecycle::Guest for $guest {
        fn init($init_cfg: $crate::Vec<$crate::v2::types::ConfigEntry>) -> Result<$crate::Vec<u8>, $crate::String> {
          $init
        }

        fn on_event(event_name: $crate::String, payload: $crate::Vec<u8>) -> Result<$crate::Vec<u8>, $crate::String> {
          let ($ev_name, $ev_payload) = (event_name.as_str(), payload.as_slice());
          $on_event
        }

        fn on_http_request(event_name: $crate::String, $http_req: $crate::v2::types::HttpRequestEnvelope) -> Result<$crate::v2::types::HttpResponseEnvelope, $crate::String> {
          let $http_ev = event_name.as_str();
          $on_http_request
        }

        fn on_fs_watch(event_name: $crate::String, $fs_event: $crate::v2::fs::WatchEvent) -> Result<(), $crate::String> {
          let $fs_ev = event_name.as_str();
          $on_fs_watch
        }

        fn on_ssr_head(event_name: $crate::String, $head_page: $crate::v2::ssr::PageInfo) -> Result<$crate::Vec<$crate::v2::ssr::HeadElement>, $crate::String> {
          let $head_ev = event_name.as_str();
          $on_ssr_head
        }

        fn on_ssr_slot(event_name: $crate::String, slot_name: $crate::String, $slot_props: $crate::Vec<$crate::v2::types::ConfigEntry>) -> Result<$crate::String, $crate::String> {
          let ($slot_ev, $slot_name) = (event_name.as_str(), slot_name.as_str());
          $on_ssr_slot
        }

        fn dispose() -> Result<(), $crate::String> {
          $dispose
        }
      }

      impl $crate::wit_v2::exports::cordis::plugin::config_schema::Guest for $guest {
        fn schema() -> Result<Option<$crate::v2::config_schema::ConfigSchema>, $crate::String> {
          $schema
        }
      }

      $crate::wit_v2::export_wit_plugin_v2!($guest with_types_in $crate::wit_v2);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[allow(dead_code)]
    pub mod __cordis_plugin_v2_native {
      use super::*;

      pub fn schema() -> Result<Option<$crate::v2::config_schema::ConfigSchema>, $crate::String> {
        $schema
      }

      pub fn init($init_cfg: $crate::Vec<$crate::v2::types::ConfigEntry>) -> Result<$crate::Vec<u8>, $crate::String> {
        $init
      }

      pub fn on_event($ev_name: &str, $ev_payload: &[u8]) -> Result<$crate::Vec<u8>, $crate::String> {
        $on_event
      }

      pub fn on_http_request($http_ev: &str, $http_req: $crate::v2::types::HttpRequestEnvelope) -> Result<$crate::v2::types::HttpResponseEnvelope, $crate::String> {
        $on_http_request
      }

      pub fn on_fs_watch($fs_ev: &str, $fs_event: $crate::v2::fs::WatchEvent) -> Result<(), $crate::String> {
        $on_fs_watch
      }

      pub fn on_ssr_head($head_ev: &str, $head_page: $crate::v2::ssr::PageInfo) -> Result<$crate::Vec<$crate::v2::ssr::HeadElement>, $crate::String> {
        $on_ssr_head
      }

      pub fn on_ssr_slot($slot_ev: &str, $slot_name: &str, $slot_props: $crate::Vec<$crate::v2::types::ConfigEntry>) -> Result<$crate::String, $crate::String> {
        $on_ssr_slot
      }

      pub fn dispose() -> Result<(), $crate::String> {
        $dispose
      }
    }
  };
}

/// Exports a function-based Cordis WASM plugin for `cordis:plugin@0.2.0`.
///
/// `$config` is the `DeserializeOwned` configuration type decoded directly from `0.2.0`
/// [`v2::types::ConfigEntry`] values and `$apply` is `fn(Config) -> Result<(), String>`.
#[cfg(feature = "runtime")]
#[macro_export]
macro_rules! plugin_v2 {
  ($config:ty, $apply:expr) => {
    $crate::__define_plugin_v2_exports! {
      guest: __CordisPluginGuestV2,
      schema: Ok(None),
      init: |config| $crate::v2::init_with_config::<$config, _>(&config, $apply),
      on_event: |event_name, payload| $crate::runtime::dispatch_event(event_name, payload),
      on_http_request: |event_name, request| $crate::runtime::dispatch_http_request(event_name, request),
      on_fs_watch: |_event_name, _event| Ok(()),
      on_ssr_head: |_event_name, _page| Ok($crate::Vec::new()),
      on_ssr_slot: |_event_name, _slot_name, _props| Ok($crate::String::new()),
      dispose: $crate::runtime::run_disposers_v2(),
    }
  };
}

/// Exports a [`CordisPluginV2`] trait implementation for typed `cordis:plugin@0.2.0`.
#[cfg(feature = "runtime")]
#[macro_export]
macro_rules! export_plugin_v2 {
  ($plugin:ty) => {
    $crate::__define_plugin_v2_exports! {
      guest: __CordisTraitGuestV2,
      schema: $crate::v2::__schema_trait_plugin_v2::<$plugin>(),
      init: |config| $crate::v2::__init_trait_plugin_v2::<$plugin>(&config),
      on_event: |event_name, payload| <$plugin as $crate::CordisPluginV2>::on_event(event_name, payload),
      on_http_request: |event_name, request| <$plugin as $crate::CordisPluginV2>::on_http_request(event_name, request),
      on_fs_watch: |event_name, event| <$plugin as $crate::CordisPluginV2>::on_fs_watch(event_name, event),
      on_ssr_head: |event_name, page| <$plugin as $crate::CordisPluginV2>::on_ssr_head(event_name, page),
      on_ssr_slot: |event_name, slot_name, props| <$plugin as $crate::CordisPluginV2>::on_ssr_slot(event_name, slot_name, props),
      dispose: <$plugin as $crate::CordisPluginV2>::dispose(),
    }
  };
}
