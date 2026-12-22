//! `#![no_std]` + `alloc` WebAssembly Component Model guest SDK for Cordis (`cordis:plugin@0.1.0`).
//!
//! Write a typed Cordis WASM plugin in under 40 lines using [`plugin!`] or [`CordisPlugin`] +
//! [`export_plugin!`], with strict bounded `postcard` binary framing (zero JSON, minimal dependencies),
//! O(1) event subscription and dispatch, typed host service clients (`http`, `timer`, `logger`,
//! `env`, `server`, `ssr`, `package_manager`, and `fs_ext` filesystem mutations), and native host
//! test stubs (`testing::TestHarness`) for running unit tests with `cargo test`.
//!
//! # Quick Example
//!
//! ```
//! use cordis_package_sdk::prelude::*;
//! use cordis_package_sdk::testing::TestHarness;
//!
//! let harness = TestHarness::new();
//! let resp = HttpResponseEnvelope::text("hello from cordis-package-sdk")
//!     .with_status_text("OK");
//! assert_eq!(resp.status, 200);
//! assert_eq!(resp.body, b"hello from cordis-package-sdk");
//!
//! harness.mock_service_typed::<timer::ScheduleTimerRequest, timer::ScheduleTimerResponse, _>(
//!     SERVICE_TIMER,
//!     "schedule",
//!     |_req| Ok(timer::ScheduleTimerResponse { timer_id: 7 }),
//! );
//! let timer_id = timer::set_timeout(100, "job:run", &"payload").unwrap();
//! assert_eq!(timer_id, 7);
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
pub mod wit;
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
pub use codec::{
    DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError, MAX_WIRE_PAYLOAD_BYTES, decode, decode_bounded,
    encode, encode_bounded,
};
#[cfg(feature = "runtime")]
pub use runtime::{call_service, emit, has_service, on, on_dispose, on_reply, unsubscribe};
pub use serde::{Deserialize, Serialize};
pub use services::server::{HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE};
pub use services::{
    SERVICE_ENV, SERVICE_FS_EXT, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_PACKAGE_MANAGER,
    SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES, env, http, kv, logger,
    package_manager, server, ssr, timer, variables,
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
        Self {
            field_type,
            required: false,
        }
    }

    /// Creates a required field schema of the given type.
    pub const fn required(field_type: ConfigFieldType) -> Self {
        Self {
            field_type,
            required: true,
        }
    }
}

/// Declarative typed configuration schema returned by [`CordisPlugin::schema`].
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
    pub fn with_field(
        mut self,
        name: impl Into<String>,
        field_type: ConfigFieldType,
        required: bool,
    ) -> Self {
        self.fields.insert(
            name.into(),
            ConfigFieldSchema {
                field_type,
                required,
            },
        );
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
        ConfigFieldSchema, ConfigFieldType, ConfigSchema, CordisPlugin, CordisPluginV2,
        DEFAULT_MAX_WIRE_PAYLOAD_BYTES, Deserialize, GuestError, HttpRequestEnvelope,
        HttpResponseEnvelope, MAX_WIRE_PAYLOAD_BYTES, SERVICE_ENV, SERVICE_FS_EXT, SERVICE_HTTP,
        SERVICE_KV, SERVICE_LOGGER, SERVICE_PACKAGE_MANAGER, SERVICE_SERVER, SERVICE_SSR,
        SERVICE_TIMER, SERVICE_VARIABLES, Serialize, String, ToString, Vec, call_service, decode,
        decode_bounded, emit, encode, encode_bounded, env, export_plugin, export_plugin_v2, format,
        fs, has_service, http, kv, logger, on, on_dispose, on_reply, package_manager, plugin,
        plugin_v2, server, ssr, timer, unsubscribe, v2, variables, vec,
    };
}

/// Trait-based lifecycle interface for Cordis WASM plugins exported via [`export_plugin!`].
#[cfg(feature = "runtime")]
pub trait CordisPlugin {
    /// Plugin configuration decoded from `postcard` bytes during `lifecycle.init`.
    type Config: serde::de::DeserializeOwned;

    /// Optionally declares a typed configuration schema validated by the host before `init`.
    fn schema() -> Option<ConfigSchema> {
        None
    }

    /// Initializes the plugin with its decoded configuration.
    ///
    /// Returns optional `postcard`-encoded initialization metadata bytes.
    fn init(config: Self::Config) -> Result<Vec<u8>, String>;

    /// Handles an incoming host event. Defaults to dispatching O(1) handlers registered via [`on`]
    /// or [`on_reply`].
    fn on_event(event_name: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
        runtime::dispatch_event(event_name, payload)
    }

    /// Cleans up plugin state before the Wasmtime store is dropped.
    /// Defaults to running all [`on_dispose`] callbacks in LIFO order.
    fn dispose() -> Result<(), String> {
        runtime::run_disposers()
    }
}

#[cfg(feature = "runtime")]
#[doc(hidden)]
pub fn __init_trait_plugin<P: CordisPlugin>(config_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let config: P::Config = codec::decode(config_bytes).map_err(String::from)?;
    P::init(config)
}

#[cfg(feature = "runtime")]
#[doc(hidden)]
pub fn __schema_trait_plugin<P: CordisPlugin>() -> Result<Vec<u8>, String> {
    match P::schema() {
        Some(schema) => codec::encode(&schema).map_err(String::from),
        None => Ok(Vec::new()),
    }
}

/// Exports a function-based Cordis WASM plugin for `cordis:plugin@0.1.0`.
///
/// `$config` is the `DeserializeOwned` configuration type and `$apply` is
/// `fn(Config) -> Result<(), String>`.
#[cfg(feature = "runtime")]
#[macro_export]
macro_rules! plugin {
    ($config:ty, $apply:expr) => {
        #[cfg(target_arch = "wasm32")]
        mod __cordis_plugin_export {
            use super::*;

            struct __CordisPluginGuest;

            impl $crate::wit::exports::cordis::plugin::lifecycle::Guest for __CordisPluginGuest {
                fn init(config: $crate::Vec<u8>) -> Result<$crate::Vec<u8>, $crate::String> {
                    $crate::runtime::init_with_config::<$config, _>(&config, $apply)
                }

                fn on_event(
                    event_name: $crate::String,
                    payload: $crate::Vec<u8>,
                ) -> Result<$crate::Vec<u8>, $crate::String> {
                    $crate::runtime::dispatch_event(&event_name, &payload)
                }

                fn dispose() -> Result<(), $crate::String> {
                    $crate::runtime::run_disposers()
                }
            }

            impl $crate::wit::exports::cordis::plugin::config_schema::Guest for __CordisPluginGuest {
                fn schema() -> Result<$crate::Vec<u8>, $crate::String> {
                    Ok($crate::Vec::new())
                }
            }

            $crate::wit::export_wit_plugin!(__CordisPluginGuest with_types_in $crate::wit);
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[allow(dead_code)]
        pub mod __cordis_plugin_native {
            use super::*;

            pub fn schema() -> Result<$crate::Vec<u8>, $crate::String> {
                Ok($crate::Vec::new())
            }

            pub fn init(config: &[$crate::u8_alias]) -> Result<$crate::Vec<u8>, $crate::String> {
                $crate::runtime::init_with_config::<$config, _>(config, $apply)
            }

            pub fn on_event(
                event_name: &str,
                payload: &[u8],
            ) -> Result<$crate::Vec<u8>, $crate::String> {
                $crate::runtime::dispatch_event(event_name, payload)
            }

            pub fn dispose() -> Result<(), $crate::String> {
                $crate::runtime::run_disposers()
            }
        }
    };
}

/// Exports a [`CordisPlugin`] trait implementation for `cordis:plugin@0.1.0`.
#[cfg(feature = "runtime")]
#[macro_export]
macro_rules! export_plugin {
    ($plugin:ty) => {
        #[cfg(target_arch = "wasm32")]
        mod __cordis_plugin_export {
            use super::*;

            struct __CordisTraitGuest;

            impl $crate::wit::exports::cordis::plugin::lifecycle::Guest for __CordisTraitGuest {
                fn init(config: $crate::Vec<u8>) -> Result<$crate::Vec<u8>, $crate::String> {
                    $crate::__init_trait_plugin::<$plugin>(&config)
                }

                fn on_event(
                    event_name: $crate::String,
                    payload: $crate::Vec<u8>,
                ) -> Result<$crate::Vec<u8>, $crate::String> {
                    <$plugin as $crate::CordisPlugin>::on_event(&event_name, &payload)
                }

                fn dispose() -> Result<(), $crate::String> {
                    <$plugin as $crate::CordisPlugin>::dispose()
                }
            }

            impl $crate::wit::exports::cordis::plugin::config_schema::Guest for __CordisTraitGuest {
                fn schema() -> Result<$crate::Vec<u8>, $crate::String> {
                    $crate::__schema_trait_plugin::<$plugin>()
                }
            }

            $crate::wit::export_wit_plugin!(__CordisTraitGuest with_types_in $crate::wit);
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[allow(dead_code)]
        pub mod __cordis_plugin_native {
            use super::*;

            pub fn schema() -> Result<$crate::Vec<u8>, $crate::String> {
                $crate::__schema_trait_plugin::<$plugin>()
            }

            pub fn init(config: &[u8]) -> Result<$crate::Vec<u8>, $crate::String> {
                $crate::__init_trait_plugin::<$plugin>(config)
            }

            pub fn on_event(
                event_name: &str,
                payload: &[u8],
            ) -> Result<$crate::Vec<u8>, $crate::String> {
                <$plugin as $crate::CordisPlugin>::on_event(event_name, payload)
            }

            pub fn dispose() -> Result<(), $crate::String> {
                <$plugin as $crate::CordisPlugin>::dispose()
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
        #[cfg(target_arch = "wasm32")]
        mod __cordis_plugin_v2_export {
            use super::*;

            struct __CordisPluginGuestV2;

            impl $crate::wit_v2::exports::cordis::plugin::lifecycle::Guest
                for __CordisPluginGuestV2
            {
                fn init(
                    config: $crate::Vec<$crate::v2::types::ConfigEntry>,
                ) -> Result<$crate::Vec<u8>, $crate::String> {
                    $crate::v2::init_with_config::<$config, _>(&config, $apply)
                }

                fn on_event(
                    event_name: $crate::String,
                    payload: $crate::Vec<u8>,
                ) -> Result<$crate::Vec<u8>, $crate::String> {
                    $crate::runtime::dispatch_event(&event_name, &payload)
                }

                fn on_http_request(
                    event_name: $crate::String,
                    request: $crate::v2::types::HttpRequestEnvelope,
                ) -> Result<$crate::v2::types::HttpResponseEnvelope, $crate::String> {
                    $crate::runtime::dispatch_http_request(&event_name, request)
                }

                fn on_fs_watch(
                    _event_name: $crate::String,
                    _event: $crate::v2::fs::WatchEvent,
                ) -> Result<(), $crate::String> {
                    Ok(())
                }

                fn on_ssr_head(
                    _event_name: $crate::String,
                    _page: $crate::v2::ssr::PageInfo,
                ) -> Result<$crate::Vec<$crate::v2::ssr::HeadElement>, $crate::String> {
                    Ok($crate::Vec::new())
                }

                fn on_ssr_slot(
                    _event_name: $crate::String,
                    _slot_name: $crate::String,
                    _props: $crate::Vec<$crate::v2::types::ConfigEntry>,
                ) -> Result<$crate::String, $crate::String> {
                    Ok($crate::String::new())
                }

                fn dispose() -> Result<(), $crate::String> {
                    $crate::runtime::run_disposers_v2()
                }
            }

            impl $crate::wit_v2::exports::cordis::plugin::config_schema::Guest
                for __CordisPluginGuestV2
            {
                fn schema() -> Result<
                    Option<$crate::v2::config_schema::ConfigSchema>,
                    $crate::String,
                > {
                    Ok(None)
                }
            }

            $crate::wit_v2::export_wit_plugin_v2!(__CordisPluginGuestV2 with_types_in $crate::wit_v2);
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[allow(dead_code)]
        pub mod __cordis_plugin_v2_native {
            use super::*;

            pub fn schema() -> Result<Option<$crate::v2::config_schema::ConfigSchema>, $crate::String>
            {
                Ok(None)
            }

            pub fn init(
                config: $crate::Vec<$crate::v2::types::ConfigEntry>,
            ) -> Result<$crate::Vec<u8>, $crate::String> {
                $crate::v2::init_with_config::<$config, _>(&config, $apply)
            }

            pub fn on_event(
                event_name: &str,
                payload: &[u8],
            ) -> Result<$crate::Vec<u8>, $crate::String> {
                $crate::runtime::dispatch_event(event_name, payload)
            }

            pub fn on_http_request(
                event_name: &str,
                request: $crate::v2::types::HttpRequestEnvelope,
            ) -> Result<$crate::v2::types::HttpResponseEnvelope, $crate::String> {
                $crate::runtime::dispatch_http_request(event_name, request)
            }

            pub fn on_fs_watch(
                _event_name: &str,
                _event: $crate::v2::fs::WatchEvent,
            ) -> Result<(), $crate::String> {
                Ok(())
            }

            pub fn on_ssr_head(
                _event_name: &str,
                _page: $crate::v2::ssr::PageInfo,
            ) -> Result<$crate::Vec<$crate::v2::ssr::HeadElement>, $crate::String> {
                Ok($crate::Vec::new())
            }

            pub fn on_ssr_slot(
                _event_name: &str,
                _slot_name: &str,
                _props: $crate::Vec<$crate::v2::types::ConfigEntry>,
            ) -> Result<$crate::String, $crate::String> {
                Ok($crate::String::new())
            }

            pub fn dispose() -> Result<(), $crate::String> {
                $crate::runtime::run_disposers_v2()
            }
        }
    };
}

/// Exports a [`CordisPluginV2`] trait implementation for typed `cordis:plugin@0.2.0`.
#[cfg(feature = "runtime")]
#[macro_export]
macro_rules! export_plugin_v2 {
    ($plugin:ty) => {
        #[cfg(target_arch = "wasm32")]
        mod __cordis_plugin_v2_export {
            use super::*;

            struct __CordisTraitGuestV2;

            impl $crate::wit_v2::exports::cordis::plugin::lifecycle::Guest for __CordisTraitGuestV2 {
                fn init(
                    config: $crate::Vec<$crate::v2::types::ConfigEntry>,
                ) -> Result<$crate::Vec<u8>, $crate::String> {
                    $crate::v2::__init_trait_plugin_v2::<$plugin>(&config)
                }

                fn on_event(
                    event_name: $crate::String,
                    payload: $crate::Vec<u8>,
                ) -> Result<$crate::Vec<u8>, $crate::String> {
                    <$plugin as $crate::CordisPluginV2>::on_event(&event_name, &payload)
                }

                fn on_http_request(
                    event_name: $crate::String,
                    request: $crate::v2::types::HttpRequestEnvelope,
                ) -> Result<$crate::v2::types::HttpResponseEnvelope, $crate::String> {
                    <$plugin as $crate::CordisPluginV2>::on_http_request(&event_name, request)
                }

                fn on_fs_watch(
                    event_name: $crate::String,
                    event: $crate::v2::fs::WatchEvent,
                ) -> Result<(), $crate::String> {
                    <$plugin as $crate::CordisPluginV2>::on_fs_watch(&event_name, event)
                }

                fn on_ssr_head(
                    event_name: $crate::String,
                    page: $crate::v2::ssr::PageInfo,
                ) -> Result<$crate::Vec<$crate::v2::ssr::HeadElement>, $crate::String> {
                    <$plugin as $crate::CordisPluginV2>::on_ssr_head(&event_name, page)
                }

                fn on_ssr_slot(
                    event_name: $crate::String,
                    slot_name: $crate::String,
                    props: $crate::Vec<$crate::v2::types::ConfigEntry>,
                ) -> Result<$crate::String, $crate::String> {
                    <$plugin as $crate::CordisPluginV2>::on_ssr_slot(&event_name, &slot_name, props)
                }

                fn dispose() -> Result<(), $crate::String> {
                    <$plugin as $crate::CordisPluginV2>::dispose()
                }
            }

            impl $crate::wit_v2::exports::cordis::plugin::config_schema::Guest
                for __CordisTraitGuestV2
            {
                fn schema() -> Result<
                    Option<$crate::v2::config_schema::ConfigSchema>,
                    $crate::String,
                > {
                    $crate::v2::__schema_trait_plugin_v2::<$plugin>()
                }
            }

            $crate::wit_v2::export_wit_plugin_v2!(__CordisTraitGuestV2 with_types_in $crate::wit_v2);
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[allow(dead_code)]
        pub mod __cordis_plugin_v2_native {
            use super::*;

            pub fn schema() -> Result<Option<$crate::v2::config_schema::ConfigSchema>, $crate::String>
            {
                $crate::v2::__schema_trait_plugin_v2::<$plugin>()
            }

            pub fn init(
                config: $crate::Vec<$crate::v2::types::ConfigEntry>,
            ) -> Result<$crate::Vec<u8>, $crate::String> {
                $crate::v2::__init_trait_plugin_v2::<$plugin>(&config)
            }

            pub fn on_event(
                event_name: &str,
                payload: &[u8],
            ) -> Result<$crate::Vec<u8>, $crate::String> {
                <$plugin as $crate::CordisPluginV2>::on_event(event_name, payload)
            }

            pub fn on_http_request(
                event_name: &str,
                request: $crate::v2::types::HttpRequestEnvelope,
            ) -> Result<$crate::v2::types::HttpResponseEnvelope, $crate::String> {
                <$plugin as $crate::CordisPluginV2>::on_http_request(event_name, request)
            }

            pub fn on_fs_watch(
                event_name: &str,
                event: $crate::v2::fs::WatchEvent,
            ) -> Result<(), $crate::String> {
                <$plugin as $crate::CordisPluginV2>::on_fs_watch(event_name, event)
            }

            pub fn on_ssr_head(
                event_name: &str,
                page: $crate::v2::ssr::PageInfo,
            ) -> Result<$crate::Vec<$crate::v2::ssr::HeadElement>, $crate::String> {
                <$plugin as $crate::CordisPluginV2>::on_ssr_head(event_name, page)
            }

            pub fn on_ssr_slot(
                event_name: &str,
                slot_name: &str,
                props: $crate::Vec<$crate::v2::types::ConfigEntry>,
            ) -> Result<$crate::String, $crate::String> {
                <$plugin as $crate::CordisPluginV2>::on_ssr_slot(event_name, slot_name, props)
            }

            pub fn dispose() -> Result<(), $crate::String> {
                <$plugin as $crate::CordisPluginV2>::dispose()
            }
        }
    };
}

#[doc(hidden)]
#[allow(non_camel_case_types)]
pub type u8_alias = u8;
