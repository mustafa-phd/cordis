//! `#![no_std]` + `alloc` WebAssembly Component Model guest SDK for Cordis (`cordis:plugin@0.1.0`).
//!
//! Write a typed Cordis WASM plugin in under 40 lines using [`plugin!`] or [`CordisPlugin`] +
//! [`export_plugin!`], with strict `postcard` binary framing (zero JSON, minimal dependencies),
//! O(1) event dispatch, typed host service clients (`http`, `timer`, `logger`, `env`, `server`),
//! and native host test stubs (`testing::TestHarness`) for running unit tests with `cargo test`.
#![no_std]
#![deny(unsafe_code)]

extern crate alloc;

pub mod codec;
pub mod fs;
mod host;
pub mod runtime;
pub mod services;
#[cfg(target_arch = "wasm32")]
#[doc(hidden)]
pub mod wit;

/// Native host testing harness available on non-`wasm32` targets for `cargo test`.
#[cfg(not(target_arch = "wasm32"))]
pub mod testing {
    pub use crate::host::TestHarness;
}

pub use alloc::format;
pub use alloc::string::{String, ToString};
pub use alloc::vec;
pub use alloc::vec::Vec;
pub use codec::{decode, encode, GuestError};
pub use runtime::{call_service, emit, has_service, on, on_dispose, on_reply, unsubscribe};
pub use serde::{Deserialize, Serialize};
pub use services::server::{HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE};
pub use services::{
    env, http, logger, server, timer, SERVICE_ENV, SERVICE_HTTP, SERVICE_LOGGER, SERVICE_SERVER,
    SERVICE_TIMER,
};

/// Convenient prelude re-exporting the most commonly used plugin SDK items.
pub mod prelude {
    pub use crate::{
        call_service, decode, emit, encode, env, export_plugin, format, fs, has_service, http,
        logger, on, on_dispose, on_reply, plugin, server, timer, unsubscribe, vec, CordisPlugin,
        Deserialize, GuestError, Serialize, String, ToString, Vec, SERVICE_ENV, SERVICE_HTTP,
        SERVICE_LOGGER, SERVICE_SERVER, SERVICE_TIMER,
    };
}

/// Trait-based lifecycle interface for Cordis WASM plugins exported via [`export_plugin!`].
pub trait CordisPlugin {
    /// Plugin configuration decoded from `postcard` bytes during `lifecycle.init`.
    type Config: serde::de::DeserializeOwned;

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

#[doc(hidden)]
pub fn __init_trait_plugin<P: CordisPlugin>(config_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let config: P::Config = codec::decode(config_bytes).map_err(String::from)?;
    P::init(config)
}

/// Exports a function-based Cordis WASM plugin for `cordis:plugin@0.1.0`.
///
/// `$config` is the `DeserializeOwned` configuration type and `$apply` is
/// `fn(Config) -> Result<(), String>`.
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

            $crate::wit::export_wit_plugin!(__CordisPluginGuest with_types_in $crate::wit);
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[allow(dead_code)]
        pub mod __cordis_plugin_native {
            use super::*;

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

            $crate::wit::export_wit_plugin!(__CordisTraitGuest with_types_in $crate::wit);
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[allow(dead_code)]
        pub mod __cordis_plugin_native {
            use super::*;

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

#[doc(hidden)]
#[allow(non_camel_case_types)]
pub type u8_alias = u8;
