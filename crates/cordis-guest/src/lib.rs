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
//! use cordis_guest::prelude::*;
//! use cordis_guest::testing::TestHarness;
//!
//! let harness = TestHarness::new();
//! let resp = ServerResponse::text("hello from cordis-guest")
//!     .with_status_text("OK");
//! assert_eq!(resp.status, 200);
//! assert_eq!(resp.body, b"hello from cordis-guest");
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
pub use codec::{
    decode, decode_bounded, encode, encode_bounded, GuestError, DEFAULT_MAX_WIRE_PAYLOAD_BYTES,
    MAX_WIRE_PAYLOAD_BYTES,
};
pub use runtime::{call_service, emit, has_service, on, on_dispose, on_reply, unsubscribe};
pub use serde::{Deserialize, Serialize};
pub use services::server::{
    HttpRequestEnvelope, HttpResponseEnvelope, ServerRequest, ServerResponse, POSTCARD_CONTENT_TYPE,
};
pub use services::{
    env, http, logger, package_manager, server, ssr, timer, SERVICE_ENV, SERVICE_FS_EXT,
    SERVICE_HTTP, SERVICE_LOGGER, SERVICE_PACKAGE_MANAGER, SERVICE_SERVER, SERVICE_SSR,
    SERVICE_TIMER,
};

/// Convenient prelude re-exporting the most commonly used plugin SDK items.
pub mod prelude {
    pub use crate::{
        call_service, decode, decode_bounded, emit, encode, encode_bounded, env, export_plugin,
        format, fs, has_service, http, logger, on, on_dispose, on_reply, package_manager, plugin,
        server, ssr, timer, unsubscribe, vec, CordisPlugin, Deserialize, GuestError, Serialize,
        ServerRequest, ServerResponse, String, ToString, Vec, DEFAULT_MAX_WIRE_PAYLOAD_BYTES,
        MAX_WIRE_PAYLOAD_BYTES, SERVICE_ENV, SERVICE_FS_EXT, SERVICE_HTTP, SERVICE_LOGGER,
        SERVICE_PACKAGE_MANAGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER,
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
