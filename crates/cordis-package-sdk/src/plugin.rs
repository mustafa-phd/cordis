use crate::codec::{GuestError, decode};
use crate::config::{self, WireConfigValue};
use crate::{String, Vec, format, runtime};

/// Trait implemented by `cordis:plugin@1.0.0` guest plugins.
pub trait CordisPlugin {
  type Config: serde::de::DeserializeOwned;
  fn apply(config: Self::Config) -> Result<(), String>;
  fn on_event(topic: &str, payload: &[u8]) -> Result<(), String> {
    runtime::dispatch_event(topic, payload)
  }
  fn on_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    runtime::dispatch_call(service, method, payload)
  }
  fn dispose() {
    runtime::run_disposers();
  }
}

/// Decodes `apply` bytes into `P::Config` and calls `P::apply`.
///
/// Accepts raw `postcard`-encoded `P::Config`, structured [`WireConfigValue`]
/// (from `cordis.yml` / `cordis_spec::ConfigValue`), or an empty `&[]` payload
/// for `()`, `Option<T>`, `Vec<T>`, and `#[serde(default)]` structs.
#[doc(hidden)]
pub fn __apply_trait_plugin<P: CordisPlugin>(config_bytes: &[u8]) -> Result<(), String> {
  let fmt_err = |e: GuestError| format!("config decode failed: {e}");
  if config_bytes.is_empty() {
    let cfg = decode::<P::Config>(config_bytes)
      .or_else(|_| config::decode_wire_config::<P::Config>(&WireConfigValue::Object(Vec::new())))
      .or_else(|_| config::decode_wire_config::<P::Config>(&WireConfigValue::Null))
      .or_else(|_| config::decode_wire_config::<P::Config>(&WireConfigValue::Array(Vec::new())))
      .map_err(fmt_err)?;
    return P::apply(cfg);
  }
  let raw_err = match decode::<P::Config>(config_bytes) {
    Ok(cfg) => return P::apply(cfg),
    Err(err @ (GuestError::PayloadTooLarge { .. } | GuestError::DepthExceeded { .. })) => return Err(fmt_err(err)),
    Err(err) => err,
  };
  match decode::<WireConfigValue>(config_bytes) {
    Ok(wire_val) => P::apply(config::decode_wire_config::<P::Config>(&wire_val).map_err(fmt_err)?),
    Err(err @ (GuestError::PayloadTooLarge { .. } | GuestError::DepthExceeded { .. })) => Err(fmt_err(err)),
    Err(err @ GuestError::TrailingBytes { remaining }) if !matches!(raw_err, GuestError::TrailingBytes { remaining: raw_rem } if raw_rem <= remaining) => Err(fmt_err(err)),
    Err(_) => Err(fmt_err(raw_err)),
  }
}

/// Exports a [`CordisPlugin`] trait implementation for `cordis:plugin@1.0.0`.
#[macro_export]
macro_rules! export_plugin {
  ($plugin:ty) => {
    #[cfg(target_arch = "wasm32")]
    mod __cordis_plugin_export {
      use super::*;
      struct __CordisGuest;
      impl $crate::wit::exports::cordis::plugin::guest::Guest for __CordisGuest {
        fn apply(config: $crate::Vec<u8>) -> Result<(), $crate::String> { $crate::__apply_trait_plugin::<$plugin>(&config) }
        fn on_event(topic: $crate::String, payload: $crate::Vec<u8>) -> Result<(), $crate::String> { <$plugin as $crate::CordisPlugin>::on_event(&topic, &payload) }
        fn on_call(service: $crate::String, method: $crate::String, payload: $crate::Vec<u8>) -> Result<$crate::Vec<u8>, $crate::String> {
          <$plugin as $crate::CordisPlugin>::on_call(&service, &method, &payload)
        }
        fn dispose() { <$plugin as $crate::CordisPlugin>::dispose(); }
      }
      $crate::wit::export_wit_plugin!(__CordisGuest with_types_in $crate::wit);
    }
  };
}

/// Exports a function-based Cordis WASM plugin for `cordis:plugin@1.0.0`.
///
/// Supports three concise forms:
/// - `plugin!(|| -> Result<(), String> { ... });` (zero-config, `Config = ()`)
/// - `plugin!(MyConfig, |cfg| -> Result<(), String> { ... });`
/// - `plugin!(MyConfig, |cfg| -> Result<(), String> { ... }, || { /* dispose */ });`
#[macro_export]
macro_rules! plugin {
  ($apply:expr) => {
    $crate::plugin!((), |()| {
      let f: fn() -> Result<(), $crate::String> = $apply;
      f()
    });
  };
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
  ($config:ty, $apply:expr, $dispose:expr) => {
    struct __CordisFnPlugin;
    impl $crate::CordisPlugin for __CordisFnPlugin {
      type Config = $config;
      fn apply(config: Self::Config) -> Result<(), $crate::String> {
        let f: fn($config) -> Result<(), $crate::String> = $apply;
        f(config)
      }
      fn dispose() {
        let d: fn() = $dispose;
        d();
        $crate::runtime::run_disposers();
      }
    }
    $crate::export_plugin!(__CordisFnPlugin);
  };
}
