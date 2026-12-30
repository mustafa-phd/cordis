use crate::codec::GuestError;
use crate::config::{self, WireConfigValue};
use crate::{String, Vec, format, runtime};
/// Compile-time configuration decoding format for [`CordisPlugin::apply`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigEncoding {
  /// Decode non-empty `guest.apply` bytes as [`WireConfigValue`] (default, used by `cordis.yml` / `config_schema`).
  Wire,
  /// Decode non-empty `guest.apply` bytes directly as raw positional `postcard` for `Self::Config`.
  Raw,
}
/// Trait implemented by `cordis:plugin@1.0.0` guest plugins.
pub trait CordisPlugin {
  type Config: serde::de::DeserializeOwned;
  const CONFIG_ENCODING: ConfigEncoding = ConfigEncoding::Wire;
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
#[cold]
fn fmt_cfg_err(e: &GuestError) -> String {
  format!("config decode failed: {e}")
}
#[cold]
fn apply_empty_fallback<P: CordisPlugin>() -> Result<(), String> {
  let decoded = runtime::decode_raw::<P::Config>(&[])
    .map_err(GuestError::from)
    .or_else(|_| config::decode_wire_config(&WireConfigValue::Null))
    .or_else(|_| config::decode_wire_config(&WireConfigValue::Array(Vec::new())))
    .map_err(|e| fmt_cfg_err(&e))?;
  P::apply(decoded)
}
#[inline]
fn apply_empty_config<P: CordisPlugin>() -> Result<(), String> {
  if size_of::<P::Config>() == 0
    && let Ok(cfg) = runtime::decode_raw::<P::Config>(&[])
  {
    return P::apply(cfg);
  }
  config::decode_empty_object::<P::Config>().map_or_else(|_| apply_empty_fallback::<P>(), P::apply)
}
#[doc(hidden)]
#[inline]
pub fn __apply_trait_plugin<P: CordisPlugin>(config_bytes: &[u8]) -> Result<(), String> {
  if config_bytes.is_empty() {
    apply_empty_config::<P>()
  } else {
    match P::CONFIG_ENCODING {
      ConfigEncoding::Wire => config::decode_wire_config_bytes::<P::Config>(config_bytes).map_err(|e| fmt_cfg_err(&e)).and_then(P::apply),
      ConfigEncoding::Raw => runtime::decode_raw::<P::Config>(config_bytes).map_err(|e| fmt_cfg_err(&GuestError::from(e))).and_then(P::apply),
    }
  }
}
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
#[macro_export]
macro_rules! plugin {
  ($apply:expr) => { $crate::plugin!((), |()| { let f: fn() -> Result<(), $crate::String> = $apply; f() }); };
  (raw $config:ty, $apply:expr $(, $dispose:expr)? $(,)?) => {
    struct __CordisFnPlugin;
    impl $crate::CordisPlugin for __CordisFnPlugin {
      type Config = $config;
      const CONFIG_ENCODING: $crate::ConfigEncoding = $crate::ConfigEncoding::Raw;
      fn apply(config: Self::Config) -> Result<(), $crate::String> { let f: fn($config) -> Result<(), $crate::String> = $apply; f(config) }
      $(fn dispose() { let d: fn() = $dispose; d(); $crate::runtime::run_disposers(); })?
    }
    $crate::export_plugin!(__CordisFnPlugin);
  };
  ($config:ty, $apply:expr $(, $dispose:expr)? $(,)?) => {
    struct __CordisFnPlugin;
    impl $crate::CordisPlugin for __CordisFnPlugin {
      type Config = $config;
      fn apply(config: Self::Config) -> Result<(), $crate::String> { let f: fn($config) -> Result<(), $crate::String> = $apply; f(config) }
      $(fn dispose() { let d: fn() = $dispose; d(); $crate::runtime::run_disposers(); })?
    }
    $crate::export_plugin!(__CordisFnPlugin);
  };
}
