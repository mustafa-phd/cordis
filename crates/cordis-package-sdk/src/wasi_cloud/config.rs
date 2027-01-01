//! WASI runtime configuration (`wasi:config/store@0.2.0-rc.1`) wrapper.
#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
use super::wit::wasi::config0_2_0_rc_1::store as wit_cfg;
use alloc::{format, string::String, vec::Vec};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
  Upstream(String),
  Io(String),
  Other(String),
}

impl_err!(ConfigError, |s, f| match s {
  Self::Upstream(msg) => write!(f, "config upstream error: {msg}"),
  Self::Io(msg) => write!(f, "config I/O error: {msg}"),
  Self::Other(msg) => f.write_str(msg),
});

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
fn map_err(err: wit_cfg::Error) -> ConfigError {
  match err {
    wit_cfg::Error::Upstream(m) => ConfigError::Upstream(m),
    wit_cfg::Error::Io(m) => ConfigError::Io(m),
  }
}

#[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
fn unsup() -> ConfigError {
  ConfigError::Other(String::from("wasi:config requires wasm32 with the `wasi-cloud` feature"))
}

impl_wasi_fns! {
  get(key: &str) -> Result<Option<String>, ConfigError> { wit_cfg::get(key).map_err(map_err) }
  get_all() -> Result<Vec<(String, String)>, ConfigError> { wit_cfg::get_all().map_err(map_err) }
}

pub fn get_or(key: &str, default: &str) -> Result<String, ConfigError> {
  Ok(get(key)?.unwrap_or_else(|| String::from(default)))
}

pub fn get_required(key: &str) -> Result<String, ConfigError> {
  get(key)?.ok_or_else(|| ConfigError::Other(format!("missing required config key \"{key}\"")))
}
