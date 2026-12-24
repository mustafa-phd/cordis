#![forbid(unsafe_code)]

#[cfg(all(feature = "runtime", feature = "std"))]
mod common;

mod codec_and_wire;
#[cfg(all(feature = "runtime", feature = "std"))]
mod config_entries_and_apply;
mod http_token;
#[cfg(all(feature = "runtime", feature = "std"))]
mod local_callback_dispatch;
#[cfg(all(feature = "runtime", feature = "std"))]
mod rpc_contract;
#[cfg(all(feature = "runtime", feature = "std"))]
mod runtime_and_plugin_contract;
#[cfg(all(not(target_arch = "wasm32"), feature = "runtime", feature = "std"))]
mod test_harness;
mod wire_services;
mod wit_contract;
