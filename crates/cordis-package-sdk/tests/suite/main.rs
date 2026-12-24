#![forbid(unsafe_code)]

#[cfg(all(feature = "runtime", feature = "std"))]
mod common;

#[cfg(all(feature = "runtime", feature = "std"))]
mod config_entries_and_apply;
#[cfg(all(feature = "runtime", feature = "std"))]
mod runtime_and_routers;
mod wire_and_codec;
