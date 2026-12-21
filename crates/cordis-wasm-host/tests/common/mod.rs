#![allow(dead_code, unused_imports)]

mod core_plugins;
mod event_plugins;
mod fault_plugins;
mod fs_plugins;

pub use core_plugins::*;
pub use event_plugins::*;
pub use fault_plugins::*;
pub use fs_plugins::*;

pub(super) fn escape_wat_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        out.push_str(&format!("\\{b:02x}"));
    }
    out
}
