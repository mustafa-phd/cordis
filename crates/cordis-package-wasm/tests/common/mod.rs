#![allow(dead_code, unused_imports)]

mod core_plugins;
mod event_plugins;
mod fault_plugins;
mod fs_plugins;

pub use core_plugins::*;
pub use event_plugins::*;
pub use fault_plugins::*;
pub use fs_plugins::*;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

pub(super) fn escape_wat_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        out.push_str(&format!("\\{b:02x}"));
    }
    out
}

static E2E_V2_BUILD_LOCK: Mutex<()> = Mutex::new(());
static HAS_WASM32_WASIP2: OnceLock<bool> = OnceLock::new();
static E2E_V2_WASM_PATH: OnceLock<PathBuf> = OnceLock::new();

pub fn has_wasm32_wasip2_target() -> bool {
    *HAS_WASM32_WASIP2.get_or_init(|| {
        if let Ok(output) = Command::new("rustc").args(["--print", "sysroot"]).output()
            && output.status.success()
        {
            let sysroot = String::from_utf8_lossy(&output.stdout);
            let target_dir = Path::new(sysroot.trim())
                .join("lib")
                .join("rustlib")
                .join("wasm32-wasip2");
            if target_dir.is_dir() {
                return true;
            }
        }
        if let Ok(output) = Command::new("rustup")
            .args(["target", "list", "--installed"])
            .output()
            && output.status.success()
        {
            let installed = String::from_utf8_lossy(&output.stdout);
            return installed.lines().any(|line| line.trim() == "wasm32-wasip2");
        }
        false
    })
}

pub fn compiled_e2e_guest_v2_wasm() -> Option<PathBuf> {
    if !has_wasm32_wasip2_target() {
        eprintln!(
            "[wasm_e2e] skipping Rust wasm32-wasip2 v2 guest test: target `wasm32-wasip2` is not installed"
        );
        return None;
    }
    if let Some(path) = E2E_V2_WASM_PATH.get() {
        return Some(path.clone());
    }
    let _guard = E2E_V2_BUILD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(path) = E2E_V2_WASM_PATH.get() {
        return Some(path.clone());
    }

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let guest_dir = manifest_dir.join("tests").join("e2e_guest");
    let guest_manifest = guest_dir.join("Cargo.toml");
    let target_dir = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .join("target")
        .join("e2e-guest-v2-target");

    let status = Command::new("cargo")
        .arg("build")
        .arg("--release")
        .arg("--locked")
        .arg("--features")
        .arg("v2")
        .arg("--manifest-path")
        .arg(&guest_manifest)
        .arg("--target")
        .arg("wasm32-wasip2")
        .arg("--target-dir")
        .arg(&target_dir)
        .status()
        .expect("spawn cargo build for e2e_guest v2");
    assert!(
        status.success(),
        "failed to build e2e_guest --features v2 for wasm32-wasip2: {status}"
    );

    let wasm_path = target_dir
        .join("wasm32-wasip2")
        .join("release")
        .join("cordis_wasm_e2e_guest.wasm");
    assert!(
        wasm_path.exists(),
        "expected compiled e2e_guest v2 wasm at {}",
        wasm_path.display()
    );

    let _ = E2E_V2_WASM_PATH.set(wasm_path.clone());
    Some(wasm_path)
}
