#![allow(dead_code)]
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

use cordis_package_wasm::{WasmPluginLoader, WasmTrustPolicy};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct E2eConfig {
    pub(super) mount_init_route: bool,
    pub(super) init_route_path: String,
    pub(super) register_ssr_hook: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct FsWorkflowSummary {
    pub(super) content: Vec<u8>,
    pub(super) size: u64,
    pub(super) dir_entries: Vec<String>,
    pub(super) removed_exists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct FsEscapeRequest {
    pub(super) op: String,
    pub(super) path: String,
    pub(super) target: String,
}

#[cfg(feature = "package-manager-bridge")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct PmQueryResponse {
    pub(super) list: Vec<cordis_package_wasm::PackageInfo>,
    pub(super) found: Option<cordis_package_wasm::PackageInfo>,
    pub(super) resolved: Option<String>,
}

static BUILD_LOCK: Mutex<()> = Mutex::new(());
static HAS_WASM32_WASIP2: OnceLock<bool> = OnceLock::new();
static E2E_WASM_PATH: OnceLock<PathBuf> = OnceLock::new();
static E2E_V2_WASM_PATH: OnceLock<PathBuf> = OnceLock::new();
static E2E_V2_STRICT_WASM_PATH: OnceLock<PathBuf> = OnceLock::new();
static SHARED_E2E_LOADER: OnceLock<WasmPluginLoader> = OnceLock::new();

pub(super) fn has_wasm32_wasip2_target() -> bool {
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

pub(super) fn shared_e2e_loader() -> WasmPluginLoader {
    SHARED_E2E_LOADER
        .get_or_init(|| {
            WasmPluginLoader::with_defaults()
                .unwrap()
                .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
                .with_allowed_events(e2e_allowed_events())
        })
        .clone()
}

pub(super) fn compiled_e2e_guest_wasm() -> Option<PathBuf> {
    if !has_wasm32_wasip2_target() {
        eprintln!(
            "[wasm_e2e] skipping Rust wasm32-wasip2 guest test: target `wasm32-wasip2` is not installed"
        );
        return None;
    }
    if let Some(path) = E2E_WASM_PATH.get() {
        return Some(path.clone());
    }
    let _guard = BUILD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(path) = E2E_WASM_PATH.get() {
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
        .join("e2e-guest-target");

    let status = Command::new("cargo")
        .arg("build")
        .arg("--release")
        .arg("--locked")
        .arg("--manifest-path")
        .arg(&guest_manifest)
        .arg("--target")
        .arg("wasm32-wasip2")
        .arg("--target-dir")
        .arg(&target_dir)
        .status()
        .expect("spawn cargo build for e2e_guest");
    assert!(
        status.success(),
        "failed to build e2e_guest for wasm32-wasip2: {status}"
    );

    let wasm_path = target_dir
        .join("wasm32-wasip2")
        .join("release")
        .join("cordis_wasm_e2e_guest.wasm");
    assert!(
        wasm_path.exists(),
        "expected compiled e2e_guest wasm at {}",
        wasm_path.display()
    );

    let _ = E2E_WASM_PATH.set(wasm_path.clone());
    Some(wasm_path)
}

pub(super) fn compiled_e2e_guest_v2_wasm() -> Option<PathBuf> {
    if !has_wasm32_wasip2_target() {
        eprintln!(
            "[wasm_e2e] skipping Rust wasm32-wasip2 v2 guest test: target `wasm32-wasip2` is not installed"
        );
        return None;
    }
    if let Some(path) = E2E_V2_WASM_PATH.get() {
        return Some(path.clone());
    }
    let _guard = BUILD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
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

pub(super) fn compiled_e2e_guest_v2_strict_schema_wasm() -> Option<PathBuf> {
    if !has_wasm32_wasip2_target() {
        eprintln!(
            "[wasm_e2e] skipping Rust wasm32-wasip2 v2 strict schema guest test: target `wasm32-wasip2` is not installed"
        );
        return None;
    }
    if let Some(path) = E2E_V2_STRICT_WASM_PATH.get() {
        return Some(path.clone());
    }
    let _guard = BUILD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(path) = E2E_V2_STRICT_WASM_PATH.get() {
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
        .join("e2e-guest-v2-strict-target");

    let status = Command::new("cargo")
        .arg("build")
        .arg("--release")
        .arg("--locked")
        .arg("--features")
        .arg("v2-strict-schema")
        .arg("--manifest-path")
        .arg(&guest_manifest)
        .arg("--target")
        .arg("wasm32-wasip2")
        .arg("--target-dir")
        .arg(&target_dir)
        .status()
        .expect("spawn cargo build for e2e_guest v2-strict-schema");
    assert!(
        status.success(),
        "failed to build e2e_guest --features v2-strict-schema for wasm32-wasip2: {status}"
    );

    let wasm_path = target_dir
        .join("wasm32-wasip2")
        .join("release")
        .join("cordis_wasm_e2e_guest.wasm");
    assert!(
        wasm_path.exists(),
        "expected compiled e2e_guest v2-strict-schema wasm at {}",
        wasm_path.display()
    );

    let _ = E2E_V2_STRICT_WASM_PATH.set(wasm_path.clone());
    Some(wasm_path)
}

pub(super) fn e2e_allowed_events() -> [&'static str; 14] {
    [
        "http:init_item",
        "http:dynamic_post",
        "cmd:mount_dynamic",
        "cmd:unmount_route",
        "cmd:http_get",
        "cmd:ssr_render",
        "ssr:head",
        "cmd:pm_query",
        "cmd:fs_workflow",
        "cmd:fs_watch",
        "cmd:fs_unwatch",
        "fs:watch",
        "cmd:take_watch_events",
        "cmd:fs_escape",
    ]
}

#[cfg(feature = "ntex")]
pub(super) async fn send_raw_http_request(
    port: u16,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect to live cordis-server");
    let mut req = format!(
        "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        stream.write_all(body).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header boundary");
    let head = std::str::from_utf8(&raw[..header_end]).expect("UTF-8 HTTP headers");
    let resp_body = raw[header_end + 4..].to_vec();

    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status code");
    let mut resp_headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    (status, resp_headers, resp_body)
}
