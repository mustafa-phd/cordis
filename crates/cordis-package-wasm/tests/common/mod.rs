#![allow(dead_code, unused_imports)]

mod core_plugins;
mod event_plugins;
mod fault_plugins;
mod fs_plugins;

pub use core_plugins::*;
pub use event_plugins::*;
pub use fault_plugins::*;
pub use fs_plugins::*;

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Minimal RAII temporary directory guard combining PID + monotonic `AtomicU64`
/// counter with automatic `std::fs::remove_dir_all` cleanup on `Drop`.
#[derive(Debug)]
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(label: &str) -> Self {
        let id = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("cordis-wasm-{label}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test directory");
        Self(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<std::ffi::OsStr> for TempDir {
    fn as_ref(&self) -> &std::ffi::OsStr {
        self.0.as_os_str()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(super) fn escape_wat_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        out.push_str(&format!("\\{b:02x}"));
    }
    out
}

pub const V2_TYPES_WAT: &str = r#"
  (type $header' (record (field "name" string) (field "value" string)))
  (export $header "header" (type $header'))
  (type $key-value' (record (field "key" string) (field "value" string)))
  (export $key-value "key-value" (type $key-value'))
  (type $config-field' (record (field "key" string) (field "node" u32)))
  (export $config-field "config-field" (type $config-field'))
  (type $config-value' (variant
    (case "null-val")
    (case "bool-val" bool)
    (case "int-val" s64)
    (case "float-val" f64)
    (case "string-val" string)
    (case "array-val" (list u32))
    (case "object-val" (list $config-field))
  ))
  (export $config-value "config-value" (type $config-value'))
  (type $config-entry' (record (field "key" string) (field "value" $config-value) (field "nodes" (list $config-value))))
  (export $config-entry "config-entry" (type $config-entry'))
  (type $http-request-envelope' (record
    (field "method" string)
    (field "url" string)
    (field "path" string)
    (field "query" (list $key-value))
    (field "headers" (list $header))
    (field "params" (list $key-value))
    (field "body" (list u8))
  ))
  (export $http-request-envelope "http-request-envelope" (type $http-request-envelope'))
  (type $http-response-envelope' (record
    (field "status" u16)
    (field "status-text" string)
    (field "headers" (list $header))
    (field "body" (list u8))
  ))
  (export $http-response-envelope "http-response-envelope" (type $http-response-envelope'))
  (type $watch-event-kind' (enum "create" "modify" "remove" "any" "create-dir" "remove-dir"))
  (export $watch-event-kind "watch-event-kind" (type $watch-event-kind'))
  (type $watch-event' (record (field "path" string) (field "kind" $watch-event-kind)))
  (export $watch-event "watch-event" (type $watch-event'))
  (type $page-info' (record (field "path" string) (field "title" string)))
  (export $page-info "page-info" (type $page-info'))
  (type $meta-element' (record (field "name" string) (field "content" string)))
  (export $meta-element "meta-element" (type $meta-element'))
  (type $link-element' (record (field "rel" string) (field "href" string)))
  (export $link-element "link-element" (type $link-element'))
  (type $head-element' (variant
    (case "meta" $meta-element)
    (case "link" $link-element)
    (case "style" string)
  ))
  (export $head-element "head-element" (type $head-element'))
"#;

pub const V2_EXTRA_CORE_EXPORTS_WAT: &str = r#"
    (func (export "on-http-request") (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store16 (i32.const 260) (i32.const 200))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.store (i32.const 268) (i32.const 0))
      (i32.store (i32.const 272) (i32.const 0))
      (i32.store (i32.const 276) (i32.const 0))
      (i32.store (i32.const 280) (i32.const 0))
      (i32.store (i32.const 284) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-fs-watch") (param i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-ssr-head") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-ssr-slot") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
"#;

/// Upgrades a standard Cordis component WAT fixture to `cordis:plugin@0.2.0`
/// and compiles it to WASM bytes.
pub fn parse_v2_component_wat(wat: &str) -> Vec<u8> {
    let mut s = wat.replace("@0.1.0", "@0.2.0");
    // Insert v0.2.0 type definitions right after `(component`.
    let comp_idx = s.find("(component").expect("component root");
    let insert_pos = comp_idx + "(component".len();
    s.insert_str(insert_pos, V2_TYPES_WAT);

    // Upgrade init config parameter type from `(list u8)` to `(list $config-entry)`.
    s = s.replace(
        "(param \"config\" (list u8))",
        "(param \"config\" (list $config-entry))",
    );

    // Insert the 4 v0.2.0 core stub funcs right before `(func (export "dispose")`.
    let dispose_core = "(func (export \"dispose\")";
    let pos = s.find(dispose_core).expect("core dispose export");
    s.insert_str(pos, V2_EXTRA_CORE_EXPORTS_WAT);

    // Detect the core instance, memory, and realloc names from the dispose canon lift.
    let lift_marker = "(canon lift (core func ";
    let dispose_lift_idx = s.rfind("\"dispose\")").expect("canon lift for dispose");
    let lift_start = s[..dispose_lift_idx]
        .rfind(lift_marker)
        .expect("canon lift prefix");
    let lift_line_end = s[dispose_lift_idx..]
        .find('\n')
        .map(|o| dispose_lift_idx + o)
        .unwrap_or(s.len());
    let lift_snippet = &s[lift_start..lift_line_end];
    // e.g. `(canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))`
    let after_core_func = &lift_snippet[lift_marker.len()..];
    let inst_name = after_core_func
        .split_whitespace()
        .next()
        .expect("core instance name");
    let mem_tail = lift_snippet
        .find("(memory ")
        .map(|i| &lift_snippet[i..])
        .unwrap_or("(memory $memory) (realloc $realloc))");
    // Strip trailing `)`s of `(canon lift ...)` / `(func ...)` while keeping `(realloc $name)` closed.
    let mut mem_realloc = format!("{})", mem_tail.trim_end().trim_end_matches(')'));
    if !mem_realloc.contains("(realloc ") {
        let realloc_opt = s
            .find("(realloc ")
            .and_then(|i| {
                let tail = &s[i..];
                tail.find(')').map(|end| &tail[..=end])
            })
            .unwrap_or("(realloc $realloc)");
        mem_realloc = format!("{mem_realloc} {realloc_opt}");
    }

    let extra_lifts = format!(
        r#"
  (func $lifted_on_http_request (param "event-name" string) (param "request" $http-request-envelope) (result (result $http-response-envelope (error string)))
    (canon lift (core func {inst_name} "on-http-request") {mem_realloc})
  )
  (func $lifted_on_fs_watch (param "event-name" string) (param "event" $watch-event) (result (result (error string)))
    (canon lift (core func {inst_name} "on-fs-watch") {mem_realloc})
  )
  (func $lifted_on_ssr_head (param "event-name" string) (param "page" $page-info) (result (result (list $head-element) (error string)))
    (canon lift (core func {inst_name} "on-ssr-head") {mem_realloc})
  )
  (func $lifted_on_ssr_slot (param "event-name" string) (param "slot-name" string) (param "props" (list $config-entry)) (result (result string (error string)))
    (canon lift (core func {inst_name} "on-ssr-slot") {mem_realloc})
  )
"#
    );

    // Insert extra lifts right before `(func $lifted_dispose` (or whatever func wraps dispose).
    let func_start = s[..lift_start]
        .rfind("(func ")
        .expect("lifted dispose func");
    s.insert_str(func_start, &extra_lifts);

    // Insert extra lifecycle instance exports right before `(export "dispose"`.
    let export_dispose = "(export \"dispose\"";
    let exp_pos = s.rfind(export_dispose).expect("lifecycle dispose export");
    s.insert_str(
        exp_pos,
        r#"(export "on-http-request" (func $lifted_on_http_request))
    (export "on-fs-watch" (func $lifted_on_fs_watch))
    (export "on-ssr-head" (func $lifted_on_ssr_head))
    (export "on-ssr-slot" (func $lifted_on_ssr_slot))
    "#,
    );

    wat::parse_str(&s).unwrap_or_else(|e| panic!("valid v0.2.0 component WAT failed: {e}\n{s}"))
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

pub fn ensure_wasm32_wasip2_target() {
    assert!(
        has_wasm32_wasip2_target(),
        "Rust target `wasm32-wasip2` is required to run cordis-package-wasm E2E guest tests. \
         Install it with: `rustup target add wasm32-wasip2`"
    );
}

pub fn compiled_e2e_guest_v2_wasm() -> PathBuf {
    ensure_wasm32_wasip2_target();
    if let Some(path) = E2E_V2_WASM_PATH.get() {
        return path.clone();
    }
    let _guard = E2E_V2_BUILD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(path) = E2E_V2_WASM_PATH.get() {
        return path.clone();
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
    wasm_path
}
