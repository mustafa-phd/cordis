mod core_plugins;
mod event_plugins;
mod fault_plugins;

pub use core_plugins::*;
pub use event_plugins::*;
pub use fault_plugins::*;

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
fn restore_writable_permissions_recursively(root: &Path) {
  use std::os::unix::fs::PermissionsExt;
  let mut stack = vec![root.to_path_buf()];
  while let Some(path) = stack.pop() {
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
      continue;
    };
    if meta.file_type().is_symlink() {
      continue;
    }
    if meta.is_dir() {
      let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700));
      if let Ok(entries) = std::fs::read_dir(&path) {
        for entry in entries.flatten() {
          stack.push(entry.path());
        }
      }
    }
  }
}

/// Minimal RAII temporary directory guard combining PID + monotonic `AtomicU64`
/// counter with restrictive `0o700` permissions on Unix and automatic
/// `std::fs::remove_dir_all` cleanup on `Drop` (including on panic).
#[derive(Debug)]
pub struct TempDir(PathBuf);

impl TempDir {
  pub fn new(label: &str) -> Self {
    let id = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("cordis-wasm-{label}-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
      use std::os::unix::fs::DirBuilderExt;
      builder.mode(0o700);
    }
    builder.create(&dir).expect("create temp test directory");
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("set temp test directory permissions");
    }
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
    #[cfg(unix)]
    restore_writable_permissions_recursively(&self.0);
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

/// Standard `cordis:plugin/guest@1.0.0` lift & export block assuming `$impl_inst`, `$memory`, `$realloc`.
pub const GUEST_LIFTS_AND_EXPORT_WAT: &str = r#"
  (func $lifted_apply (param "config" (list u8)) (result (result (error string)))
    (canon lift (core func $impl_inst "apply") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-call") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose
    (canon lift (core func $impl_inst "dispose"))
  )

  (instance $guest_inst
    (export "apply" (func $lifted_apply))
    (export "on-event" (func $lifted_on_event))
    (export "on-call" (func $lifted_on_call))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/guest@1.0.0" (instance $guest_inst))
"#;

static E2E_BUILD_LOCK: Mutex<()> = Mutex::new(());
static HAS_WASM32_WASIP2: OnceLock<bool> = OnceLock::new();
static E2E_WASM_PATH: OnceLock<PathBuf> = OnceLock::new();

pub fn has_wasm32_wasip2_target() -> bool {
  *HAS_WASM32_WASIP2.get_or_init(|| {
    if let Ok(output) = Command::new("rustc").args(["--print", "sysroot"]).output()
      && output.status.success()
    {
      let sysroot = String::from_utf8_lossy(&output.stdout);
      let target_dir = Path::new(sysroot.trim()).join("lib").join("rustlib").join("wasm32-wasip2");
      if target_dir.is_dir() {
        return true;
      }
    }
    if let Ok(output) = Command::new("rustup").args(["target", "list", "--installed"]).output()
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

pub fn compiled_e2e_guest_wasm() -> PathBuf {
  ensure_wasm32_wasip2_target();
  if let Some(path) = E2E_WASM_PATH.get() {
    return path.clone();
  }
  let _guard = E2E_BUILD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
  if let Some(path) = E2E_WASM_PATH.get() {
    return path.clone();
  }

  let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
  let guest_dir = manifest_dir.join("tests").join("e2e_guest");
  let guest_manifest = guest_dir.join("Cargo.toml");
  let target_dir = guest_dir.join("target");

  let status = Command::new("cargo")
    .arg("build")
    .arg("--release")
    .arg("--manifest-path")
    .arg(&guest_manifest)
    .arg("--target")
    .arg("wasm32-wasip2")
    .arg("--target-dir")
    .arg(&target_dir)
    .env("CARGO_INCREMENTAL", "0")
    .status()
    .expect("spawn cargo build for e2e_guest");
  assert!(status.success(), "failed to build e2e_guest for wasm32-wasip2: {status}");

  let wasm_path = target_dir.join("wasm32-wasip2").join("release").join("cordis_wasm_e2e_guest.wasm");
  assert!(wasm_path.exists(), "expected compiled e2e_guest wasm at {}", wasm_path.display());

  let _ = E2E_WASM_PATH.set(wasm_path.clone());
  wasm_path
}
